package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectFormat(t *testing.T) {
	cases := []struct {
		url      string
		explicit string
		want     string
		wantErr  bool
	}{
		{"https://discord.com/api/webhooks/123/abc", "", "discord", false},
		{"https://discordapp.com/api/webhooks/123/abc", "auto", "discord", false},
		{"https://ntfy.sh/my-topic", "", "ntfy", false},
		{"https://ntfy.example.com/vpn", "", "ntfy", false},
		{"https://gotify.example.com/message?token=abc", "", "gotify", false},
		{"https://api.pushover.net/1/messages.json?token=t&user=u", "", "pushover", false},
		{"https://hooks.example.com/alert", "", "generic", false},
		{"https://hooks.example.com/alert", "ntfy", "ntfy", false},
		{"https://hooks.example.com/alert", "slack", "", true},
	}
	for _, tc := range cases {
		got, err := DetectFormat(tc.url, tc.explicit)
		if (err != nil) != tc.wantErr {
			t.Fatalf("DetectFormat(%q, %q) err=%v, wantErr=%v", tc.url, tc.explicit, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("DetectFormat(%q, %q) = %q, want %q", tc.url, tc.explicit, got, tc.want)
		}
	}
}

func TestSendAllFormats(t *testing.T) {
	evt := Event{
		Kind:      EventRotationFailed,
		Severity:  "error",
		Title:     "PIA WireGuard rotation failed",
		Message:   "failed after 3 attempts",
		Client:    "PIA WireGuard",
		Timestamp: time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC),
	}

	t.Run("generic", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		s, err := NewSender(Options{URL: srv.URL, Format: "generic"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
		if body["event"] != "rotation_failed" || body["client"] != "PIA WireGuard" || body["severity"] != "error" {
			t.Fatalf("unexpected generic payload: %#v", body)
		}
	})

	t.Run("discord", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		s, err := NewSender(Options{URL: srv.URL, Format: "discord"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
		embeds, ok := body["embeds"].([]any)
		if !ok || len(embeds) != 1 {
			t.Fatalf("unexpected discord payload: %#v", body)
		}
	})

	t.Run("ntfy", func(t *testing.T) {
		var gotTitle, gotPriority, gotBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotTitle = r.Header.Get("Title")
			gotPriority = r.Header.Get("Priority")
			raw, _ := io.ReadAll(r.Body)
			gotBody = string(raw)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		s, err := NewSender(Options{URL: srv.URL, Format: "ntfy"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
		if gotTitle != evt.Title || gotPriority != "high" || gotBody != evt.Message {
			t.Fatalf("unexpected ntfy request: title=%q priority=%q body=%q", gotTitle, gotPriority, gotBody)
		}
	})

	t.Run("gotify", func(t *testing.T) {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		s, err := NewSender(Options{URL: srv.URL + "/message", Format: "gotify"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
		if body["title"] != evt.Title || body["priority"] != float64(8) {
			t.Fatalf("unexpected gotify payload: %#v", body)
		}
	})

	t.Run("pushover", func(t *testing.T) {
		var body map[string]any
		var gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.RawQuery
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		s, err := NewSender(Options{URL: srv.URL + "/1/messages.json?token=app-tok&user=usr-key", Format: "pushover"})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
		if gotQuery != "" {
			t.Fatalf("expected pushover query params stripped from request URL, got %q", gotQuery)
		}
		if body["token"] != "app-tok" || body["user"] != "usr-key" || body["priority"] != float64(1) {
			t.Fatalf("unexpected pushover payload: %#v", body)
		}
	})

	t.Run("pushover missing params", func(t *testing.T) {
		if _, err := NewSender(Options{URL: "https://api.pushover.net/1/messages.json?token=only", Format: "pushover"}); err == nil {
			t.Fatal("expected error when pushover user param is missing")
		}
	})
}

func TestCooldownDeduplicationAndRecoveryReset(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	s, err := NewSender(Options{URL: srv.URL, Format: "generic", Cooldown: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }

	failEvt := Event{Kind: EventRotationFailed, Title: "fail", Message: "err"}
	if err := s.Send(context.Background(), failEvt); err != nil {
		t.Fatal(err)
	}
	// Within cooldown: suppressed.
	now = now.Add(5 * time.Minute)
	if err := s.Send(context.Background(), failEvt); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected duplicate failure suppressed, hits=%d", hits.Load())
	}

	// Recovery resets failure cooldown.
	if err := s.Send(context.Background(), Event{Kind: EventSelfHealed, Title: "healed", Message: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), failEvt); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected failure after recovery to send immediately, hits=%d", hits.Load())
	}

	// After cooldown expires: sends again.
	now = now.Add(31 * time.Minute)
	if err := s.Send(context.Background(), failEvt); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 4 {
		t.Fatalf("expected send after cooldown expiry, hits=%d", hits.Load())
	}
}

func TestSendScrubsSecretURLFromErrors(t *testing.T) {
	s, err := NewSender(Options{URL: "http://127.0.0.1:1/hook?token=supersecret", Format: "generic", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), Event{Kind: EventRotationFailed, Title: "fail", Message: "msg"})
	if err == nil {
		t.Fatal("expected delivery error")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("notification error leaked secret token: %v", err)
	}
}
