package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 4096
)

// EventKind identifies the type of watchdog alert.
type EventKind string

const (
	EventRotationFailed EventKind = "rotation_failed"
	EventCertMismatch   EventKind = "cert_mismatch"
	EventRecovered      EventKind = "recovered"
	EventSelfHealed     EventKind = "self_healed"
)

// Event is a secret-free notification payload emitted by the watchdog.
type Event struct {
	Kind      EventKind
	Severity  string // "error", "warn", "info"
	Title     string
	Message   string
	Client    string
	Timestamp time.Time
}

// Options configures a webhook Sender.
type Options struct {
	URL        string
	Format     string
	Cooldown   time.Duration
	Timeout    time.Duration
	HTTPClient *http.Client
}

// Sender dispatches rate-limited, secret-free webhook notifications.
type Sender struct {
	endpoint   string
	host       string
	format     string
	pushToken  string
	pushUser   string
	cooldown   time.Duration
	httpClient *http.Client
	now        func() time.Time

	mu       sync.Mutex
	lastSent map[EventKind]time.Time
}

// NewSender validates options and builds a notification Sender.
func NewSender(opts Options) (*Sender, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, errors.New("notification URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("notification URL must be a valid http:// or https:// URL")
	}

	format, err := DetectFormat(rawURL, opts.Format)
	if err != nil {
		return nil, err
	}

	endpoint := rawURL
	var pushToken, pushUser string
	if format == "pushover" {
		q := u.Query()
		pushToken = strings.TrimSpace(q.Get("token"))
		pushUser = strings.TrimSpace(q.Get("user"))
		if pushToken == "" || pushUser == "" {
			return nil, errors.New("pushover notification URL requires token and user query parameters")
		}
		cleanURL := *u
		cleanURL.RawQuery = ""
		cleanURL.Fragment = ""
		endpoint = cleanURL.String()
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	return &Sender{
		endpoint:   endpoint,
		host:       u.Hostname(),
		format:     format,
		pushToken:  pushToken,
		pushUser:   pushUser,
		cooldown:   opts.Cooldown,
		httpClient: client,
		now:        time.Now,
		lastSent:   make(map[EventKind]time.Time),
	}, nil
}

// Format returns the resolved notification payload format.
func (s *Sender) Format() string {
	return s.format
}

// DetectFormat resolves the webhook format from an explicit value or the target URL.
func DetectFormat(rawURL, explicit string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(explicit))
	switch f {
	case "generic", "discord", "ntfy", "gotify", "pushover":
		return f, nil
	case "", "auto":
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			return "", errors.New("notification URL must be a valid http:// or https:// URL")
		}
		host := strings.ToLower(u.Hostname())
		path := strings.ToLower(u.Path)
		switch {
		case (host == "discord.com" || strings.HasSuffix(host, ".discord.com") || host == "discordapp.com" || strings.HasSuffix(host, ".discordapp.com")) && strings.HasPrefix(path, "/api/webhooks/"):
			return "discord", nil
		case host == "api.pushover.net":
			return "pushover", nil
		case strings.HasSuffix(path, "/message"):
			return "gotify", nil
		case host == "ntfy.sh" || strings.HasPrefix(host, "ntfy."):
			return "ntfy", nil
		default:
			return "generic", nil
		}
	default:
		return "", fmt.Errorf("unsupported NOTIFY_FORMAT %q (expected auto, generic, discord, ntfy, gotify, or pushover)", explicit)
	}
}

// Send delivers evt to the configured webhook, suppressing duplicate failure alerts within Cooldown.
func (s *Sender) Send(ctx context.Context, evt Event) error {
	now := s.now().UTC()
	if evt.Timestamp.IsZero() {
		evt.Timestamp = now
	}
	if evt.Severity == "" {
		evt.Severity = severityForKind(evt.Kind)
	}

	if isFailureKind(evt.Kind) && s.cooldown > 0 {
		s.mu.Lock()
		last, ok := s.lastSent[evt.Kind]
		s.mu.Unlock()
		if ok && now.Sub(last) < s.cooldown {
			return nil
		}
	}

	body, contentType, headers, err := s.buildPayload(evt)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build notification request for %s failed", s.host)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			return fmt.Errorf("send notification to %s failed: %w", s.host, ue.Err)
		}
		return fmt.Errorf("send notification to %s failed", s.host)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notification endpoint %s returned HTTP %d", s.host, resp.StatusCode)
	}

	s.mu.Lock()
	if isRecoveryKind(evt.Kind) {
		delete(s.lastSent, EventRotationFailed)
		delete(s.lastSent, EventCertMismatch)
	}
	s.lastSent[evt.Kind] = now
	s.mu.Unlock()
	return nil
}

func (s *Sender) buildPayload(evt Event) ([]byte, string, map[string]string, error) {
	switch s.format {
	case "discord":
		color := 0x2ECC71 // green (info)
		switch strings.ToLower(evt.Severity) {
		case "error":
			color = 0xE74C3C
		case "warn", "warning":
			color = 0xF39C12
		}
		payload := map[string]any{
			"content": evt.Title,
			"embeds": []map[string]any{{
				"title":       evt.Title,
				"description": evt.Message,
				"color":       color,
				"timestamp":   evt.Timestamp.UTC().Format(time.RFC3339),
			}},
		}
		b, err := json.Marshal(payload)
		return b, "application/json", nil, err

	case "ntfy":
		priority := "default"
		tags := "shield"
		switch strings.ToLower(evt.Severity) {
		case "error":
			priority = "high"
			tags = "warning"
		case "info":
			priority = "low"
			tags = "white_check_mark"
		}
		headers := map[string]string{
			"Title":    sanitizeHeader(evt.Title),
			"Priority": priority,
			"Tags":     tags,
		}
		return []byte(evt.Message), "text/plain; charset=utf-8", headers, nil

	case "gotify":
		priority := 5
		switch strings.ToLower(evt.Severity) {
		case "error":
			priority = 8
		case "info":
			priority = 2
		}
		payload := map[string]any{
			"title":    evt.Title,
			"message":  evt.Message,
			"priority": priority,
		}
		b, err := json.Marshal(payload)
		return b, "application/json", nil, err

	case "pushover":
		priority := 0
		switch strings.ToLower(evt.Severity) {
		case "error":
			priority = 1
		case "info":
			priority = -1
		}
		payload := map[string]any{
			"token":    s.pushToken,
			"user":     s.pushUser,
			"title":    evt.Title,
			"message":  evt.Message,
			"priority": priority,
		}
		b, err := json.Marshal(payload)
		return b, "application/json", nil, err

	default: // generic
		payload := map[string]any{
			"event":     string(evt.Kind),
			"severity":  evt.Severity,
			"title":     evt.Title,
			"message":   evt.Message,
			"client":    evt.Client,
			"timestamp": evt.Timestamp.UTC().Format(time.RFC3339),
		}
		b, err := json.Marshal(payload)
		return b, "application/json", nil, err
	}
}

func isFailureKind(k EventKind) bool {
	return k == EventRotationFailed || k == EventCertMismatch
}

func isRecoveryKind(k EventKind) bool {
	return k == EventRecovered || k == EventSelfHealed
}

func severityForKind(k EventKind) string {
	switch k {
	case EventRotationFailed, EventCertMismatch:
		return "error"
	default:
		return "info"
	}
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
