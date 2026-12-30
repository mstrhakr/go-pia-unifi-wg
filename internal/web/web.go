package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/watchdog"
)

//go:embed templates static
var content embed.FS

// StateProvider returns the current daemon snapshot.
type StateProvider func() watchdog.Snapshot

// RotateFunc triggers an on-demand rotation.
type RotateFunc func(ctx context.Context, reason string) error

// CreateClientFunc creates the missing UniFi WireGuard VPN client on demand.
type CreateClientFunc func(ctx context.Context) error

// HandlerOptions configures optional callbacks and Setup Wizard support for the web handler.
type HandlerOptions struct {
	State        StateProvider
	Rotate       RotateFunc
	CreateClient CreateClientFunc
	Setup        *SetupBackend
}

type eventView struct {
	TimeText string
	Level    string
	Message  string
}

type statusView struct {
	watchdog.Snapshot
	StatusClass      string
	NotesText        string
	RegionsText      string
	LastPollText     string
	LastRotationText string
	NextRefreshText  string
	HasCounters      bool
	CountersText     string
	DisableRotate    bool
	CanCreateClient  bool
	Events           []eventView
}

type pageView struct {
	SetupMode bool
	Setup     setupView
	Status    statusView
}

// Handler builds the HTTP handler for the status dashboard, rotation action, and /healthz endpoint.
func Handler(state StateProvider, rotate RotateFunc) http.Handler {
	return HandlerWithOptions(HandlerOptions{State: state, Rotate: rotate})
}

// HandlerWithSetup builds the HTTP handler with optional guided Setup Wizard routes active only while unconfigured.
func HandlerWithSetup(state StateProvider, rotate RotateFunc, setup *SetupBackend) http.Handler {
	return HandlerWithOptions(HandlerOptions{State: state, Rotate: rotate, Setup: setup})
}

// HandlerWithOptions builds the HTTP handler with full dashboard, client-creation, and Setup Wizard options.
func HandlerWithOptions(opts HandlerOptions) http.Handler {
	state := opts.State
	rotate := opts.Rotate
	createClient := opts.CreateClient
	setup := opts.Setup

	pages := template.Must(template.ParseFS(content, "templates/*.html", "templates/partials/*.html"))
	assets, err := fs.Sub(content, "static")
	if err != nil {
		panic(err)
	}
	session := newSetupSession()

	isSetupActive := func() bool {
		return setup != nil && (setup.IsConfigured == nil || !setup.IsConfigured())
	}

	renderTemplate := func(w http.ResponseWriter, name string, snap watchdog.Snapshot) {
		var buf bytes.Buffer
		view := buildView(snap)
		view.DisableRotate = rotate == nil
		view.CanCreateClient = createClient != nil
		if err := pages.ExecuteTemplate(&buf, name, view); err != nil {
			http.Error(w, "Unable to render page", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = buf.WriteTo(w)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if isSetupActive() {
			session.mu.Lock()
			sv := session.viewLocked(setup)
			session.mu.Unlock()
			var buf bytes.Buffer
			if err := pages.ExecuteTemplate(&buf, "page", pageView{SetupMode: true, Setup: sv}); err != nil {
				http.Error(w, "Unable to render setup wizard", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = buf.WriteTo(w)
			return
		}
		snap := state()
		view := buildView(snap)
		view.DisableRotate = rotate == nil
		view.CanCreateClient = createClient != nil
		var buf bytes.Buffer
		if err := pages.ExecuteTemplate(&buf, "page", pageView{SetupMode: false, Status: view}); err != nil {
			http.Error(w, "Unable to render page", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = buf.WriteTo(w)
	})
	mux.HandleFunc("GET /partials/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "HX-Request")
		renderTemplate(w, "status", state())
	})
	mux.HandleFunc("POST /actions/rotate", func(w http.ResponseWriter, r *http.Request) {
		if !isSameOrigin(r) {
			http.Error(w, "Cross-origin request rejected", http.StatusForbidden)
			return
		}
		if rotate != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			if err := rotate(ctx, "manual"); err != nil && !errors.Is(err, watchdog.ErrRotationInProgress) {
				// Error is recorded in the snapshot and rendered inside the status alert banner.
			}
		}
		if r.Header.Get("HX-Request") == "true" {
			w.Header().Set("Vary", "HX-Request")
			renderTemplate(w, "status", state())
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /actions/create-client", func(w http.ResponseWriter, r *http.Request) {
		if !isSameOrigin(r) {
			http.Error(w, "Cross-origin request rejected", http.StatusForbidden)
			return
		}
		if createClient != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			if err := createClient(ctx); err != nil && !errors.Is(err, watchdog.ErrRotationInProgress) {
				// Error is recorded in the snapshot and rendered inside the status alert banner.
			}
		}
		if r.Header.Get("HX-Request") == "true" {
			w.Header().Set("Vary", "HX-Request")
			renderTemplate(w, "status", state())
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	registerSetupRoutes(mux, pages, setup, session)

	static := http.StripPrefix("/static/", http.FileServerFS(assets))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		static.ServeHTTP(w, r)
	}))

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		snap := state()
		configured := snap.TunnelStatus != "UNCONFIGURED"
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Status              string `json:"status"`
			Configured          bool   `json:"configured"`
			TunnelStatus        string `json:"tunnel_status"`
			Rotating            bool   `json:"rotating"`
			ConsecutiveFailures int    `json:"consecutive_failures"`
		}{
			Status:              "ok",
			Configured:          configured,
			TunnelStatus:        snap.TunnelStatus,
			Rotating:            snap.Rotating,
			ConsecutiveFailures: snap.ConsecutiveFailures,
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

// isSameOrigin enforces Go 1.24-compatible CSRF protection matching Go 1.25's
// CrossOriginProtection algorithm: trust Sec-Fetch-Site when present (browsers
// with Referrer-Policy: no-referrer may send Origin: null on same-origin form
// POSTs), and fall back to comparing Origin against Host when absent.
func isSameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			return err == nil && strings.EqualFold(u.Host, r.Host)
		}
		return true
	default:
		return false
	}
}

func buildView(snap watchdog.Snapshot) statusView {
	class := "unknown"
	switch strings.ToUpper(snap.TunnelStatus) {
	case "CONNECTED":
		class = "ok"
	case "CONNECTING", "UNCONFIGURED":
		class = "warn"
	case "DISCONNECTED", "MISSING":
		class = "bad"
	}

	view := statusView{
		Snapshot:         snap,
		StatusClass:      class,
		NotesText:        strings.Join(snap.TunnelNotes, ", "),
		RegionsText:      strings.Join(snap.Regions, ", "),
		LastPollText:     formatTime(snap.LastPollAt),
		LastRotationText: formatRotation(snap.LastRotationAt, snap.LastRotationReason),
		NextRefreshText:  formatTime(snap.NextRefreshAt),
	}
	if view.RegionsText == "" {
		view.RegionsText = "—"
	}
	if snap.RxBytes != nil || snap.TxBytes != nil {
		view.HasCounters = true
		rx, tx := int64(0), int64(0)
		if snap.RxBytes != nil {
			rx = *snap.RxBytes
		}
		if snap.TxBytes != nil {
			tx = *snap.TxBytes
		}
		view.CountersText = fmt.Sprintf("%s / %s", formatBytes(rx), formatBytes(tx))
	}
	view.Events = make([]eventView, 0, len(snap.Events))
	for _, e := range snap.Events {
		view.Events = append(view.Events, eventView{
			TimeText: e.At.UTC().Format("2006-01-02 15:04:05Z"),
			Level:    e.Level,
			Message:  e.Message,
		})
	}
	return view
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}

func formatRotation(t time.Time, reason string) string {
	if t.IsZero() {
		return "—"
	}
	if reason != "" {
		return fmt.Sprintf("%s (%s)", formatTime(t), reason)
	}
	return formatTime(t)
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
