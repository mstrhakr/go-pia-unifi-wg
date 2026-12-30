package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/mstrhakr/go-pia-unifi-wg/internal/config"
	"github.com/mstrhakr/go-pia-unifi-wg/internal/unifi"
)

// CertSummary holds non-secret certificate metadata displayed for explicit user confirmation.
type CertSummary struct {
	Subject     string
	Issuer      string
	SelfSigned  bool
	IsCA        bool
	DNSNames    []string
	IPAddresses []string
	NotBefore   string
	NotAfter    string
	SHA256      string
}

// UniFiClientOption describes an existing WireGuard VPN client discovered on UniFi.
type UniFiClientOption struct {
	ID      string
	Name    string
	Mode    string
	Enabled bool
}

// UniFiVerifyResult contains non-secret metadata returned after verifying X-API-KEY.
type UniFiVerifyResult struct {
	ApplicationVersion string
	Clients            []UniFiClientOption
}

// RegionOption describes a selectable PIA WireGuard region.
type RegionOption struct {
	ID          string
	Name        string
	Country     string
	PortForward bool
	ServerCount int
}

// CreateClientOptions carries validated in-session credentials for creating a UniFi WireGuard client.
type CreateClientOptions struct {
	ClientName      string
	UniFiURL        string
	UniFiSite       string
	UniFiSelfHosted bool
	UniFiCertSHA256 string
	UniFiAPIKey     string
	PIAUsername     string
	PIAPassword     string
	PIARegions      []string
	PIADNS          string
}

// CreateClientResult summarizes a newly created WireGuard client without exposing secrets.
type CreateClientResult struct {
	Client   UniFiClientOption
	ServerCN string
	Endpoint string
}

// SetupBackend connects the Setup Wizard UI to real (or demo) probes, verifiers, and config storage.
type SetupBackend struct {
	ConfigPath        string
	IsConfigured      func() bool
	CanPersist        func() bool
	ProbeCert         func(ctx context.Context, rawURL string) (*CertSummary, error)
	VerifyUniFi       func(ctx context.Context, rawURL, site string, selfHosted bool, certSHA256, apiKey string) (*UniFiVerifyResult, error)
	VerifyPIA         func(ctx context.Context, username, password string) ([]RegionOption, error)
	CreateUniFiClient func(ctx context.Context, opts CreateClientOptions) (*CreateClientResult, error)
	SaveAndActivate   func(ctx context.Context, sc config.SavedConfig) error
}

// setupSession holds in-progress wizard state in memory until persisted or locked.
// Secrets are never copied into setupView or rendered into HTML/JSON/logs.
type setupSession struct {
	mu sync.Mutex

	step int

	// Step 1: UniFi & TLS
	unifiURL        string
	unifiSite       string
	unifiSelfHosted bool
	probedCert      *CertSummary
	certConfirmed   bool
	certSHA256      string
	unifiAPIKey     string
	unifiVerified   bool
	unifiVersion    string
	unifiClients    []UniFiClientOption

	// Step 2: PIA & Regions
	piaUsername string
	piaPassword string
	piaVerified bool
	regions     []RegionOption
	selected    map[string]bool
	piaDNS      string

	// Step 3: Client, Notify & Export
	unifiVPNClient string
	clientCreated  bool
	notifyURL      string
	notifyFormat   string
	exportEnv      string
	exportCompose  string

	notice string
	errMsg string
}

func newSetupSession() *setupSession {
	return &setupSession{
		step:         1,
		unifiSite:    config.DefaultUniFiSite,
		notifyFormat: config.DefaultNotifyFormat,
		selected:     map[string]bool{},
	}
}

func (s *setupSession) wipeSecrets() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unifiAPIKey = ""
	s.piaPassword = ""
	s.notifyURL = ""
	s.exportEnv = ""
	s.exportCompose = ""
}

type setupRegionView struct {
	RegionOption
	Selected bool
}

type setupView struct {
	Step        int
	MaxUnlocked int
	CanPersist  bool
	ConfigPath  string

	UniFiURL        string
	UniFiSite       string
	UniFiSelfHosted bool
	ProbedCert      *CertSummary
	ProbedSANs      string
	CertConfirmed   bool
	CertSHA256      string
	HasUniFiAPIKey  bool
	UniFiVerified   bool
	UniFiVersion    string
	UniFiClients    []UniFiClientOption

	PIAUsername    string
	HasPIAPassword bool
	PIAVerified    bool
	Regions        []setupRegionView
	SelectedCount  int
	PIADNS         string

	UniFiVPNClient  string
	CanCreateClient bool
	ClientCreated   bool
	HasNotifyURL    bool
	NotifyFormat    string
	ExportEnv       string
	ExportCompose   string
	HasExport       bool

	Notice string
	Error  string
}

func (s *setupSession) viewLocked(backend *SetupBackend) setupView {
	maxUnlocked := 1
	if s.unifiVerified {
		maxUnlocked = 2
	}
	if s.unifiVerified && s.piaVerified && len(s.selected) > 0 {
		maxUnlocked = 3
	}
	if s.step < 1 {
		s.step = 1
	}
	if s.step > maxUnlocked {
		s.step = maxUnlocked
	}

	canPersist := backend != nil && backend.CanPersist != nil && backend.CanPersist()
	canCreateClient := backend != nil && backend.CreateUniFiClient != nil
	configPath := config.DefaultConfigPath
	if backend != nil && backend.ConfigPath != "" {
		configPath = backend.ConfigPath
	}

	regionViews := make([]setupRegionView, 0, len(s.regions))
	for _, r := range s.regions {
		regionViews = append(regionViews, setupRegionView{
			RegionOption: r,
			Selected:     s.selected[r.ID],
		})
	}

	sans := ""
	if s.probedCert != nil {
		parts := append([]string(nil), s.probedCert.DNSNames...)
		parts = append(parts, s.probedCert.IPAddresses...)
		sans = strings.Join(parts, ", ")
	}

	return setupView{
		Step:            s.step,
		MaxUnlocked:     maxUnlocked,
		CanPersist:      canPersist,
		ConfigPath:      configPath,
		UniFiURL:        s.unifiURL,
		UniFiSite:       s.unifiSite,
		UniFiSelfHosted: s.unifiSelfHosted,
		ProbedCert:      s.probedCert,
		ProbedSANs:      sans,
		CertConfirmed:   s.certConfirmed,
		CertSHA256:      s.certSHA256,
		HasUniFiAPIKey:  s.unifiAPIKey != "",
		UniFiVerified:   s.unifiVerified,
		UniFiVersion:    s.unifiVersion,
		UniFiClients:    append([]UniFiClientOption(nil), s.unifiClients...),
		PIAUsername:     s.piaUsername,
		HasPIAPassword:  s.piaPassword != "",
		PIAVerified:     s.piaVerified,
		Regions:         regionViews,
		SelectedCount:   len(s.selected),
		PIADNS:          s.piaDNS,
		UniFiVPNClient:  s.unifiVPNClient,
		CanCreateClient: canCreateClient,
		ClientCreated:   s.clientCreated,
		HasNotifyURL:    s.notifyURL != "",
		NotifyFormat:    s.notifyFormat,
		ExportEnv:       s.exportEnv,
		ExportCompose:   s.exportCompose,
		HasExport:       s.exportEnv != "" || s.exportCompose != "",
		Notice:          s.notice,
		Error:           s.errMsg,
	}
}

func (s *setupSession) selectedListLocked() []string {
	ids := make([]string, 0, len(s.selected))
	for id, ok := range s.selected {
		if ok && id != "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (s *setupSession) savedConfigLocked() config.SavedConfig {
	return config.SavedConfig{
		PIAUsername:     s.piaUsername,
		PIAPassword:     s.piaPassword,
		PIARegions:      s.selectedListLocked(),
		PIADNS:          s.piaDNS,
		UniFiURL:        s.unifiURL,
		UniFiAPIKey:     s.unifiAPIKey,
		UniFiSite:       s.unifiSite,
		UniFiVPNClient:  s.unifiVPNClient,
		UniFiCertSHA256: s.certSHA256,
		UniFiSelfHosted: s.unifiSelfHosted,
		NotifyURL:       s.notifyURL,
		NotifyFormat:    s.notifyFormat,
	}
}

func registerSetupRoutes(mux *http.ServeMux, pages *template.Template, setup *SetupBackend, session *setupSession) {
	renderSetup := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("HX-Request") != "true" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		session.mu.Lock()
		view := session.viewLocked(setup)
		session.mu.Unlock()
		var buf bytes.Buffer
		if err := pages.ExecuteTemplate(&buf, "setup", view); err != nil {
			http.Error(w, "Unable to render setup wizard", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Vary", "HX-Request")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = buf.WriteTo(w)
	}

	guardSetup := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if setup == nil || (setup.IsConfigured != nil && setup.IsConfigured()) {
				session.wipeSecrets()
				http.NotFound(w, r)
				return
			}
			if !isSameOrigin(r) {
				http.Error(w, "Cross-origin request rejected", http.StatusForbidden)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Invalid form submission", http.StatusBadRequest)
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("POST /setup/step", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		target, err := strconv.Atoi(strings.TrimSpace(r.FormValue("step")))
		session.mu.Lock()
		session.notice = ""
		session.errMsg = ""
		if err != nil || target < 1 || target > 3 {
			session.errMsg = "Invalid wizard step."
		} else {
			maxUnlocked := 1
			if session.unifiVerified {
				maxUnlocked = 2
			}
			if session.unifiVerified && session.piaVerified && len(session.selected) > 0 {
				maxUnlocked = 3
			}
			if target <= maxUnlocked {
				session.step = target
			}
		}
		session.mu.Unlock()
		renderSetup(w, r)
	}))

	mux.HandleFunc("POST /setup/unifi/probe", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		rawURL, site, selfHosted, err := parseUniFiBaseForm(r)
		if err != nil {
			session.mu.Lock()
			session.notice = ""
			session.errMsg = err.Error()
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		if setup.ProbeCert == nil {
			session.mu.Lock()
			session.notice = ""
			session.errMsg = "TLS certificate probing is unavailable."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		cert, err := setup.ProbeCert(r.Context(), rawURL)
		session.mu.Lock()
		session.unifiURL = rawURL
		session.unifiSite = site
		session.unifiSelfHosted = selfHosted
		session.notice = ""
		if err != nil {
			session.errMsg = "TLS probe failed: " + err.Error()
		} else {
			session.probedCert = cert
			session.certConfirmed = false
			session.certSHA256 = ""
			session.unifiVerified = false
			session.unifiVersion = ""
			session.unifiClients = nil
			session.errMsg = ""
			session.notice = "Certificate retrieved. Verify the SHA-256 fingerprint matches your UniFi console before continuing."
		}
		session.mu.Unlock()
		renderSetup(w, r)
	}))

	mux.HandleFunc("POST /setup/unifi/verify", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		rawURL, site, selfHosted, err := parseUniFiBaseForm(r)
		if err != nil {
			session.mu.Lock()
			session.notice = ""
			session.errMsg = err.Error()
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}

		apiKeyInput := strings.TrimSpace(r.FormValue("unifi_api_key"))
		manualFP := strings.TrimSpace(r.FormValue("cert_sha256"))
		confirmChecked := r.FormValue("confirm_cert") == "on" || r.FormValue("confirm_cert") == "true" || r.FormValue("confirm_cert") == "1"

		session.mu.Lock()
		if rawURL != session.unifiURL {
			session.probedCert = nil
			session.certConfirmed = false
			session.unifiVerified = false
			session.unifiClients = nil
		}
		session.unifiURL = rawURL
		session.unifiSite = site
		session.unifiSelfHosted = selfHosted
		if apiKeyInput != "" {
			session.unifiAPIKey = apiKeyInput
		}
		apiKey := session.unifiAPIKey
		probed := session.probedCert
		session.notice = ""

		var pin string
		switch {
		case manualFP != "":
			norm, nErr := config.NormalizeFingerprint(manualFP)
			if nErr != nil {
				session.errMsg = "Invalid certificate SHA-256 fingerprint: " + nErr.Error()
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
			pin = formatColonFingerprint(norm)
			session.certSHA256 = pin
			session.certConfirmed = true
		case probed != nil:
			if probed.SelfSigned && !confirmChecked {
				session.errMsg = "Confirm that the probed self-signed TLS certificate fingerprint matches your UniFi console."
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
			if confirmChecked {
				pin = probed.SHA256
				session.certSHA256 = pin
				session.certConfirmed = true
			}
		}

		if apiKey == "" {
			session.errMsg = "Enter your local UniFi API key (X-API-KEY)."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		session.mu.Unlock()

		if setup.VerifyUniFi == nil {
			session.mu.Lock()
			session.errMsg = "UniFi verification is unavailable."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		res, err := setup.VerifyUniFi(r.Context(), rawURL, site, selfHosted, pin, apiKey)
		session.mu.Lock()
		if err != nil {
			session.unifiVerified = false
			session.unifiVersion = ""
			session.unifiClients = nil
			session.errMsg = "UniFi verification failed: " + err.Error()
		} else {
			session.unifiVerified = true
			session.unifiVersion = res.ApplicationVersion
			session.unifiClients = append([]UniFiClientOption(nil), res.Clients...)
			if session.unifiVPNClient == "" && len(res.Clients) > 0 {
				session.unifiVPNClient = res.Clients[0].Name
			}
			session.errMsg = ""
			session.notice = fmt.Sprintf("Connected to UniFi Network %s.", res.ApplicationVersion)
			session.step = 2
		}
		session.mu.Unlock()
		renderSetup(w, r)
	}))

	mux.HandleFunc("POST /setup/pia/verify", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		username := strings.TrimSpace(r.FormValue("pia_username"))
		passwordInput := r.FormValue("pia_password")

		session.mu.Lock()
		if !session.unifiVerified {
			session.errMsg = "Verify your UniFi connection first."
			session.step = 1
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		if username != "" {
			session.piaUsername = username
		}
		if passwordInput != "" {
			session.piaPassword = passwordInput
		}
		user := session.piaUsername
		pass := session.piaPassword
		session.notice = ""
		if user == "" || pass == "" {
			session.errMsg = "Enter both your PIA username and password."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		session.mu.Unlock()

		if setup.VerifyPIA == nil {
			session.mu.Lock()
			session.errMsg = "PIA verification is unavailable."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		regions, err := setup.VerifyPIA(r.Context(), user, pass)
		session.mu.Lock()
		if err != nil {
			session.piaVerified = false
			session.regions = nil
			session.errMsg = "PIA verification failed: " + err.Error()
		} else {
			sorted := append([]RegionOption(nil), regions...)
			sort.Slice(sorted, func(i, j int) bool {
				if sorted[i].Name != sorted[j].Name {
					return sorted[i].Name < sorted[j].Name
				}
				return sorted[i].ID < sorted[j].ID
			})
			session.piaVerified = true
			session.regions = sorted
			if len(session.selected) == 0 {
				for _, reg := range sorted {
					if reg.ID == "us_east" {
						session.selected["us_east"] = true
						break
					}
				}
			}
			session.errMsg = ""
			session.notice = fmt.Sprintf("PIA credentials verified. Select one or more WireGuard regions (%d available).", len(sorted))
			session.step = 2
		}
		session.mu.Unlock()
		renderSetup(w, r)
	}))

	mux.HandleFunc("POST /setup/pia/select", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		rawDNS := strings.TrimSpace(r.FormValue("pia_dns"))
		if rawDNS != "" {
			normDNS, err := config.ValidateDNSList(rawDNS)
			if err != nil {
				session.mu.Lock()
				session.notice = ""
				session.errMsg = "Invalid PIA DNS override: " + err.Error()
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
			rawDNS = normDNS
		}

		chosen := map[string]bool{}
		for _, id := range r.Form["pia_regions"] {
			trimmed := strings.TrimSpace(id)
			if trimmed != "" {
				chosen[trimmed] = true
			}
		}
		if custom := strings.TrimSpace(r.FormValue("pia_regions_custom")); custom != "" {
			for _, part := range strings.Split(custom, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed != "" {
					chosen[trimmed] = true
				}
			}
		}

		session.mu.Lock()
		session.notice = ""
		if !session.piaVerified {
			session.errMsg = "Verify your PIA credentials before selecting regions."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		if len(chosen) == 0 {
			session.errMsg = "Select at least one PIA WireGuard region."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		session.selected = chosen
		session.piaDNS = rawDNS
		session.errMsg = ""
		session.step = 3
		session.mu.Unlock()
		renderSetup(w, r)
	}))

	mux.HandleFunc("POST /setup/complete", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		clientName := strings.TrimSpace(r.FormValue("unifi_vpn_client"))
		notifyURLInput := strings.TrimSpace(r.FormValue("notify_url"))
		notifyFormat := strings.ToLower(strings.TrimSpace(r.FormValue("notify_format")))
		if notifyFormat == "" {
			notifyFormat = config.DefaultNotifyFormat
		}
		action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
		if action == "" {
			action = "export"
		}

		if notifyURLInput != "" {
			u, err := url.Parse(notifyURLInput)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				session.mu.Lock()
				session.notice = ""
				session.errMsg = "Invalid webhook URL: must be an http:// or https:// URL."
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
		}

		session.mu.Lock()
		session.notice = ""
		if !session.unifiVerified || !session.piaVerified || len(session.selected) == 0 {
			session.errMsg = "Complete Steps 1 and 2 before finishing setup."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		if clientName != "" {
			session.unifiVPNClient = clientName
		}
		if notifyURLInput != "" {
			session.notifyURL = notifyURLInput
		}
		session.notifyFormat = notifyFormat
		if session.unifiVPNClient == "" {
			session.errMsg = "Select or enter the target UniFi WireGuard VPN client name or _id."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		sc := session.savedConfigLocked()
		session.mu.Unlock()

		if _, err := config.ValidateSavedConfig(sc, func(string) string { return "" }); err != nil {
			session.mu.Lock()
			session.errMsg = "Configuration validation failed: " + err.Error()
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}

		switch action {
		case "export":
			envText := config.FormatEnvExport(sc)
			composeText := config.FormatComposeExport(sc)
			session.mu.Lock()
			session.exportEnv = envText
			session.exportCompose = composeText
			session.errMsg = ""
			session.notice = "Generated redacted .env and Compose snippets. Fill in the secret placeholders before deploying."
			session.step = 3
			session.mu.Unlock()
			renderSetup(w, r)
			return

		case "persist":
			if setup.CanPersist == nil || !setup.CanPersist() || setup.SaveAndActivate == nil {
				session.mu.Lock()
				session.errMsg = "Config directory is not writable (container is read-only or /config is not mounted). Use Export instead."
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
			if err := setup.SaveAndActivate(r.Context(), sc); err != nil {
				if errors.Is(err, errSetupAlreadyConfigured) {
					session.wipeSecrets()
					http.NotFound(w, r)
					return
				}
				session.mu.Lock()
				session.errMsg = "Failed to save and activate configuration: " + err.Error()
				session.mu.Unlock()
				renderSetup(w, r)
				return
			}
			session.wipeSecrets()
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("Vary", "HX-Request")
				w.Header().Set("HX-Redirect", "/")
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return

		default:
			session.mu.Lock()
			session.errMsg = "Unknown setup action."
			session.mu.Unlock()
			renderSetup(w, r)
		}
	}))

	mux.HandleFunc("POST /setup/unifi/create-client", guardSetup(func(w http.ResponseWriter, r *http.Request) {
		name, err := unifi.ValidateClientName(r.FormValue("new_client_name"))
		if err != nil {
			session.mu.Lock()
			session.notice = ""
			session.errMsg = "Invalid VPN client name: " + err.Error()
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}

		session.mu.Lock()
		session.notice = ""
		if !session.unifiVerified || !session.piaVerified || len(session.selected) == 0 {
			session.errMsg = "Complete Steps 1 and 2 before creating a UniFi WireGuard client."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}
		opts := CreateClientOptions{
			ClientName:      name,
			UniFiURL:        session.unifiURL,
			UniFiSite:       session.unifiSite,
			UniFiSelfHosted: session.unifiSelfHosted,
			UniFiCertSHA256: session.certSHA256,
			UniFiAPIKey:     session.unifiAPIKey,
			PIAUsername:     session.piaUsername,
			PIAPassword:     session.piaPassword,
			PIARegions:      session.selectedListLocked(),
			PIADNS:          session.piaDNS,
		}
		session.mu.Unlock()

		if setup.CreateUniFiClient == nil {
			session.mu.Lock()
			session.errMsg = "Creating a UniFi WireGuard client is unavailable."
			session.mu.Unlock()
			renderSetup(w, r)
			return
		}

		res, err := setup.CreateUniFiClient(r.Context(), opts)
		session.mu.Lock()
		if err != nil {
			session.errMsg = "Failed to create UniFi WireGuard client: " + err.Error()
		} else {
			session.unifiClients = append(session.unifiClients, res.Client)
			session.unifiVPNClient = res.Client.Name
			session.clientCreated = true
			session.errMsg = ""
			session.notice = fmt.Sprintf("Created WireGuard client %q (%s) connected to %s (%s). Remember to attach Policy-Based Routes in UniFi Network.",
				res.Client.Name, res.Client.ID, res.ServerCN, res.Endpoint)
			session.step = 3
		}
		session.mu.Unlock()
		renderSetup(w, r)
	}))
}

var errSetupAlreadyConfigured = errors.New("daemon is already configured")

// ErrSetupAlreadyConfigured is returned by SaveAndActivate when the daemon has already been configured.
func ErrSetupAlreadyConfigured() error {
	return errSetupAlreadyConfigured
}

func parseUniFiBaseForm(r *http.Request) (string, string, bool, error) {
	rawURL := strings.TrimSpace(r.FormValue("unifi_url"))
	if rawURL == "" {
		return "", "", false, errors.New("Enter your UniFi OS console HTTPS URL (for example, https://192.168.1.1).")
	}
	normalized, err := config.ValidateUniFiURL(rawURL)
	if err != nil {
		return "", "", false, fmt.Errorf("Invalid UniFi URL: %s", err.Error())
	}
	site := strings.TrimSpace(r.FormValue("unifi_site"))
	if site == "" {
		site = config.DefaultUniFiSite
	}
	if err := config.ValidateSite(site); err != nil {
		return "", "", false, fmt.Errorf("Invalid UniFi site: %s", err.Error())
	}
	selfHosted := r.FormValue("unifi_self_hosted") == "on" || r.FormValue("unifi_self_hosted") == "true" || r.FormValue("unifi_self_hosted") == "1"
	return normalized, site, selfHosted, nil
}

func formatColonFingerprint(upperHex string) string {
	var parts []string
	for i := 0; i+1 < len(upperHex); i += 2 {
		parts = append(parts, upperHex[i:i+2])
	}
	return strings.Join(parts, ":")
}
