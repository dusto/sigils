package boothttp

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// Options configures the optional, disabled-by-default Boot HTTP server (S-0003 R2).
type Options struct {
	Enabled           bool
	ListenAddr        string
	CIDRAllowlist     []string
	ProvisioningToken string
	AutoDiscover      bool
}

// Handler implements the minimal stdlib net/http Boot HTTP server (GET /machineconfig, GET /healthz).
type Handler struct {
	store             store.Store
	engine            *talos.Engine
	allowedPrefixes   []netip.Prefix
	provisioningToken string
	autoDiscover      bool
	mux               *http.ServeMux
}

// NewHandler constructs the Boot HTTP handler and validates any configured CIDR allowlists.
func NewHandler(s store.Store, engine *talos.Engine, opts Options) (*Handler, error) {
	prefixes := make([]netip.Prefix, 0, len(opts.CIDRAllowlist))
	for _, cidr := range opts.CIDRAllowlist {
		c := strings.TrimSpace(cidr)
		if c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid boot CIDR allowlist entry %q: %w", c, err)
		}
		prefixes = append(prefixes, p)
	}

	h := &Handler{
		store:             s,
		engine:            engine,
		allowedPrefixes:   prefixes,
		provisioningToken: opts.ProvisioningToken,
		autoDiscover:      opts.AutoDiscover,
		mux:               http.NewServeMux(),
	}
	h.mux.HandleFunc("GET /machineconfig", h.handleMachineConfig)
	h.mux.HandleFunc("GET /healthz", h.handleHealthz)
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := h.store.Ping(r.Context()); err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (h *Handler) handleMachineConfig(w http.ResponseWriter, r *http.Request) {
	// 1. Optional CIDR allowlist guard.
	if len(h.allowedPrefixes) > 0 && !h.isAllowedIP(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	q := r.URL.Query()

	// 2. Optional global provisioning token guard.
	if h.provisioningToken != "" {
		tok := r.Header.Get("X-Sigils-Provisioning-Token")
		if tok == "" {
			tok = q.Get("provisioning_token")
		}
		if !sigilscrypto.VerifySHA384([]byte(tok), sigilscrypto.SHA384Hex([]byte(h.provisioningToken))) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	// 3. MachinePool lookup (?pool=<name>&token=<tok>).
	if poolName := strings.TrimSpace(q.Get("pool")); poolName != "" {
		token := q.Get("token")
		if token == "" {
			token = r.Header.Get("X-Sigils-Pool-Token")
		}
		h.servePoolConfig(w, r, poolName, token)
		return
	}

	// 4. Multi-identifier lookup (?uuid=, ?mac=, ?fqdn=, ?instance_id=, ?provider_id=, ?serial=).
	lookups := [][2]string{
		{"smbios_uuid", q.Get("uuid")},
		{"mac", q.Get("mac")},
		{"fqdn", q.Get("fqdn")},
		{"instance_id", q.Get("instance_id")},
		{"provider_id", q.Get("provider_id")},
		{"serial", q.Get("serial")},
	}
	var provided [][2]string
	for _, kv := range lookups {
		if strings.TrimSpace(kv[1]) != "" {
			provided = append(provided, kv)
		}
	}
	if len(provided) == 0 {
		http.Error(w, "at least one lookup identifier or pool+token is required", http.StatusBadRequest)
		return
	}

	var matched *store.Machine
	for _, kv := range provided {
		m, err := h.store.FindMachineByIdentifier(r.Context(), kv[0], kv[1])
		if err == nil {
			matched = m
			break
		}
		if !errors.Is(err, store.ErrNotFound) {
			http.Error(w, "lookup failed", http.StatusInternalServerError)
			return
		}
	}

	if matched == nil {
		if h.autoDiscover {
			h.recordDiscovered(r, provided)
		}
		http.Error(w, "machine not found", http.StatusNotFound)
		return
	}

	if matched.ProvisioningState == "pending_enrichment" || matched.ClusterID == nil || *matched.ClusterID == "" {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "machine pending enrichment or cluster assignment", http.StatusServiceUnavailable)
		return
	}

	res, err := h.engine.RenderMachineConfig(r.Context(), matched.ID)
	if err != nil {
		http.Error(w, "failed to render machine configuration", http.StatusInternalServerError)
		return
	}

	// Mark machine as bootstrap_applied once initial config is served to a booting node.
	if matched.SyncStatus == "" || matched.SyncStatus == "pending_bootstrap" {
		matched.SyncStatus = "bootstrap_applied"
		matched.DesiredConfigHash = res.DesiredConfigHash
		_ = h.store.UpdateMachine(r.Context(), matched)
	}

	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("X-Sigils-Config-Hash", res.DesiredConfigHash)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.YAML)
}

func (h *Handler) servePoolConfig(w http.ResponseWriter, r *http.Request, poolName, token string) {
	pool, err := h.store.GetMachinePoolByName(r.Context(), poolName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "pool not found", http.StatusNotFound)
			return
		}
		http.Error(w, "pool lookup failed", http.StatusInternalServerError)
		return
	}
	if pool.BootstrapTokenHash != "" {
		if !verifyPoolToken(token, pool.BootstrapTokenHash) {
			http.Error(w, "invalid pool token", http.StatusUnauthorized)
			return
		}
	}
	res, err := h.engine.RenderPoolConfig(r.Context(), pool.ID)
	if err != nil {
		http.Error(w, "failed to render pool configuration", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("X-Sigils-Config-Hash", res.DesiredConfigHash)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.YAML)
}

func verifyPoolToken(rawToken, storedHash string) bool {
	if rawToken == "" {
		return false
	}
	if strings.HasPrefix(storedHash, "$argon2id$") {
		ok, err := sigilscrypto.VerifyTokenArgon2id(rawToken, storedHash)
		return err == nil && ok
	}
	if strings.HasPrefix(storedHash, "sha384:") {
		return sigilscrypto.VerifySHA384([]byte(rawToken), storedHash)
	}
	return false
}

func (h *Handler) recordDiscovered(r *http.Request, provided [][2]string) {
	ids := make([]store.MachineIdentifier, 0, len(provided))
	nameSuffix := ""
	fqdn := ""
	for _, kv := range provided {
		k, v := store.NormalizeIdentifier(kv[0], kv[1])
		ids = append(ids, store.MachineIdentifier{Kind: k, Value: v})
		if nameSuffix == "" {
			nameSuffix = v
		}
		if k == "fqdn" {
			fqdn = v
		}
	}
	name := "discovered-" + strings.NewReplacer(":", "-", "/", "-").Replace(nameSuffix)
	_ = h.store.CreateMachine(r.Context(), &store.Machine{
		Name:              name,
		FQDN:              fqdn,
		ProvisioningState: "discovered",
		Identifiers:       ids,
	})
}

func (h *Handler) isAllowedIP(remoteAddr string) bool {
	host := remoteAddr
	if hPart, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = hPart
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, p := range h.allowedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
