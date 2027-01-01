package boothttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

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

type runtimeOptions struct {
	allowedPrefixes   []netip.Prefix
	provisioningToken string
	autoDiscover      bool
}

// Handler implements the minimal stdlib net/http Boot HTTP server (GET /machineconfig, GET /healthz, GET /readyz).
type Handler struct {
	store      store.Store
	engine     *talos.Engine
	opts       atomic.Pointer[runtimeOptions]
	readyCheck atomic.Pointer[func(context.Context) error]
	mux        *http.ServeMux
}

// NewHandler constructs the Boot HTTP handler and validates any configured CIDR allowlists.
func NewHandler(s store.Store, engine *talos.Engine, opts Options) (*Handler, error) {
	rt, err := compileRuntimeOptions(opts)
	if err != nil {
		return nil, err
	}

	h := &Handler{
		store:  s,
		engine: engine,
		mux:    http.NewServeMux(),
	}
	h.opts.Store(rt)
	h.mux.HandleFunc("GET /machineconfig", h.handleMachineConfig)
	h.mux.HandleFunc("GET /healthz", h.handleHealthz)
	h.mux.HandleFunc("GET /readyz", h.handleReadyz)
	return h, nil
}

func compileRuntimeOptions(opts Options) (*runtimeOptions, error) {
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
	return &runtimeOptions{
		allowedPrefixes:   prefixes,
		provisioningToken: opts.ProvisioningToken,
		autoDiscover:      opts.AutoDiscover,
	}, nil
}

// UpdateOptions validates and atomically swaps Boot HTTP runtime guard options (S-0013 R3).
func (h *Handler) UpdateOptions(opts Options) error {
	rt, err := compileRuntimeOptions(opts)
	if err != nil {
		return err
	}
	h.opts.Store(rt)
	return nil
}

// SetReadyCheck configures a custom readiness probe callback (e.g. server drain state + store ping).
func (h *Handler) SetReadyCheck(fn func(context.Context) error) {
	if fn == nil {
		h.readyCheck.Store(nil)
		return
	}
	h.readyCheck.Store(&fn)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := h.store.Ping(pingCtx); err != nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (h *Handler) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if fnPtr := h.readyCheck.Load(); fnPtr != nil && *fnPtr != nil {
		if err := (*fnPtr)(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	h.handleHealthz(w, r)
}

func (h *Handler) handleMachineConfig(w http.ResponseWriter, r *http.Request) {
	rt := h.opts.Load()

	// 1. Optional CIDR allowlist guard.
	if len(rt.allowedPrefixes) > 0 && !isAllowedIP(rt.allowedPrefixes, r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	q := r.URL.Query()

	// 2. Optional global provisioning token guard.
	if rt.provisioningToken != "" {
		tok := r.Header.Get("X-Sigils-Provisioning-Token")
		if tok == "" {
			tok = q.Get("provisioning_token")
		}
		if !sigilscrypto.VerifySHA384([]byte(tok), sigilscrypto.SHA384Hex([]byte(rt.provisioningToken))) {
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
		if rt.autoDiscover {
			h.recordDiscovered(r, provided)
		}
		http.Error(w, "machine not found", http.StatusNotFound)
		return
	}

	const maxRenderAttempts = 3
	var res *talos.RenderResult
	for range maxRenderAttempts {
		if matched.ProvisioningState == "pending_enrichment" || matched.ClusterID == nil || *matched.ClusterID == "" {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "machine pending enrichment or cluster assignment", http.StatusServiceUnavailable)
			return
		}
		expectedCluster := *matched.ClusterID
		expectedRole := matched.Role

		rendered, err := h.engine.RenderMachineConfig(r.Context(), matched.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.Error(w, "machine not found", http.StatusNotFound)
				return
			}
			if cur, gErr := h.store.GetMachine(r.Context(), matched.ID); gErr == nil {
				if cur.ProvisioningState == "pending_enrichment" || cur.ClusterID == nil || *cur.ClusterID == "" {
					w.Header().Set("Retry-After", "5")
					http.Error(w, "machine pending enrichment or cluster assignment", http.StatusServiceUnavailable)
					return
				}
			} else if errors.Is(gErr, store.ErrNotFound) {
				http.Error(w, "machine not found", http.StatusNotFound)
				return
			}
			http.Error(w, "failed to render machine configuration", http.StatusInternalServerError)
			return
		}

		// Re-read inside a transaction to confirm membership still matches the rendered config
		// (rerendering or aborting rather than serving obsolete cluster YAML) and conditionally
		// transition pending_bootstrap -> bootstrap_applied without rolling back
		// operation_generation or erasing an active applying_owner claim.
		var (
			retryMachine *store.Machine
			notFound     bool
			pending      bool
		)
		txErr := h.store.WithTx(r.Context(), func(tx store.Store) error {
			cur, gErr := tx.GetMachine(r.Context(), matched.ID)
			if gErr != nil {
				if errors.Is(gErr, store.ErrNotFound) {
					notFound = true
					return nil
				}
				return gErr
			}
			if cur.ProvisioningState == "pending_enrichment" || cur.ClusterID == nil || *cur.ClusterID == "" {
				pending = true
				return nil
			}
			if *cur.ClusterID != expectedCluster || cur.Role != expectedRole ||
				(rendered.ClusterID != "" && rendered.ClusterID != *cur.ClusterID) ||
				(rendered.Role != "" && rendered.Role != cur.Role) {
				retryMachine = cur
				return nil
			}
			if cur.ApplyingOwner == "" && (cur.SyncStatus == "" || cur.SyncStatus == "pending_bootstrap") {
				cur.SyncStatus = "bootstrap_applied"
				cur.DesiredConfigHash = rendered.DesiredConfigHash
				cur.OperationGeneration++
				return tx.UpdateMachine(r.Context(), cur)
			}
			return nil
		})
		if txErr != nil {
			http.Error(w, "failed to confirm machine bootstrap state", http.StatusInternalServerError)
			return
		}
		if notFound {
			http.Error(w, "machine not found", http.StatusNotFound)
			return
		}
		if pending {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "machine pending enrichment or cluster assignment", http.StatusServiceUnavailable)
			return
		}
		if retryMachine != nil {
			matched = retryMachine
			continue
		}
		res = rendered
		break
	}
	if res == nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "machine cluster membership changed concurrently; retry", http.StatusServiceUnavailable)
		return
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

func isAllowedIP(allowedPrefixes []netip.Prefix, remoteAddr string) bool {
	host := remoteAddr
	if hPart, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = hPart
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, p := range allowedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
