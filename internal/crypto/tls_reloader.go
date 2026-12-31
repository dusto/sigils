package crypto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PreparedServerTLS holds a validated, immutable server TLS snapshot ready to be
// atomically published into a ServerTLSReloader without re-reading files from disk (S-0013 R2, R3).
type PreparedServerTLS struct {
	opts             TLSOptions
	cfg              *tls.Config
	fingerprint      string
	leafNotAfter     time.Time
	clientCANotAfter time.Time
}

// ServerTLSReloader atomically hot-reloads server TLS keypairs and mTLS client CA bundles
// via tls.Config.GetConfigForClient while preserving TLS 1.3 + hybrid PQC (S-0002 R1, S-0013 R2).
type ServerTLSReloader struct {
	mu          sync.Mutex
	opts        TLSOptions
	fingerprint string
	logger      *slog.Logger

	current          atomic.Pointer[tls.Config]
	leafNotAfter     atomic.Int64 // UnixNano; 0 if unset
	clientCANotAfter atomic.Int64 // UnixNano; 0 if unset
}

// PrepareServerTLS loads and validates TLS options from disk once into an immutable snapshot
// that can be published later via ServerTLSReloader.ApplyPrepared.
func PrepareServerTLS(opts TLSOptions) (*PreparedServerTLS, error) {
	return PrepareServerTLSContext(context.Background(), opts)
}

// PrepareServerTLSContext loads and validates TLS options from disk once into an immutable snapshot,
// retrying briefly for transient non-atomic cert/key rotations while respecting ctx cancellation.
func PrepareServerTLSContext(ctx context.Context, opts TLSOptions) (*PreparedServerTLS, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normalized := normalizeServerTLSOptions(opts)
	backoffs := []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		raw, err := readServerTLSFiles(normalized)
		if err != nil {
			lastErr = err
			if attempt < len(backoffs)-1 {
				continue
			}
			return nil, lastErr
		}
		snap, err := buildPreparedServerTLS(normalized, raw)
		if err != nil {
			lastErr = err
			if attempt < len(backoffs)-1 {
				continue
			}
			return nil, lastErr
		}
		return snap, nil
	}
	return nil, lastErr
}

// PrepareServerTLSFromBytes validates and builds an immutable server TLS snapshot from
// pre-read file bytes without reopening files on disk (S-0013 R2, R3).
func PrepareServerTLSFromBytes(opts TLSOptions, certBytes, keyBytes, caBytes []byte) (*PreparedServerTLS, error) {
	normalized := normalizeServerTLSOptions(opts)
	raw, err := buildRawServerTLSFiles(normalized, certBytes, keyBytes, caBytes)
	if err != nil {
		return nil, err
	}
	return buildPreparedServerTLS(normalized, raw)
}

// NewServerTLSReloaderFromPrepared creates a ServerTLSReloader initialized directly from
// a previously validated PreparedServerTLS snapshot without re-reading disk.
func NewServerTLSReloaderFromPrepared(snap *PreparedServerTLS, logger *slog.Logger) (*ServerTLSReloader, error) {
	if snap == nil || snap.cfg == nil {
		return nil, errors.New("prepared server TLS snapshot is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	r := &ServerTLSReloader{
		opts:   normalizeServerTLSOptions(snap.opts),
		logger: logger,
	}
	r.storeStateLocked(snap.cfg, snap.fingerprint, snap.leafNotAfter, snap.clientCANotAfter)
	return r, nil
}

// NewServerTLSReloader loads and validates the initial TLS/mTLS configuration and returns a reloader
// whose TLSConfig() can be passed directly to net/http.Server.
func NewServerTLSReloader(opts TLSOptions, logger *slog.Logger) (*ServerTLSReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	normalized := normalizeServerTLSOptions(opts)
	raw, err := readServerTLSFiles(normalized)
	if err != nil {
		return nil, err
	}
	snap, err := buildPreparedServerTLS(normalized, raw)
	if err != nil {
		return nil, err
	}
	r := &ServerTLSReloader{
		opts:   normalized,
		logger: logger,
	}
	r.storeStateLocked(snap.cfg, snap.fingerprint, snap.leafNotAfter, snap.clientCANotAfter)
	return r, nil
}

// TLSConfig returns a *tls.Config suitable for http.Server.TLSConfig.
// Every new handshake uses GetConfigForClient to fetch the latest immutable *tls.Config
// snapshot (covering server certificate, mTLS ClientCAs, ClientAuth, PQC curves, and ALPN).
func (r *ServerTLSReloader) TLSConfig() *tls.Config {
	cur := r.current.Load()
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(cur.CurvePreferences),
		NextProtos:       slices.Clone(cur.NextProtos),
		GetConfigForClient: func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			return r.current.Load(), nil
		},
	}
}

// WatchedFiles returns the deduplicated file paths currently backed by this reloader.
func (r *ServerTLSReloader) WatchedFiles() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := make(map[string]struct{}, 3)
	var out []string
	for _, p := range []string{r.opts.CertFile, r.opts.KeyFile, r.opts.ClientCAFile} {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// LeafNotAfter returns the current server leaf certificate NotAfter timestamp (zero if unavailable).
func (r *ServerTLSReloader) LeafNotAfter() time.Time {
	ns := r.leafNotAfter.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// ClientCANotAfter returns the earliest NotAfter timestamp across loaded mTLS client CA certs (zero if none).
func (r *ServerTLSReloader) ClientCANotAfter() time.Time {
	ns := r.clientCANotAfter.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// Reload checks whether the on-disk cert/key/client-CA bytes changed and atomically swaps
// the active *tls.Config when they did. On error, the last-known-good *tls.Config stays active (S-0013 R2).
func (r *ServerTLSReloader) Reload() (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadLocked(r.opts)
}

// UpdateOptions updates TLS options (file paths, PQCOnly, RequireClientC) and reloads immediately.
// If loading the new options fails, previous options and the last-known-good *tls.Config remain active.
func (r *ServerTLSReloader) UpdateOptions(opts TLSOptions) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	normalized := normalizeServerTLSOptions(opts)
	reloaded, err := r.reloadLocked(normalized)
	if err != nil {
		return false, err
	}
	r.opts = normalized
	return reloaded, nil
}

// ApplyPrepared atomically publishes a previously validated PreparedServerTLS snapshot
// and updates the reloader's active options and watched file paths without re-reading disk (S-0013 R2, R3).
// It returns true when the active TLS configuration fingerprint changed.
func (r *ServerTLSReloader) ApplyPrepared(snap *PreparedServerTLS) bool {
	if snap == nil || snap.cfg == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := snap.fingerprint != r.fingerprint
	r.opts = normalizeServerTLSOptions(snap.opts)
	if !changed {
		return false
	}
	r.storeStateLocked(snap.cfg, snap.fingerprint, snap.leafNotAfter, snap.clientCANotAfter)
	return true
}

func (r *ServerTLSReloader) storeStateLocked(cfg *tls.Config, fp string, leafExp, caExp time.Time) {
	r.current.Store(cfg)
	r.fingerprint = fp
	if !leafExp.IsZero() {
		r.leafNotAfter.Store(leafExp.UnixNano())
	} else {
		r.leafNotAfter.Store(0)
	}
	if !caExp.IsZero() {
		r.clientCANotAfter.Store(caExp.UnixNano())
	} else {
		r.clientCANotAfter.Store(0)
	}
}

func (r *ServerTLSReloader) reloadLocked(opts TLSOptions) (bool, error) {
	backoffs := []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		raw, err := readServerTLSFiles(opts)
		if err != nil {
			lastErr = err
			continue
		}
		if raw.fingerprint == r.fingerprint {
			return false, nil
		}
		snap, err := buildPreparedServerTLS(opts, raw)
		if err != nil {
			lastErr = err
			if attempt < len(backoffs)-1 {
				continue
			}
			return false, lastErr
		}
		r.storeStateLocked(snap.cfg, snap.fingerprint, snap.leafNotAfter, snap.clientCANotAfter)
		return true, nil
	}
	return false, lastErr
}

func normalizeServerTLSOptions(opts TLSOptions) TLSOptions {
	cp := opts
	if len(cp.NextProtos) == 0 {
		cp.NextProtos = []string{"h2", "http/1.1"}
	} else {
		cp.NextProtos = slices.Clone(cp.NextProtos)
	}
	return cp
}

type rawServerTLSFiles struct {
	hasCertFile bool
	certBytes   []byte
	keyBytes    []byte
	hasClientCA bool
	caBytes     []byte
	fingerprint string
}

func readServerTLSFiles(opts TLSOptions) (rawServerTLSFiles, error) {
	hasCertFile := opts.CertFile != ""
	hasKeyFile := opts.KeyFile != ""
	if hasCertFile != hasKeyFile {
		return rawServerTLSFiles{}, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
	}

	var certBytes, keyBytes, caBytes []byte
	if hasCertFile {
		var err error
		certBytes, err = os.ReadFile(opts.CertFile)
		if err != nil {
			return rawServerTLSFiles{}, fmt.Errorf("read server TLS cert %s: %w", opts.CertFile, err)
		}
		keyBytes, err = os.ReadFile(opts.KeyFile)
		if err != nil {
			return rawServerTLSFiles{}, fmt.Errorf("read server TLS key %s: %w", opts.KeyFile, err)
		}
	}
	if opts.ClientCAFile != "" {
		var err error
		caBytes, err = os.ReadFile(opts.ClientCAFile)
		if err != nil {
			return rawServerTLSFiles{}, fmt.Errorf("read client CA file %s: %w", opts.ClientCAFile, err)
		}
	}
	return buildRawServerTLSFiles(opts, certBytes, keyBytes, caBytes)
}

func buildRawServerTLSFiles(opts TLSOptions, certBytes, keyBytes, caBytes []byte) (rawServerTLSFiles, error) {
	hasCertFile := opts.CertFile != ""
	hasKeyFile := opts.KeyFile != ""
	if hasCertFile != hasKeyFile {
		return rawServerTLSFiles{}, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
	}

	raw := rawServerTLSFiles{
		hasCertFile: hasCertFile,
	}

	var b strings.Builder
	fmt.Fprintf(&b, "pqc=%t|req=%t|protos=%s|", opts.PQCOnly, opts.RequireClientC, strings.Join(opts.NextProtos, ","))
	if hasCertFile {
		raw.certBytes = certBytes
		raw.keyBytes = keyBytes
		b.WriteString("cert=")
		b.WriteString(SHA384Hex(certBytes))
		b.WriteByte('|')
		b.WriteString("key=")
		b.WriteString(SHA384Hex(keyBytes))
		b.WriteByte('|')
	}
	if opts.ClientCAFile != "" {
		raw.hasClientCA = true
		raw.caBytes = caBytes
		b.WriteString("ca=")
		b.WriteString(SHA384Hex(caBytes))
		b.WriteByte('|')
	} else if len(opts.ClientCAPEM) > 0 {
		raw.hasClientCA = true
		raw.caBytes = opts.ClientCAPEM
		b.WriteString("capem=")
		b.WriteString(SHA384Hex(opts.ClientCAPEM))
		b.WriteByte('|')
	}
	raw.fingerprint = SHA384Hex([]byte(b.String()))
	return raw, nil
}

func buildPreparedServerTLS(opts TLSOptions, raw rawServerTLSFiles) (*PreparedServerTLS, error) {
	buildOpts := opts
	buildOpts.CertFile = ""
	buildOpts.KeyFile = ""
	buildOpts.ClientCAFile = ""
	buildOpts.ClientCAPEM = nil

	var leafNotAfter, caNotAfter time.Time
	switch {
	case raw.hasCertFile:
		if len(bytes.TrimSpace(raw.certBytes)) == 0 {
			return nil, fmt.Errorf("read server TLS cert %s: file is empty", opts.CertFile)
		}
		if len(bytes.TrimSpace(raw.keyBytes)) == 0 {
			return nil, fmt.Errorf("read server TLS key %s: file is empty", opts.KeyFile)
		}
		if _, _, cErr := parseStrictCertPool(raw.certBytes); cErr != nil {
			return nil, fmt.Errorf("parse server TLS cert %s: %w", opts.CertFile, cErr)
		}
		pair, pErr := tls.X509KeyPair(raw.certBytes, raw.keyBytes)
		if pErr != nil {
			return nil, fmt.Errorf("load server TLS keypair: %w", pErr)
		}
		buildOpts.Certificates = []tls.Certificate{pair}
		leafNotAfter = extractLeafNotAfter(pair)
	case len(buildOpts.Certificates) > 0:
		leafNotAfter = extractLeafNotAfter(buildOpts.Certificates[0])
	default:
		return nil, errors.New("incomplete TLS configuration: server certificate and private key are required")
	}

	if raw.hasClientCA {
		if len(bytes.TrimSpace(raw.caBytes)) == 0 {
			if opts.ClientCAFile != "" {
				return nil, fmt.Errorf("read client CA file %s: file is empty", opts.ClientCAFile)
			}
			return nil, errors.New("parse client CA PEM: no certificates found")
		}
		var caErr error
		_, caNotAfter, caErr = parseStrictCertPool(raw.caBytes)
		if caErr != nil {
			return nil, fmt.Errorf("parse client CA PEM: %w", caErr)
		}
		buildOpts.ClientCAPEM = raw.caBytes
	}
	if opts.RequireClientC && len(bytes.TrimSpace(buildOpts.ClientCAPEM)) == 0 {
		return nil, errors.New("invalid TLS configuration: client certificate authentication requires a non-empty client CA bundle")
	}

	cfg, err := NewServerTLSConfig(buildOpts)
	if err != nil {
		return nil, err
	}

	return &PreparedServerTLS{
		opts:             opts,
		cfg:              cfg,
		fingerprint:      raw.fingerprint,
		leafNotAfter:     leafNotAfter,
		clientCANotAfter: caNotAfter,
	}, nil
}

func extractLeafNotAfter(cert tls.Certificate) time.Time {
	if cert.Leaf != nil {
		return cert.Leaf.NotAfter.UTC()
	}
	if len(cert.Certificate) == 0 {
		return time.Time{}
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return parsed.NotAfter.UTC()
}
