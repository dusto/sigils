package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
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

// NewServerTLSReloader loads and validates the initial TLS/mTLS configuration and returns a reloader
// whose TLSConfig() can be passed directly to net/http.Server.
func NewServerTLSReloader(opts TLSOptions, logger *slog.Logger) (*ServerTLSReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	normalized := normalizeServerTLSOptions(opts)
	cfg, fp, leafExp, caExp, err := loadServerTLSState(normalized)
	if err != nil {
		return nil, err
	}
	r := &ServerTLSReloader{
		opts:        normalized,
		fingerprint: fp,
		logger:      logger,
	}
	r.current.Store(cfg)
	if !leafExp.IsZero() {
		r.leafNotAfter.Store(leafExp.UnixNano())
	}
	if !caExp.IsZero() {
		r.clientCANotAfter.Store(caExp.UnixNano())
	}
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

func (r *ServerTLSReloader) reloadLocked(opts TLSOptions) (bool, error) {
	backoffs := []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		fp, err := computeServerTLSFingerprint(opts)
		if err != nil {
			lastErr = err
			continue
		}
		if fp == r.fingerprint {
			return false, nil
		}
		cfg, loadedFP, leafExp, caExp, err := loadServerTLSState(opts)
		if err != nil {
			lastErr = err
			if attempt < len(backoffs)-1 {
				continue
			}
			return false, lastErr
		}
		r.current.Store(cfg)
		r.fingerprint = loadedFP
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

func computeServerTLSFingerprint(opts TLSOptions) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "pqc=%t|req=%t|protos=%s|", opts.PQCOnly, opts.RequireClientC, strings.Join(opts.NextProtos, ","))
	if opts.CertFile != "" {
		raw, err := os.ReadFile(opts.CertFile)
		if err != nil {
			return "", fmt.Errorf("read cert file %s: %w", opts.CertFile, err)
		}
		b.WriteString("cert=")
		b.WriteString(SHA384Hex(raw))
		b.WriteByte('|')
	}
	if opts.KeyFile != "" {
		raw, err := os.ReadFile(opts.KeyFile)
		if err != nil {
			return "", fmt.Errorf("read key file %s: %w", opts.KeyFile, err)
		}
		b.WriteString("key=")
		b.WriteString(SHA384Hex(raw))
		b.WriteByte('|')
	}
	if opts.ClientCAFile != "" {
		raw, err := os.ReadFile(opts.ClientCAFile)
		if err != nil {
			return "", fmt.Errorf("read client CA file %s: %w", opts.ClientCAFile, err)
		}
		b.WriteString("ca=")
		b.WriteString(SHA384Hex(raw))
		b.WriteByte('|')
	} else if len(opts.ClientCAPEM) > 0 {
		b.WriteString("capem=")
		b.WriteString(SHA384Hex(opts.ClientCAPEM))
		b.WriteByte('|')
	}
	return SHA384Hex([]byte(b.String())), nil
}

func loadServerTLSState(opts TLSOptions) (cfg *tls.Config, fp string, leafNotAfter, caNotAfter time.Time, err error) {
	hasCertFile := opts.CertFile != ""
	hasKeyFile := opts.KeyFile != ""
	if hasCertFile != hasKeyFile {
		return nil, "", time.Time{}, time.Time{}, errors.New("incomplete TLS configuration: both certificate and private key must be provided")
	}

	var certBytes, keyBytes, caBytes []byte
	if hasCertFile {
		certBytes, err = os.ReadFile(opts.CertFile)
		if err != nil {
			return nil, "", time.Time{}, time.Time{}, fmt.Errorf("read server TLS cert %s: %w", opts.CertFile, err)
		}
		keyBytes, err = os.ReadFile(opts.KeyFile)
		if err != nil {
			return nil, "", time.Time{}, time.Time{}, fmt.Errorf("read server TLS key %s: %w", opts.KeyFile, err)
		}
	}
	if opts.ClientCAFile != "" {
		caBytes, err = os.ReadFile(opts.ClientCAFile)
		if err != nil {
			return nil, "", time.Time{}, time.Time{}, fmt.Errorf("read client CA file %s: %w", opts.ClientCAFile, err)
		}
	} else if len(opts.ClientCAPEM) > 0 {
		caBytes = opts.ClientCAPEM
	}

	buildOpts := opts
	buildOpts.CertFile = ""
	buildOpts.KeyFile = ""
	buildOpts.ClientCAFile = ""
	buildOpts.ClientCAPEM = caBytes
	if len(certBytes) > 0 {
		pair, pErr := tls.X509KeyPair(certBytes, keyBytes)
		if pErr != nil {
			return nil, "", time.Time{}, time.Time{}, fmt.Errorf("load server TLS keypair: %w", pErr)
		}
		buildOpts.Certificates = []tls.Certificate{pair}
		leafNotAfter = extractLeafNotAfter(pair)
	} else if len(buildOpts.Certificates) > 0 {
		leafNotAfter = extractLeafNotAfter(buildOpts.Certificates[0])
	}

	cfg, err = NewServerTLSConfig(buildOpts)
	if err != nil {
		return nil, "", time.Time{}, time.Time{}, err
	}
	if len(caBytes) > 0 {
		caNotAfter = earliestPEMCertNotAfter(caBytes)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "pqc=%t|req=%t|protos=%s|", opts.PQCOnly, opts.RequireClientC, strings.Join(opts.NextProtos, ","))
	if hasCertFile {
		b.WriteString("cert=")
		b.WriteString(SHA384Hex(certBytes))
		b.WriteByte('|')
		b.WriteString("key=")
		b.WriteString(SHA384Hex(keyBytes))
		b.WriteByte('|')
	}
	if opts.ClientCAFile != "" {
		b.WriteString("ca=")
		b.WriteString(SHA384Hex(caBytes))
		b.WriteByte('|')
	} else if len(opts.ClientCAPEM) > 0 {
		b.WriteString("capem=")
		b.WriteString(SHA384Hex(opts.ClientCAPEM))
		b.WriteByte('|')
	}
	fp = SHA384Hex([]byte(b.String()))
	return cfg, fp, leafNotAfter, caNotAfter, nil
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

func earliestPEMCertNotAfter(pemBytes []byte) time.Time {
	var earliest time.Time
	rest := pemBytes
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if earliest.IsZero() || c.NotAfter.Before(earliest) {
			earliest = c.NotAfter.UTC()
		}
	}
	return earliest
}
