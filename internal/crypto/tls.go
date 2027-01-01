package crypto

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

// TLSOptions configures TLS 1.3 + hybrid post-quantum key exchange (S-0002 R1).
type TLSOptions struct {
	CertFile       string
	KeyFile        string
	Certificates   []tls.Certificate
	ClientCAFile   string
	ClientCAPEM    []byte
	RootCAFile     string
	RootCAPEM      []byte
	ServerName     string
	PQCOnly        bool
	RequireClientC bool
	NextProtos     []string
}

var (
	// DefaultPQCCurves prioritizes CNSA 2.0 hybrid PQC key exchanges before classical curves.
	DefaultPQCCurves = []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.X25519,
		tls.CurveP384,
		tls.CurveP256,
	}

	// StrictPQCCurves allows only post-quantum / hybrid PQC key exchanges (--tls-pqc-only).
	StrictPQCCurves = []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.MLKEM1024,
	}
)

// NewServerTLSConfig builds a TLS 1.3+ server configuration prioritizing hybrid PQC (S-0002 R1).
func NewServerTLSConfig(opts TLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curvePreferences(opts.PQCOnly),
		NextProtos:       slices.Clone(opts.NextProtos),
	}

	if len(opts.Certificates) > 0 {
		cfg.Certificates = append([]tls.Certificate(nil), opts.Certificates...)
	} else if opts.CertFile != "" || opts.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server TLS keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	hasClientCA := opts.ClientCAFile != "" || len(opts.ClientCAPEM) > 0
	caPEM := opts.ClientCAPEM
	if opts.ClientCAFile != "" && len(caPEM) == 0 {
		var err error
		caPEM, err = os.ReadFile(opts.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA file: %w", err)
		}
		if len(bytes.TrimSpace(caPEM)) == 0 {
			return nil, fmt.Errorf("read client CA file %s: file is empty", opts.ClientCAFile)
		}
	}
	if opts.RequireClientC && len(bytes.TrimSpace(caPEM)) == 0 {
		return nil, errors.New("invalid TLS configuration: client certificate authentication requires a non-empty client CA bundle")
	}
	if hasClientCA {
		pool, _, err := parseStrictCertPool(caPEM)
		if err != nil {
			return nil, fmt.Errorf("parse client CA PEM: %w", err)
		}
		cfg.ClientCAs = pool
		if opts.RequireClientC {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}

	return cfg, nil
}

// NewClientTLSConfig builds a TLS 1.3+ client configuration prioritizing hybrid PQC (S-0002 R1).
func NewClientTLSConfig(opts TLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curvePreferences(opts.PQCOnly),
		ServerName:       opts.ServerName,
		NextProtos:       opts.NextProtos,
	}

	if len(opts.Certificates) > 0 {
		cfg.Certificates = append([]tls.Certificate(nil), opts.Certificates...)
	} else if opts.CertFile != "" || opts.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client TLS keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	hasRootCA := opts.RootCAFile != "" || len(opts.RootCAPEM) > 0
	caPEM := opts.RootCAPEM
	if opts.RootCAFile != "" && len(caPEM) == 0 {
		var err error
		caPEM, err = os.ReadFile(opts.RootCAFile)
		if err != nil {
			return nil, fmt.Errorf("read root CA file: %w", err)
		}
		if len(bytes.TrimSpace(caPEM)) == 0 {
			return nil, fmt.Errorf("read root CA file %s: file is empty", opts.RootCAFile)
		}
	}
	if hasRootCA {
		pool, _, err := parseStrictCertPool(caPEM)
		if err != nil {
			return nil, fmt.Errorf("parse root CA PEM: %w", err)
		}
		cfg.RootCAs = pool
	}

	return cfg, nil
}

// parseStrictCertPool parses every PEM certificate block in pemBytes and fails closed on
// empty input, truncated or trailing non-PEM bytes, non-CERTIFICATE blocks, PEM headers,
// or malformed X.509 DER so a partially truncated CA bundle can never silently drop a CA (S-0013 R2).
func parseStrictCertPool(pemBytes []byte) (*x509.CertPool, time.Time, error) {
	rest := trimLeadingPEMComments(pemBytes)
	if len(rest) == 0 {
		return nil, time.Time{}, errors.New("no certificates found")
	}
	pool := x509.NewCertPool()
	var earliest time.Time
	count := 0
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, time.Time{}, errors.New("invalid or truncated PEM data")
		}
		blk, next := pem.Decode(rest)
		if blk == nil {
			return nil, time.Time{}, errors.New("invalid or truncated PEM data")
		}
		consumed := rest[:len(rest)-len(next)]
		if bytes.Count(consumed, []byte("-----BEGIN ")) != 1 {
			return nil, time.Time{}, errors.New("invalid or truncated PEM data")
		}
		if blk.Type != "CERTIFICATE" {
			return nil, time.Time{}, fmt.Errorf("unexpected PEM block type %q (expected CERTIFICATE)", blk.Type)
		}
		if len(blk.Headers) != 0 {
			return nil, time.Time{}, errors.New("unexpected PEM headers in certificate block")
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("parse certificate %d: %w", count+1, err)
		}
		pool.AddCert(cert)
		if earliest.IsZero() || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter.UTC()
		}
		count++
		rest = trimLeadingPEMComments(next)
	}
	if count == 0 {
		return nil, time.Time{}, errors.New("no certificates found")
	}
	return pool, earliest, nil
}

func trimLeadingPEMComments(data []byte) []byte {
	for {
		data = bytes.TrimLeft(data, " \t\r\n")
		if len(data) == 0 || data[0] != '#' {
			return data
		}
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			return nil
		}
		data = data[nl+1:]
	}
}

func curvePreferences(pqcOnly bool) []tls.CurveID {
	if pqcOnly {
		return append([]tls.CurveID(nil), StrictPQCCurves...)
	}
	return append([]tls.CurveID(nil), DefaultPQCCurves...)
}
