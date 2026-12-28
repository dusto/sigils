package crypto

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Default certificate TTL limits for ephemeral client certs (S-0002 R4).
const (
	DefaultWorkerCertTTL = 5 * time.Minute
	DefaultHumanCertTTL  = 30 * time.Minute
	MaxAllowedCertTTL    = 24 * time.Hour
)

// CertMintRequest describes an ephemeral client certificate signing request (S-0002 R4).
type CertMintRequest struct {
	CACertPEM     []byte
	CAKeyPEM      []byte
	Subject       string
	Organizations []string
	TTL           time.Duration
	MaxTTL        time.Duration
	Now           time.Time
}

// MintedCert holds the issued ephemeral X.509 client certificate and private key.
type MintedCert struct {
	CertPEM   []byte
	KeyPEM    []byte
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// CertSigner abstracts offline client certificate minting so algorithms can evolve (S-0002 R4).
type CertSigner interface {
	MintClientCert(ctx context.Context, req CertMintRequest) (*MintedCert, error)
}

// DefaultCertSigner mints short-lived X.509 client certificates preferring ECDSA P-384 + SHA-384.
type DefaultCertSigner struct{}

// NewDefaultCertSigner returns a DefaultCertSigner.
func NewDefaultCertSigner() *DefaultCertSigner {
	return &DefaultCertSigner{}
}

// MintClientCert signs a short-lived client certificate using the provided CA keypair.
func (s *DefaultCertSigner) MintClientCert(_ context.Context, req CertMintRequest) (*MintedCert, error) {
	if req.Subject == "" {
		return nil, errors.New("certificate subject (CN) is required")
	}
	if req.TTL <= 0 {
		return nil, errors.New("certificate TTL must be positive")
	}
	maxTTL := req.MaxTTL
	if maxTTL <= 0 {
		maxTTL = MaxAllowedCertTTL
	}
	if req.TTL > maxTTL {
		return nil, fmt.Errorf("requested TTL %s exceeds maximum allowed %s", req.TTL, maxTTL)
	}

	caCert, caKey, err := parseCA(req.CACertPEM, req.CAKeyPEM)
	if err != nil {
		return nil, err
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNum, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}

	// Prefer ECDSA P-384 + SHA-384 for client key material (S-0002 R4).
	clientKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ECDSA P-384 client key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serialNum,
		Subject: pkix.Name{
			CommonName:   req.Subject,
			Organization: req.Organizations,
		},
		NotBefore:             now,
		NotAfter:              now.Add(req.TTL),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// Pick SHA-384 signature algorithm when the CA key is ECDSA or RSA; Ed25519 uses PureEd25519 automatically.
	switch caKey.(type) {
	case *ecdsa.PrivateKey:
		tmpl.SignatureAlgorithm = x509.ECDSAWithSHA384
	case ed25519.PrivateKey:
		tmpl.SignatureAlgorithm = x509.PureEd25519
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign client certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, fmt.Errorf("marshal client private key: %w", err)
	}
	defer zeroBytes(keyDER)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return &MintedCert{
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		Serial:    hex.EncodeToString(serialNum.Bytes()),
		NotBefore: tmpl.NotBefore,
		NotAfter:  tmpl.NotAfter,
	}, nil
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, crypto.Signer, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, nil, errors.New("decode CA certificate PEM: no PEM block found")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("decode CA private key PEM: no PEM block found")
	}

	var parsed any
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "ED25519 PRIVATE KEY":
		if len(keyBlock.Bytes) == ed25519.PrivateKeySize {
			parsed = ed25519.PrivateKey(keyBlock.Bytes)
		} else {
			parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		}
	default:
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			if ec, ecErr := x509.ParseECPrivateKey(keyBlock.Bytes); ecErr == nil {
				parsed, err = ec, nil
			} else if rsaKey, rsaErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); rsaErr == nil {
				parsed, err = rsaKey, nil
			}
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA private key: %w", err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("CA private key type %T does not implement crypto.Signer", parsed)
	}
	return caCert, signer, nil
}
