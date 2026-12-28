package crypto

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// AlgMLDSA87 identifies FIPS 204 ML-DSA-87 export signatures (S-0002 R3).
const AlgMLDSA87 = "ML-DSA-87"

// MLDSA87KeyPair holds an ML-DSA-87 (FIPS 204) signing keypair for portable state exports (S-0002 R3).
type MLDSA87KeyPair struct {
	Private *mldsa.PrivateKey
	Public  *mldsa.PublicKey
}

// GenerateMLDSA87Key generates a fresh FIPS 204 ML-DSA-87 keypair.
func GenerateMLDSA87Key() (*MLDSA87KeyPair, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}
	return &MLDSA87KeyPair{
		Private: priv,
		Public:  priv.PublicKey(),
	}, nil
}

// LoadMLDSA87PrivateKey reconstructs an ML-DSA-87 private key from its 32-byte seed.
func LoadMLDSA87PrivateKey(seed []byte) (*MLDSA87KeyPair, error) {
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("parse ML-DSA-87 private key: %w", err)
	}
	return &MLDSA87KeyPair{
		Private: priv,
		Public:  priv.PublicKey(),
	}, nil
}

// SignMLDSA87 signs message with ML-DSA-87 using context string "sigils-state-export-v1".
func SignMLDSA87(priv *mldsa.PrivateKey, message []byte) ([]byte, error) {
	sig, err := priv.Sign(rand.Reader, message, &mldsa.Options{Context: "sigils-state-export-v1"})
	if err != nil {
		return nil, fmt.Errorf("sign ML-DSA-87: %w", err)
	}
	return sig, nil
}

// VerifyMLDSA87 verifies an ML-DSA-87 signature against raw public key bytes.
func VerifyMLDSA87(pubBytes, message, signature []byte) error {
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubBytes)
	if err != nil {
		return fmt.Errorf("parse ML-DSA-87 public key: %w", err)
	}
	if err := mldsa.Verify(pub, message, signature, &mldsa.Options{Context: "sigils-state-export-v1"}); err != nil {
		return fmt.Errorf("verify ML-DSA-87 signature: %w", err)
	}
	return nil
}

// EncodePublicKeyB64 returns base64-encoded raw ML-DSA-87 public key bytes.
func (kp *MLDSA87KeyPair) EncodePublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(kp.Public.Bytes())
}
