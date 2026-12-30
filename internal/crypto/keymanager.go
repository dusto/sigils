package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Envelope encryption algorithm identifiers and format constants (S-0002 R2).
const (
	EnvelopeVersion = 1
	AlgMLKEM1024    = "ML-KEM-1024"
	AlgAES256GCM    = "AES-256-GCM"
	AlgHKDFSHA384   = "HKDF-SHA-384"

	dekSize   = 32
	nonceSize = 12
)

// Sentinel errors returned by KeyManager envelope operations.
var (
	ErrUnknownKeyID    = errors.New("unknown encryption key_id")
	ErrUnsupportedAlg  = errors.New("unsupported envelope algorithm")
	ErrInvalidEnvelope = errors.New("invalid encryption envelope")
)

// Envelope is the self-describing crypto-agile encrypted payload (S-0002 R2).
type Envelope struct {
	Version    int    `json:"version"`
	KEMAlg     string `json:"kem_alg"`
	AEADAlg    string `json:"aead_alg"`
	KDFAlg     string `json:"kdf_alg"`
	KeyID      string `json:"key_id"`
	WrappedDEK []byte `json:"wrapped_dek"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Marshal serializes the envelope as JSON.
func (e *Envelope) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// UnmarshalEnvelope parses a JSON-encoded envelope.
func UnmarshalEnvelope(data []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
	}
	if env.Version != EnvelopeVersion || env.KeyID == "" || len(env.WrappedDEK) == 0 || len(env.Nonce) != nonceSize {
		return nil, ErrInvalidEnvelope
	}
	return &env, nil
}

// KeyManager abstracts DEK wrapping and crypto-agile envelope encryption (S-0002 R2).
type KeyManager interface {
	KeyID() string
	PublicKey() ([]byte, error)
	WrapDEK(ctx context.Context, dek []byte) (keyID string, wrappedDEK []byte, err error)
	UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error)
	Seal(ctx context.Context, plaintext []byte) (*Envelope, error)
	Open(ctx context.Context, env *Envelope) ([]byte, error)
	RotateMasterKey(ctx context.Context) (newKeyID string, err error)
	RewrapEnvelope(ctx context.Context, env *Envelope) (*Envelope, error)
}

// StagedKeyRotation holds a freshly generated master key that can re-wrap envelopes without
// switching the active key until Commit is called, and can be cleanly discarded via Abort.
type StagedKeyRotation interface {
	KeyID() string
	RewrapEnvelope(ctx context.Context, env *Envelope) (*Envelope, error)
	Commit(ctx context.Context) error
	Abort(ctx context.Context) error
}

// StagedKeyRotator is an optional KeyManager extension supporting two-phase master key
// rotation so database re-wrapping and audit persistence commit before the new key becomes active,
// with recoverable activation when post-commit activation fails or commit acknowledgement is lost.
type StagedKeyRotator interface {
	StageRotateMasterKey(ctx context.Context) (StagedKeyRotation, error)
	PendingActivationKeyID() string
	ResumeStagedRotation(ctx context.Context, keyID string) (StagedKeyRotation, error)
	ActivateKey(ctx context.Context, keyID string) error
	HasKey(keyID string) bool
	IsKeyNewerThan(candidateID, baseID string) bool
	IsKeyNewerThanActive(keyID string) bool
}

type keyFileRecord struct {
	ActiveKeyID string               `json:"active_key_id"`
	Keys        map[string]storedKey `json:"keys"`
}

type storedKey struct {
	Algorithm string    `json:"algorithm"`
	SeedB64   string    `json:"seed_b64"`
	CreatedAt time.Time `json:"created_at"`
}

// LocalKeyManager implements KeyManager using Go stdlib ML-KEM-1024 HPKE + AES-256-GCM + HKDF-SHA-384.
type LocalKeyManager struct {
	mu                 sync.RWMutex
	filePath           string
	activeKeyID        string
	pendingActiveKeyID string
	keys               map[string]*mlkem.DecapsulationKey1024
	createdAt          map[string]time.Time
}

// NewEphemeralKeyManager creates an in-memory ML-KEM-1024 KeyManager (useful for tests).
func NewEphemeralKeyManager() (*LocalKeyManager, error) {
	km := &LocalKeyManager{
		keys:      make(map[string]*mlkem.DecapsulationKey1024),
		createdAt: make(map[string]time.Time),
	}
	if _, err := km.RotateMasterKey(context.Background()); err != nil {
		return nil, err
	}
	return km, nil
}

// LoadOrCreateKeyFile loads an existing keyfile or generates a fresh ML-KEM-1024 keyfile with 0600 permissions.
func LoadOrCreateKeyFile(path string) (*LocalKeyManager, error) {
	km := &LocalKeyManager{
		filePath:  path,
		keys:      make(map[string]*mlkem.DecapsulationKey1024),
		createdAt: make(map[string]time.Time),
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read keyfile %s: %w", path, err)
		}
		if _, err := km.RotateMasterKey(context.Background()); err != nil {
			return nil, err
		}
		return km, nil
	}

	var rec keyFileRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse keyfile %s: %w", path, err)
	}
	if rec.ActiveKeyID == "" || len(rec.Keys) == 0 {
		return nil, fmt.Errorf("keyfile %s contains no keys", path)
	}
	for id, sk := range rec.Keys {
		if sk.Algorithm != AlgMLKEM1024 {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, sk.Algorithm)
		}
		seed, err := base64.StdEncoding.DecodeString(sk.SeedB64)
		if err != nil {
			return nil, fmt.Errorf("decode seed for key %s: %w", id, err)
		}
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, fmt.Errorf("reconstruct ML-KEM-1024 key %s: %w", id, err)
		}
		km.keys[id] = dk
		km.createdAt[id] = sk.CreatedAt
	}
	if _, ok := km.keys[rec.ActiveKeyID]; !ok {
		return nil, fmt.Errorf("active key %s missing from keyfile", rec.ActiveKeyID)
	}
	km.activeKeyID = rec.ActiveKeyID
	return km, nil
}

// KeyID returns the identifier of the active master encryption key.
func (km *LocalKeyManager) KeyID() string {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.activeKeyID
}

// PublicKey returns the active key's raw ML-KEM-1024 encapsulation key bytes.
func (km *LocalKeyManager) PublicKey() ([]byte, error) {
	km.mu.RLock()
	defer km.mu.RUnlock()
	dk, ok := km.keys[km.activeKeyID]
	if !ok {
		return nil, ErrUnknownKeyID
	}
	return dk.EncapsulationKey().Bytes(), nil
}

// WrapDEK wraps a 32-byte DEK using ML-KEM-1024 HPKE + HKDF-SHA-384 + AES-256-GCM.
func (km *LocalKeyManager) WrapDEK(_ context.Context, dek []byte) (string, []byte, error) {
	km.mu.RLock()
	keyID := km.activeKeyID
	dk, ok := km.keys[keyID]
	km.mu.RUnlock()
	if !ok {
		return "", nil, ErrUnknownKeyID
	}
	wrapped, err := wrapDEKWithMLKEMPub(dk.EncapsulationKey(), keyID, dek)
	if err != nil {
		return "", nil, err
	}
	return keyID, wrapped, nil
}

// UnwrapDEK unwraps a DEK previously wrapped under keyID.
func (km *LocalKeyManager) UnwrapDEK(_ context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	km.mu.RLock()
	dk, ok := km.keys[keyID]
	km.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, keyID)
	}
	hpkePriv, err := hpke.NewMLKEMPrivateKey(dk)
	if err != nil {
		return nil, fmt.Errorf("build HPKE ML-KEM private key: %w", err)
	}
	dek, err := hpke.Open(hpkePriv, hpke.HKDFSHA384(), hpke.AES256GCM(), hpkeInfo(keyID), wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK with key %s: %w", keyID, err)
	}
	return dek, nil
}

// Seal encrypts plaintext with a fresh random DEK and wraps the DEK under the active master key.
func (km *LocalKeyManager) Seal(ctx context.Context, plaintext []byte) (*Envelope, error) {
	dek := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	keyID, wrappedDEK, err := km.WrapDEK(ctx, dek)
	if err != nil {
		return nil, err
	}
	return sealWithDEK(keyID, wrappedDEK, dek, plaintext)
}

// Open decrypts a self-describing Envelope using the referenced keyID.
func (km *LocalKeyManager) Open(ctx context.Context, env *Envelope) ([]byte, error) {
	if env == nil || env.Version != EnvelopeVersion {
		return nil, ErrInvalidEnvelope
	}
	if env.KEMAlg != AlgMLKEM1024 || env.AEADAlg != AlgAES256GCM || env.KDFAlg != AlgHKDFSHA384 {
		return nil, fmt.Errorf("%w: kem=%s aead=%s kdf=%s", ErrUnsupportedAlg, env.KEMAlg, env.AEADAlg, env.KDFAlg)
	}

	dek, err := km.UnwrapDEK(ctx, env.KeyID, env.WrappedDEK)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}
	aad := envelopeAAD(env.Version, env.KEMAlg, env.AEADAlg, env.KDFAlg, env.KeyID)
	plaintext, err := gcm.Open(nil, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt envelope ciphertext: %w", err)
	}
	return plaintext, nil
}

// StageRotateMasterKey generates and durably stages a new ML-KEM-1024 master key without
// changing activeKeyID until Commit is called. If the caller's database/audit transaction
// definitively rolls back before commit, Abort removes the staged key from memory and disk
// while leaving the previous active key intact (S-0002 R2, S-0012 R4).
func (km *LocalKeyManager) StageRotateMasterKey(_ context.Context) (StagedKeyRotation, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-1024 key: %w", err)
	}
	newID := "mlkem1024-" + uuid.NewString()

	km.mu.Lock()
	defer km.mu.Unlock()
	now := time.Now().UTC()
	if activeTime, ok := km.createdAt[km.activeKeyID]; ok && !now.After(activeTime) {
		now = activeTime.Add(time.Nanosecond)
	}
	baseActiveID := km.activeKeyID
	if km.filePath != "" {
		// Persist the staged key under Keys while preserving the existing ActiveKeyID so
		// crash recovery and ambiguous-commit recovery can still decrypt committed envelopes.
		rec := km.buildRecordLocked(km.activeKeyID, map[string]*mlkem.DecapsulationKey1024{newID: dk}, map[string]time.Time{newID: now}, "")
		if err := km.persistRecordLocked(rec); err != nil {
			return nil, err
		}
	}
	km.keys[newID] = dk
	km.createdAt[newID] = now
	return &localStagedRotation{
		km:              km,
		keyID:           newID,
		baseActiveKeyID: baseActiveID,
		dk:              dk,
	}, nil
}

// PendingActivationKeyID returns the staged key ID whose post-commit activation failed and
// still needs to be activated, or empty string if no activation is pending.
func (km *LocalKeyManager) PendingActivationKeyID() string {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return km.pendingActiveKeyID
}

// HasKey reports whether keyID is loaded in km's key ring (active or historical/staged).
func (km *LocalKeyManager) HasKey(keyID string) bool {
	km.mu.RLock()
	defer km.mu.RUnlock()
	_, ok := km.keys[keyID]
	return ok
}

// IsKeyNewerThan reports whether candidateID exists in km and was created strictly after baseID
// (or baseID is empty / absent from km).
func (km *LocalKeyManager) IsKeyNewerThan(candidateID, baseID string) bool {
	km.mu.RLock()
	defer km.mu.RUnlock()
	if candidateID == "" || candidateID == baseID {
		return false
	}
	candTime, ok := km.createdAt[candidateID]
	if !ok {
		return false
	}
	if baseID == "" {
		return true
	}
	baseTime, ok := km.createdAt[baseID]
	if !ok {
		return true
	}
	return candTime.After(baseTime)
}

// IsKeyNewerThanActive reports whether keyID exists in km and was created strictly after the active key.
func (km *LocalKeyManager) IsKeyNewerThanActive(keyID string) bool {
	km.mu.RLock()
	activeID := km.activeKeyID
	km.mu.RUnlock()
	return km.IsKeyNewerThan(keyID, activeID)
}

// ResumeStagedRotation returns a StagedKeyRotation handle for an already-staged keyID
// (used to recover an interrupted post-commit activation without generating a duplicate key).
func (km *LocalKeyManager) ResumeStagedRotation(_ context.Context, keyID string) (StagedKeyRotation, error) {
	km.mu.RLock()
	defer km.mu.RUnlock()
	dk, ok := km.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKeyID, keyID)
	}
	return &localStagedRotation{
		km:              km,
		keyID:           keyID,
		baseActiveKeyID: km.activeKeyID,
		dk:              dk,
	}, nil
}

// ActivateKey activates an existing key in km's key ring (persisting ActiveKeyID to disk if configured).
func (km *LocalKeyManager) ActivateKey(_ context.Context, keyID string) error {
	km.mu.Lock()
	defer km.mu.Unlock()
	if _, ok := km.keys[keyID]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKeyID, keyID)
	}
	if km.activeKeyID == keyID {
		if km.pendingActiveKeyID == keyID {
			km.pendingActiveKeyID = ""
		}
		return nil
	}
	if km.filePath != "" {
		rec := km.buildRecordLocked(keyID, nil, nil, "")
		if err := km.persistRecordLocked(rec); err != nil {
			km.pendingActiveKeyID = keyID
			return err
		}
	}
	km.activeKeyID = keyID
	if km.pendingActiveKeyID == keyID {
		km.pendingActiveKeyID = ""
	}
	return nil
}

type localStagedRotation struct {
	km              *LocalKeyManager
	keyID           string
	baseActiveKeyID string
	dk              *mlkem.DecapsulationKey1024
	mu              sync.Mutex
	closed          bool
}

func (s *localStagedRotation) KeyID() string { return s.keyID }

func (s *localStagedRotation) RewrapEnvelope(ctx context.Context, env *Envelope) (*Envelope, error) {
	plaintext, err := s.km.Open(ctx, env)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plaintext)

	dek := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	wrappedDEK, err := wrapDEKWithMLKEMPub(s.dk.EncapsulationKey(), s.keyID, dek)
	if err != nil {
		return nil, err
	}
	return sealWithDEK(s.keyID, wrappedDEK, dek, plaintext)
}

func (s *localStagedRotation) Commit(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}

	s.km.mu.Lock()
	defer s.km.mu.Unlock()
	if _, ok := s.km.keys[s.keyID]; !ok {
		return fmt.Errorf("%w: staged key %s", ErrUnknownKeyID, s.keyID)
	}
	// Ordering guard: never regress activeKeyID if a strictly newer key was already activated.
	if s.km.activeKeyID != s.baseActiveKeyID && s.km.activeKeyID != s.keyID {
		activeTime := s.km.createdAt[s.km.activeKeyID]
		stagedTime := s.km.createdAt[s.keyID]
		if !stagedTime.After(activeTime) {
			s.closed = true
			return nil
		}
	}
	if s.km.filePath != "" {
		rec := s.km.buildRecordLocked(s.keyID, nil, nil, "")
		if err := s.km.persistRecordLocked(rec); err != nil {
			// Preserve pending activation so subsequent recovery or retry can complete it.
			s.km.pendingActiveKeyID = s.keyID
			return err
		}
	}
	s.km.activeKeyID = s.keyID
	if s.km.pendingActiveKeyID == s.keyID {
		s.km.pendingActiveKeyID = ""
	}
	s.closed = true
	return nil
}

func (s *localStagedRotation) Abort(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}

	s.km.mu.Lock()
	defer s.km.mu.Unlock()
	if s.km.activeKeyID == s.keyID || s.km.pendingActiveKeyID == s.keyID {
		return nil
	}
	if _, ok := s.km.keys[s.keyID]; !ok {
		s.closed = true
		return nil
	}
	if s.km.filePath != "" {
		rec := s.km.buildRecordLocked(s.km.activeKeyID, nil, nil, s.keyID)
		if err := s.km.persistRecordLocked(rec); err != nil {
			return err
		}
	}
	delete(s.km.keys, s.keyID)
	delete(s.km.createdAt, s.keyID)
	s.closed = true
	return nil
}

// RotateMasterKey generates a new ML-KEM-1024 master key, persists the updated keyfile if configured,
// and publishes the new key in memory only after persistence succeeds.
func (km *LocalKeyManager) RotateMasterKey(_ context.Context) (string, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return "", fmt.Errorf("generate ML-KEM-1024 key: %w", err)
	}
	newID := "mlkem1024-" + uuid.NewString()
	now := time.Now().UTC()

	km.mu.Lock()
	defer km.mu.Unlock()
	if km.filePath != "" {
		rec := km.buildRecordLocked(newID, map[string]*mlkem.DecapsulationKey1024{newID: dk}, map[string]time.Time{newID: now}, "")
		if err := km.persistRecordLocked(rec); err != nil {
			return "", err
		}
	}
	km.keys[newID] = dk
	km.createdAt[newID] = now
	km.activeKeyID = newID
	return newID, nil
}

// RetireKey removes a retired historical key once all envelopes have been re-wrapped.
func (km *LocalKeyManager) RetireKey(keyID string) error {
	km.mu.Lock()
	defer km.mu.Unlock()
	if keyID == km.activeKeyID {
		return errors.New("cannot retire active master key")
	}
	if _, ok := km.keys[keyID]; !ok {
		return nil
	}
	if km.filePath != "" {
		rec := km.buildRecordLocked(km.activeKeyID, nil, nil, keyID)
		if err := km.persistRecordLocked(rec); err != nil {
			return err
		}
	}
	delete(km.keys, keyID)
	delete(km.createdAt, keyID)
	return nil
}

// RewrapEnvelope decrypts an envelope's DEK (or payload if AAD changes with keyID) and re-seals under the active master key.
func (km *LocalKeyManager) RewrapEnvelope(ctx context.Context, env *Envelope) (*Envelope, error) {
	plaintext, err := km.Open(ctx, env)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plaintext)
	return km.Seal(ctx, plaintext)
}

// SealToPublicKey seals plaintext directly to a remote server's raw ML-KEM-1024 public key (used for offline ExportState).
func SealToPublicKey(pubKeyBytes []byte, keyID string, plaintext []byte) (*Envelope, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ML-KEM-1024 public key: %w", err)
	}
	dek := make([]byte, dekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	defer zeroBytes(dek)

	wrappedDEK, err := wrapDEKWithMLKEMPub(ek, keyID, dek)
	if err != nil {
		return nil, err
	}
	return sealWithDEK(keyID, wrappedDEK, dek, plaintext)
}

func wrapDEKWithMLKEMPub(ek *mlkem.EncapsulationKey1024, keyID string, dek []byte) ([]byte, error) {
	hpkePub, err := hpke.NewMLKEMPublicKey(ek)
	if err != nil {
		return nil, fmt.Errorf("build HPKE ML-KEM public key: %w", err)
	}
	wrapped, err := hpke.Seal(hpkePub, hpke.HKDFSHA384(), hpke.AES256GCM(), hpkeInfo(keyID), dek)
	if err != nil {
		return nil, fmt.Errorf("wrap DEK with HPKE ML-KEM-1024: %w", err)
	}
	return wrapped, nil
}

func sealWithDEK(keyID string, wrappedDEK, dek, plaintext []byte) (*Envelope, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	aad := envelopeAAD(EnvelopeVersion, AlgMLKEM1024, AlgAES256GCM, AlgHKDFSHA384, keyID)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	return &Envelope{
		Version:    EnvelopeVersion,
		KEMAlg:     AlgMLKEM1024,
		AEADAlg:    AlgAES256GCM,
		KDFAlg:     AlgHKDFSHA384,
		KeyID:      keyID,
		WrappedDEK: wrappedDEK,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

func (km *LocalKeyManager) buildRecordLocked(
	activeID string,
	addKeys map[string]*mlkem.DecapsulationKey1024,
	addCreated map[string]time.Time,
	omitID string,
) keyFileRecord {
	rec := keyFileRecord{
		ActiveKeyID: activeID,
		Keys:        make(map[string]storedKey, len(km.keys)+len(addKeys)),
	}
	for id, dk := range km.keys {
		if id == omitID {
			continue
		}
		rec.Keys[id] = storedKey{
			Algorithm: AlgMLKEM1024,
			SeedB64:   base64.StdEncoding.EncodeToString(dk.Bytes()),
			CreatedAt: km.createdAt[id],
		}
	}
	for id, dk := range addKeys {
		rec.Keys[id] = storedKey{
			Algorithm: AlgMLKEM1024,
			SeedB64:   base64.StdEncoding.EncodeToString(dk.Bytes()),
			CreatedAt: addCreated[id],
		}
	}
	return rec
}

func (km *LocalKeyManager) persistRecordLocked(rec keyFileRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal keyfile: %w", err)
	}
	if dir := filepath.Dir(km.filePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create keyfile directory: %w", err)
		}
	}
	tmpPath := km.filePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp keyfile: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp keyfile: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp keyfile: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp keyfile: %w", err)
	}
	if err := os.Rename(tmpPath, km.filePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic replace keyfile: %w", err)
	}
	return nil
}

func hpkeInfo(keyID string) []byte {
	return []byte("sigils-dek-wrap-v1:" + keyID)
}

func envelopeAAD(version int, kemAlg, aeadAlg, kdfAlg, keyID string) []byte {
	return []byte(fmt.Sprintf("sigils-env-v%d|%s|%s|%s|%s", version, kemAlg, aeadAlg, kdfAlg, keyID))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
