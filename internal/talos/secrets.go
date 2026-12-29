package talos

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/siderolabs/talos/pkg/machinery/config"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
)

// GenerateSecretsBundle generates a fresh Talos secrets.Bundle for the requested Talos version.
func GenerateSecretsBundle(talosVersion string) (*secrets.Bundle, error) {
	vc, err := parseVersionContract(talosVersion)
	if err != nil {
		return nil, err
	}
	bundle, err := secrets.NewBundle(secrets.NewFixedClock(time.Now().UTC()), vc)
	if err != nil {
		return nil, fmt.Errorf("generate talos secrets bundle: %w", err)
	}
	return bundle, nil
}

// SealSecretsBundle serializes and envelope-encrypts a Talos secrets.Bundle using KeyManager (S-0002 R2).
func SealSecretsBundle(ctx context.Context, km sigilscrypto.KeyManager, bundle *secrets.Bundle) (encBytes, nonce []byte, keyID string, err error) {
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal secrets bundle: %w", err)
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	env, err := km.Seal(ctx, raw)
	if err != nil {
		return nil, nil, "", fmt.Errorf("seal secrets bundle: %w", err)
	}
	envBytes, err := env.Marshal()
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal encrypted envelope: %w", err)
	}
	return envBytes, env.Nonce, env.KeyID, nil
}

// OpenSecretsBundle unseals a cluster's envelope-encrypted secrets.Bundle in memory.
func OpenSecretsBundle(ctx context.Context, km sigilscrypto.KeyManager, cluster *store.Cluster) (*secrets.Bundle, error) {
	env, err := sigilscrypto.UnmarshalEnvelope(cluster.SecretsBundleEnc)
	if err != nil {
		return nil, fmt.Errorf("unmarshal cluster %q envelope: %w", cluster.Name, err)
	}
	raw, err := km.Open(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("open cluster %q secrets bundle: %w", cluster.Name, err)
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	var bundle secrets.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("decode cluster %q secrets bundle: %w", cluster.Name, err)
	}
	bundle.Clock = secrets.NewFixedClock(time.Now().UTC())
	return &bundle, nil
}

func parseVersionContract(talosVersion string) (*config.VersionContract, error) {
	if talosVersion == "" {
		return config.TalosVersionCurrent, nil
	}
	vc, err := config.ParseContractFromVersion(talosVersion)
	if err != nil {
		return nil, fmt.Errorf("parse talos version %q: %w", talosVersion, err)
	}
	return vc, nil
}
