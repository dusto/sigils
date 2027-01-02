package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
)

var errDryRunRollback = errors.New("state import dry-run rollback")

// SnapshotVersion defines the SnapshotVersion constant.
const SnapshotVersion = 1

// SnapshotCluster carries a cluster record plus its decrypted secrets.Bundle re-sealed into the outer export envelope.
type SnapshotCluster struct {
	Cluster       store.Cluster `json:"cluster"`
	SecretsBundle []byte        `json:"secrets_bundle_json"`
}

// Snapshot is the versioned logical state export payload (S-0001 R4, S-0002 R2, S-0007 R3).
type Snapshot struct {
	Version               int                         `json:"version"`
	ExportedAt            time.Time                   `json:"exported_at"`
	TopologyNodes         []store.TopologyNode        `json:"topology_nodes"`
	Clusters              []SnapshotCluster           `json:"clusters"`
	MachinePools          []store.MachinePool         `json:"machine_pools"`
	Machines              []store.Machine             `json:"machines"`
	LabelRules            []store.LabelRule           `json:"label_rules"`
	Patches               []store.Patch               `json:"patches"`
	PatchBindings         []store.PatchBinding        `json:"patch_bindings"`
	SchematicRules        []store.SchematicRule       `json:"schematic_rules"`
	ClusterAccessPolicies []store.ClusterAccessPolicy `json:"cluster_access_policies"`
	// ManualReleases carries operator-added releases (air-gapped installs); seeded and synced
	// releases are rebuilt by the target server (S-0014).
	ManualReleases []store.Release `json:"manual_releases,omitempty"`
	// VersionDefaults carries an operator-pinned default version pair (S-0014 R4).
	VersionDefaults *store.VersionDefaults `json:"version_defaults,omitempty"`
	// ManualReleaseArtifacts carries artifact lists recorded for manual Talos releases.
	ManualReleaseArtifacts map[string][]store.ReleaseArtifact `json:"manual_release_artifacts,omitempty"`
	// RolloutPolicies and RolloutHolds (by cluster ID) carry operator-owned rollout
	// configuration; rollout history and observed health are rebuilt (S-0015 R1).
	RolloutPolicies []store.RolloutPolicy        `json:"rollout_policies,omitempty"`
	RolloutHolds    map[string]store.RolloutHold `json:"rollout_holds,omitempty"`
}

// ExportOptions controls logical state export encryption and optional ML-DSA-87 signing.
type ExportOptions struct {
	TargetPublicKey []byte
	TargetKeyID     string
	SigningKey      *sigilscrypto.MLDSA87KeyPair
}

// ExportedState holds the sealed snapshot envelope bytes, SHA-384 checksum, and optional ML-DSA-87 signature.
type ExportedState struct {
	SnapshotBytes    []byte
	Checksum         string
	Signature        []byte
	SigningPublicKey []byte
	KeyID            string
}

// ImportResult summarizes a dry-run or committed ImportState execution.
type ImportResult struct {
	Applied               bool
	ClustersImported      int
	MachinesImported      int
	TopologyNodesImported int
	PatchesImported       int
	Conflicts             []string
}

// Manager implements logical ExportState, ImportState, and RotateMasterKey over Store + KeyManager.
type Manager struct {
	store      store.Store
	km         sigilscrypto.KeyManager
	signingKey *sigilscrypto.MLDSA87KeyPair
	rotateMu   sync.Mutex
}

// NewManager constructs or executes NewManager.
func NewManager(s store.Store, km sigilscrypto.KeyManager, signingKey *sigilscrypto.MLDSA87KeyPair) *Manager {
	return &Manager{store: s, km: km, signingKey: signingKey}
}

// Export serializes all logical state and seals it with ML-KEM-1024 HPKE + AES-256-GCM + SHA-384 (and optional ML-DSA-87).
func (m *Manager) Export(ctx context.Context, opts ExportOptions) (*ExportedState, error) {
	nodes, err := m.store.ListTopologyNodes(ctx)
	if err != nil {
		return nil, err
	}
	clusters, err := m.store.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	pools, err := m.store.ListMachinePools(ctx)
	if err != nil {
		return nil, err
	}
	machines, err := m.store.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return nil, err
	}
	labelRules, err := m.store.ListLabelRules(ctx)
	if err != nil {
		return nil, err
	}
	patches, err := m.store.ListPatches(ctx)
	if err != nil {
		return nil, err
	}
	bindings, err := m.store.ListPatchBindings(ctx)
	if err != nil {
		return nil, err
	}
	schematics, err := m.store.ListSchematicRules(ctx)
	if err != nil {
		return nil, err
	}
	policies, err := m.store.ListClusterAccessPolicies(ctx)
	if err != nil {
		return nil, err
	}
	manualReleases, defaults, err := exportVersionPolicy(ctx, m.store)
	if err != nil {
		return nil, err
	}
	manualArtifacts, err := exportManualArtifacts(ctx, m.store, manualReleases)
	if err != nil {
		return nil, err
	}
	rolloutPolicies, rolloutHolds, err := exportRolloutPolicy(ctx, m.store)
	if err != nil {
		return nil, err
	}

	snap := Snapshot{
		Version:    SnapshotVersion,
		ExportedAt: time.Now().UTC(),
	}
	for _, n := range nodes {
		snap.TopologyNodes = append(snap.TopologyNodes, *n)
	}
	for _, c := range clusters {
		env, err := sigilscrypto.UnmarshalEnvelope(c.SecretsBundleEnc)
		if err != nil {
			return nil, fmt.Errorf("unmarshal cluster %q envelope: %w", c.Name, err)
		}
		plainBundle, err := m.km.Open(ctx, env)
		if err != nil {
			return nil, fmt.Errorf("decrypt cluster %q secrets bundle: %w", c.Name, err)
		}
		clusterCopy := *c
		clusterCopy.SecretsBundleEnc = nil
		clusterCopy.SecretsNonce = nil
		clusterCopy.SecretsKeyID = ""
		snap.Clusters = append(snap.Clusters, SnapshotCluster{
			Cluster:       clusterCopy,
			SecretsBundle: plainBundle,
		})
	}
	for _, p := range pools {
		snap.MachinePools = append(snap.MachinePools, *p)
	}
	for _, mc := range machines {
		snap.Machines = append(snap.Machines, *mc)
	}
	for _, r := range labelRules {
		snap.LabelRules = append(snap.LabelRules, *r)
	}
	for _, p := range patches {
		snap.Patches = append(snap.Patches, *p)
	}
	for _, b := range bindings {
		snap.PatchBindings = append(snap.PatchBindings, *b)
	}
	for _, sr := range schematics {
		snap.SchematicRules = append(snap.SchematicRules, *sr)
	}
	for _, pol := range policies {
		snap.ClusterAccessPolicies = append(snap.ClusterAccessPolicies, *pol)
	}
	snap.ManualReleases = manualReleases
	snap.VersionDefaults = defaults
	snap.ManualReleaseArtifacts = manualArtifacts
	snap.RolloutPolicies = rolloutPolicies
	snap.RolloutHolds = rolloutHolds

	rawJSON, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal state snapshot: %w", err)
	}
	defer func() {
		for i := range rawJSON {
			rawJSON[i] = 0
		}
	}()

	var env *sigilscrypto.Envelope
	if len(opts.TargetPublicKey) > 0 {
		keyID := opts.TargetKeyID
		if keyID == "" {
			keyID = "target"
		}
		env, err = sigilscrypto.SealToPublicKey(opts.TargetPublicKey, keyID, rawJSON)
	} else {
		env, err = m.km.Seal(ctx, rawJSON)
	}
	if err != nil {
		return nil, fmt.Errorf("seal state snapshot: %w", err)
	}
	envBytes, err := env.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal state envelope: %w", err)
	}

	out := &ExportedState{
		SnapshotBytes: envBytes,
		Checksum:      sigilscrypto.SHA384Hex(envBytes),
		KeyID:         env.KeyID,
	}

	signer := opts.SigningKey
	if signer == nil {
		signer = m.signingKey
	}
	if signer != nil {
		sig, err := sigilscrypto.SignMLDSA87(signer.Private, envBytes)
		if err != nil {
			return nil, err
		}
		out.Signature = sig
		out.SigningPublicKey = signer.Public.Bytes()
	}
	return out, nil
}

// Import verifies checksum & optional ML-DSA-87 signature, detects conflicts, and transactionally imports
// all entities while re-encrypting every cluster secrets.Bundle under the target KeyManager (S-0001 R4, S-0007 R3).
func (m *Manager) Import(ctx context.Context, snapshotBytes []byte, checksum string, signature, signingPubKey []byte, dryRun bool) (*ImportResult, error) {
	if checksum != "" && !sigilscrypto.VerifySHA384(snapshotBytes, checksum) {
		return nil, fmt.Errorf("%w: snapshot SHA-384 checksum mismatch", store.ErrInvalidArgument)
	}
	if len(signature) > 0 {
		if len(signingPubKey) == 0 {
			return nil, fmt.Errorf("%w: signature provided without signing_public_key", store.ErrInvalidArgument)
		}
		if err := sigilscrypto.VerifyMLDSA87(signingPubKey, snapshotBytes, signature); err != nil {
			return nil, fmt.Errorf("%w: %w", store.ErrInvalidArgument, err)
		}
	}

	env, err := sigilscrypto.UnmarshalEnvelope(snapshotBytes)
	if err != nil {
		return nil, err
	}
	plain, err := m.km.Open(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("decrypt state snapshot: %w", err)
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()

	var snap Snapshot
	if err := json.Unmarshal(plain, &snap); err != nil {
		return nil, fmt.Errorf("parse snapshot JSON: %w", err)
	}
	if snap.Version != SnapshotVersion {
		return nil, fmt.Errorf("%w: unsupported snapshot version %d", store.ErrInvalidArgument, snap.Version)
	}

	res := &ImportResult{
		Applied:               false,
		ClustersImported:      len(snap.Clusters),
		MachinesImported:      len(snap.Machines),
		TopologyNodesImported: len(snap.TopologyNodes),
		PatchesImported:       len(snap.Patches),
	}

	// Topological sort of topology nodes so parents are inserted before children.
	orderedNodes := topoSortNodes(snap.TopologyNodes)

	importStore := m.store
	if !dryRun {
		importStore = store.FromContext(ctx, m.store)
	}
	err = importStore.WithTx(ctx, func(tx store.Store) error {
		// Detect name/identifier conflicts inside the transaction to prevent TOCTOU races.
		var conflicts []string
		for _, c := range snap.Clusters {
			if _, err := tx.GetClusterByName(ctx, c.Cluster.Name); err == nil {
				conflicts = append(conflicts, fmt.Sprintf("cluster %q already exists", c.Cluster.Name))
			}
		}
		for _, mc := range snap.Machines {
			if _, err := tx.GetMachineByName(ctx, mc.Name); err == nil {
				conflicts = append(conflicts, fmt.Sprintf("machine %q already exists", mc.Name))
			}
			for _, id := range mc.Identifiers {
				if _, err := tx.FindMachineByIdentifier(ctx, id.Kind, id.Value); err == nil {
					conflicts = append(conflicts, fmt.Sprintf("identifier %s=%s already exists", id.Kind, id.Value))
				}
			}
		}
		for _, p := range snap.Patches {
			if _, err := tx.GetPatchByName(ctx, p.Name); err == nil {
				conflicts = append(conflicts, fmt.Sprintf("patch %q already exists", p.Name))
			}
		}
		conflicts = append(conflicts, versionDefaultsConflicts(ctx, tx, snap.VersionDefaults)...)
		conflicts = append(conflicts, rolloutPolicyConflicts(ctx, tx, snap.RolloutPolicies)...)
		if len(conflicts) > 0 {
			res.Conflicts = conflicts
			return errDryRunRollback
		}

		for i := range orderedNodes {
			n := orderedNodes[i]
			if err := tx.CreateTopologyNode(ctx, &n); err != nil {
				return fmt.Errorf("import topology node %s: %w", n.Name, err)
			}
		}
		for _, sc := range snap.Clusters {
			c := sc.Cluster
			sealed, err := m.km.Seal(ctx, sc.SecretsBundle)
			if err != nil {
				return fmt.Errorf("re-encrypt cluster %q secrets bundle: %w", c.Name, err)
			}
			encBytes, err := sealed.Marshal()
			if err != nil {
				return err
			}
			c.SecretsBundleEnc = encBytes
			c.SecretsNonce = sealed.Nonce
			c.SecretsKeyID = sealed.KeyID
			if err := tx.CreateCluster(ctx, &c); err != nil {
				return fmt.Errorf("import cluster %q: %w", c.Name, err)
			}
		}
		for i := range snap.MachinePools {
			p := snap.MachinePools[i]
			if err := tx.CreateMachinePool(ctx, &p); err != nil {
				return fmt.Errorf("import machine pool %q: %w", p.Name, err)
			}
		}
		importedMachineIDs := make(map[string]struct{}, len(snap.Machines))
		for i := range snap.Machines {
			mc := snap.Machines[i]
			if err := tx.CreateMachine(ctx, &mc); err != nil {
				return fmt.Errorf("import machine %q: %w", mc.Name, err)
			}
			importedMachineIDs[mc.ID] = struct{}{}
		}
		for i := range snap.LabelRules {
			r := snap.LabelRules[i]
			if err := tx.CreateLabelRule(ctx, &r); err != nil {
				return fmt.Errorf("import label rule %q: %w", r.Name, err)
			}
		}
		for i := range snap.Patches {
			p := snap.Patches[i]
			if err := tx.CreatePatch(ctx, &p); err != nil {
				return fmt.Errorf("import patch %q: %w", p.Name, err)
			}
		}
		for i := range snap.PatchBindings {
			b := snap.PatchBindings[i]
			if err := tx.CreatePatchBinding(ctx, &b); err != nil {
				return fmt.Errorf("import patch binding %s: %w", b.ID, err)
			}
		}
		for i := range snap.SchematicRules {
			sr := snap.SchematicRules[i]
			if err := tx.CreateSchematicRule(ctx, &sr); err != nil {
				return fmt.Errorf("import schematic rule %q: %w", sr.Name, err)
			}
		}
		for i := range snap.ClusterAccessPolicies {
			pol := snap.ClusterAccessPolicies[i]
			if err := tx.UpsertClusterAccessPolicy(ctx, &pol); err != nil {
				return fmt.Errorf("import policy %q: %w", pol.Name, err)
			}
		}
		if err := importVersionPolicy(ctx, tx, snap.ManualReleases, snap.VersionDefaults); err != nil {
			return err
		}
		if err := importRolloutPolicy(ctx, tx, snap.RolloutPolicies, snap.RolloutHolds, snap.ManualReleaseArtifacts); err != nil {
			return err
		}

		// Validate combined source + target cluster membership invariants before committing (S-0005 R1, R2, R3).
		if err := inventory.ValidateImportMembership(ctx, tx, importedMachineIDs); err != nil {
			if dryRun {
				res.Conflicts = append(res.Conflicts, err.Error())
				return errDryRunRollback
			}
			return err
		}
		if dryRun {
			return errDryRunRollback
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errDryRunRollback) {
			return res, nil
		}
		return nil, err
	}
	res.Applied = true
	return res, nil
}

// RotateMasterKey generates a new active KeyManager key and re-wraps all cluster secrets bundles transactionally (S-0002 R2).
// When KeyManager implements StagedKeyRotator:
//   - If a prior post-commit activation failed (PendingActivationKeyID != ""), rotation resumes
//     and completes that pending key (re-wrapping any clusters not yet using it) instead of stranding it.
//   - Key activation is deferred until the governing store transaction commits.
//   - Definite pre-commit rollbacks abort newly staged keys, while ambiguous commit outcomes
//     preserve staged keys unless reconciled as uncommitted against persisted store state (S-0012 R4).
func (m *Manager) RotateMasterKey(ctx context.Context) (string, int, error) {
	hasOuterTx := store.HasTxHooks(ctx)
	if !hasOuterTx {
		m.rotateMu.Lock()
		defer m.rotateMu.Unlock()
	}

	if rotator, ok := m.km.(sigilscrypto.StagedKeyRotator); ok {
		var (
			staged  sigilscrypto.StagedKeyRotation
			resumed bool
			err     error
		)
		if pendingID := rotator.PendingActivationKeyID(); pendingID != "" {
			staged, err = rotator.ResumeStagedRotation(ctx, pendingID)
			if err != nil {
				return "", 0, err
			}
			resumed = true
		} else {
			staged, err = rotator.StageRotateMasterKey(ctx)
			if err != nil {
				return "", 0, err
			}
		}

		count := 0
		closureOK := false
		err = store.FromContext(ctx, m.store).WithTx(ctx, func(tx store.Store) error {
			count = 0
			closureOK = false
			clusters, err := tx.ListClusters(ctx)
			if err != nil {
				return err
			}
			for _, c := range clusters {
				if c.SecretsKeyID == staged.KeyID() {
					continue
				}
				env, err := sigilscrypto.UnmarshalEnvelope(c.SecretsBundleEnc)
				if err != nil {
					return err
				}
				rewrapped, err := staged.RewrapEnvelope(ctx, env)
				if err != nil {
					return fmt.Errorf("rewrap cluster %q: %w", c.Name, err)
				}
				encBytes, err := rewrapped.Marshal()
				if err != nil {
					return err
				}
				c.SecretsBundleEnc = encBytes
				c.SecretsNonce = rewrapped.Nonce
				c.SecretsKeyID = rewrapped.KeyID
				if err := tx.UpdateCluster(ctx, c); err != nil {
					return err
				}
				count++
			}
			closureOK = true
			return nil
		})
		if err != nil {
			if !hasOuterTx && closureOK {
				m.reconcileAmbiguousRotation(ctx, staged, resumed)
			} else if !resumed {
				_ = staged.Abort(ctx)
			}
			return "", 0, err
		}

		var onRollback func()
		if !resumed {
			onRollback = func() { _ = staged.Abort(ctx) }
		}
		onAmbiguous := func() { m.reconcileAmbiguousRotation(ctx, staged, resumed) }

		if !store.RegisterTxLifecycleHooks(ctx,
			func() error { return staged.Commit(ctx) },
			onRollback,
			onAmbiguous,
		) {
			if err := staged.Commit(ctx); err != nil {
				return "", 0, err
			}
		}
		return staged.KeyID(), count, nil
	}

	newKeyID, err := m.km.RotateMasterKey(ctx)
	if err != nil {
		return "", 0, err
	}
	count := 0
	err = store.FromContext(ctx, m.store).WithTx(ctx, func(tx store.Store) error {
		count = 0
		clusters, err := tx.ListClusters(ctx)
		if err != nil {
			return err
		}
		for _, c := range clusters {
			env, err := sigilscrypto.UnmarshalEnvelope(c.SecretsBundleEnc)
			if err != nil {
				return err
			}
			rewrapped, err := m.km.RewrapEnvelope(ctx, env)
			if err != nil {
				return fmt.Errorf("rewrap cluster %q: %w", c.Name, err)
			}
			encBytes, err := rewrapped.Marshal()
			if err != nil {
				return err
			}
			c.SecretsBundleEnc = encBytes
			c.SecretsNonce = rewrapped.Nonce
			c.SecretsKeyID = rewrapped.KeyID
			if err := tx.UpdateCluster(ctx, c); err != nil {
				return err
			}
			count++
		}
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return newKeyID, count, nil
}

// ReconcileMasterKey completes activation of any pending or committed-but-unactivated
// staged master key rotation (for example after a transient keyfile write error, a lost
// commit acknowledgement, or a server restart), handling empty, single-key, and mixed-key
// databases by checking durable RotateMasterKey audit records and cluster envelopes.
func (m *Manager) ReconcileMasterKey(ctx context.Context) (string, error) {
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	rotator, ok := m.km.(sigilscrypto.StagedKeyRotator)
	if !ok {
		return m.km.KeyID(), nil
	}

	// 1. Complete any explicit in-process pending activation first.
	if pendingID := rotator.PendingActivationKeyID(); pendingID != "" {
		if err := rotator.ActivateKey(ctx, pendingID); err != nil {
			return m.km.KeyID(), err
		}
		return pendingID, nil
	}

	// 2. Reconcile against durable rotation audit records AND persisted cluster envelopes
	// so recovery works after restart even on empty (0-cluster) or mixed-key databases.
	best := m.km.KeyID()
	consider := func(cand string) {
		if cand == "" || cand == best {
			return
		}
		if rotator.IsKeyNewerThan(cand, best) {
			best = cand
		}
	}

	events, err := m.store.ListAuditEvents(ctx, store.AuditFilter{
		Action:  "/sigils.v1.StateService/RotateMasterKey",
		Outcome: "success",
		Limit:   100,
	})
	if err != nil {
		return m.km.KeyID(), err
	}
	for _, ev := range events {
		consider(ev.ResourceID)
		if ev.Detail != nil {
			if id, ok := ev.Detail["new_key_id"].(string); ok {
				consider(id)
			}
		}
	}

	clusters, err := m.store.ListClusters(ctx)
	if err != nil {
		return m.km.KeyID(), err
	}
	for _, c := range clusters {
		consider(c.SecretsKeyID)
	}

	if best != "" && best != m.km.KeyID() {
		if err := rotator.ActivateKey(ctx, best); err != nil {
			return m.km.KeyID(), err
		}
		return best, nil
	}
	return m.km.KeyID(), nil
}

// reconcileAmbiguousRotation inspects persisted store state after an unresolved commit error
// outside WithTx (e.g., dropped connection before commit ACK). If a committed cluster or audit
// row already references staged.KeyID(), it completes activation immediately. It NEVER aborts
// or deletes the staged key on a negative lookup, because a delayed commit may still complete
// after the lookup and deleting the key would cause permanent data loss.
func (m *Manager) reconcileAmbiguousRotation(ctx context.Context, staged sigilscrypto.StagedKeyRotation, _ bool) {
	if staged == nil {
		return
	}
	clusters, err := m.store.ListClusters(ctx)
	if err == nil {
		for _, c := range clusters {
			if c.SecretsKeyID == staged.KeyID() {
				_ = staged.Commit(ctx)
				return
			}
		}
	}
	events, err := m.store.ListAuditEvents(ctx, store.AuditFilter{
		Action:  "/sigils.v1.StateService/RotateMasterKey",
		Outcome: "success",
		Limit:   20,
	})
	if err == nil {
		for _, ev := range events {
			if ev.ResourceID == staged.KeyID() {
				_ = staged.Commit(ctx)
				return
			}
		}
	}
	// Retain staged.KeyID() in memory and on disk until rollback is positively established;
	// never call staged.Abort() on an ambiguous commit.
}

func topoSortNodes(nodes []store.TopologyNode) []store.TopologyNode {
	byID := make(map[string]store.TopologyNode, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	visited := make(map[string]bool, len(nodes))
	var out []store.TopologyNode
	var visit func(id string)
	visit = func(id string) {
		if visited[id] {
			return
		}
		visited[id] = true
		n, ok := byID[id]
		if !ok {
			return
		}
		if n.ParentID != nil && *n.ParentID != "" {
			visit(*n.ParentID)
		}
		out = append(out, n)
	}
	for _, n := range nodes {
		visit(n.ID)
	}
	return out
}

// VerifyZeroDrift checks that every machine renders an identical desired_config_hash against expectedHashes.
func VerifyZeroDrift(expected, actual map[string]string) error {
	for id, want := range expected {
		got, ok := actual[id]
		if !ok {
			return fmt.Errorf("machine %s missing on target server", id)
		}
		if got != want {
			return fmt.Errorf("machine %s desired_config_hash drift: source=%s target=%s", id, want, got)
		}
	}
	if len(expected) == 0 && len(actual) > 0 {
		return errors.New("unexpected extra machines on target server")
	}
	return nil
}
