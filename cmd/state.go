package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/state"
)

type exportedBundleFile struct {
	Snapshot         []byte `json:"snapshot"`
	Checksum         string `json:"checksum"`
	Signature        []byte `json:"signature,omitempty"`
	SigningPublicKey []byte `json:"signing_public_key,omitempty"`
	KeyID            string `json:"key_id"`
}

// MigrateState executes transactional state migration from sourceCtx to targetCtx with zero-drift verification (S-0001 R4, S-0007 R3).
func MigrateState(ctx context.Context, sourceCtx, targetCtx ClientContext) (*sigilsv1.ImportStateResponse, error) {
	srcHTTP, err := newConnectHTTPClient(sourceCtx)
	if err != nil {
		return nil, err
	}
	dstHTTP, err := newConnectHTTPClient(targetCtx)
	if err != nil {
		return nil, err
	}

	srcState := sigilsv1connect.NewStateServiceClient(srcHTTP, sourceCtx.Endpoint, clientOpts(sourceCtx)...)
	srcMachines := sigilsv1connect.NewMachineServiceClient(srcHTTP, sourceCtx.Endpoint, clientOpts(sourceCtx)...)
	srcConfig := sigilsv1connect.NewConfigServiceClient(srcHTTP, sourceCtx.Endpoint, clientOpts(sourceCtx)...)

	dstState := sigilsv1connect.NewStateServiceClient(dstHTTP, targetCtx.Endpoint, clientOpts(targetCtx)...)
	dstConfig := sigilsv1connect.NewConfigServiceClient(dstHTTP, targetCtx.Endpoint, clientOpts(targetCtx)...)

	// 1. Fetch target's ML-KEM-1024 public key.
	pubResp, err := dstState.GetEncryptionPublicKey(ctx, connect.NewRequest(&sigilsv1.GetEncryptionPublicKeyRequest{}))
	if err != nil {
		return nil, fmt.Errorf("fetch target encryption public key: %w", err)
	}

	// 2. Capture source desired_config_hash for every assigned machine before migration.
	srcList, err := srcMachines.ListMachines(ctx, connect.NewRequest(&sigilsv1.ListMachinesRequest{}))
	if err != nil {
		return nil, fmt.Errorf("list source machines: %w", err)
	}
	expectedHashes := make(map[string]string)
	for _, m := range srcList.Msg.GetMachines() {
		if m.GetClusterId() == "" {
			continue
		}
		r, err := srcConfig.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: m.GetId()}))
		if err != nil {
			return nil, fmt.Errorf("render source machine %s: %w", m.GetName(), err)
		}
		expectedHashes[m.GetId()] = r.Msg.GetDesiredConfigHash()
	}

	// 3. Export state sealed directly to target's ML-KEM-1024 public key + signed with ML-DSA-87.
	expResp, err := srcState.ExportState(ctx, connect.NewRequest(&sigilsv1.ExportStateRequest{
		TargetPublicKey: pubResp.Msg.GetPublicKey(),
		TargetKeyId:     pubResp.Msg.GetKeyId(),
		Sign:            true,
	}))
	if err != nil {
		return nil, fmt.Errorf("export source state: %w", err)
	}

	// 4. Dry-run import on target to catch conflicts before mutating anything.
	dryResp, err := dstState.ImportState(ctx, connect.NewRequest(&sigilsv1.ImportStateRequest{
		Snapshot:         expResp.Msg.GetSnapshot(),
		Checksum:         expResp.Msg.GetChecksum(),
		Signature:        expResp.Msg.GetSignature(),
		SigningPublicKey: expResp.Msg.GetSigningPublicKey(),
		DryRun:           true,
	}))
	if err != nil {
		return nil, fmt.Errorf("target dry-run import: %w", err)
	}
	if len(dryResp.Msg.GetConflicts()) > 0 {
		return dryResp.Msg, fmt.Errorf("target reported import conflicts: %v", dryResp.Msg.GetConflicts())
	}

	// 5. Transactional commit import on target (re-encrypts all secrets.Bundle under target KeyManager).
	impResp, err := dstState.ImportState(ctx, connect.NewRequest(&sigilsv1.ImportStateRequest{
		Snapshot:         expResp.Msg.GetSnapshot(),
		Checksum:         expResp.Msg.GetChecksum(),
		Signature:        expResp.Msg.GetSignature(),
		SigningPublicKey: expResp.Msg.GetSigningPublicKey(),
		DryRun:           false,
	}))
	if err != nil {
		return nil, fmt.Errorf("target import state: %w", err)
	}
	if len(impResp.Msg.GetConflicts()) > 0 {
		return impResp.Msg, fmt.Errorf("target import state reported conflicts and was not applied: %v", impResp.Msg.GetConflicts())
	}
	if !impResp.Msg.GetApplied() {
		return impResp.Msg, fmt.Errorf("target import state did not apply snapshot (applied=false)")
	}

	// 6. Verify ZERO desired_config_hash drift on target before reporting success (S-0007 R3).
	actualHashes := make(map[string]string, len(expectedHashes))
	for mID := range expectedHashes {
		r, err := dstConfig.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: mID}))
		if err != nil {
			return nil, fmt.Errorf("verify target render for machine %s: %w", mID, err)
		}
		actualHashes[mID] = r.Msg.GetDesiredConfigHash()
	}
	if err := state.VerifyZeroDrift(expectedHashes, actualHashes); err != nil {
		return nil, fmt.Errorf("post-migration drift check failed: %w", err)
	}

	return impResp.Msg, nil
}

func newStateCmd(gf *globalFlags) *cobra.Command {
	stateCmd := &cobra.Command{
		Use:   "state",
		Short: "Export, import, migrate, and rotate encryption keys for Sigils state",
	}

	var outFile string
	var sign bool
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export encrypted logical state snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewStateServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ExportState(cmd.Context(), connect.NewRequest(&sigilsv1.ExportStateRequest{Sign: sign}))
			if err != nil {
				return err
			}
			raw, err := json.MarshalIndent(exportedBundleFile{
				Snapshot:         resp.Msg.GetSnapshot(),
				Checksum:         resp.Msg.GetChecksum(),
				Signature:        resp.Msg.GetSignature(),
				SigningPublicKey: resp.Msg.GetSigningPublicKey(),
				KeyID:            resp.Msg.GetKeyId(),
			}, "", "  ")
			if err != nil {
				return err
			}
			if outFile == "" || outFile == "-" {
				_, err = cmd.OutOrStdout().Write(raw)
				return err
			}
			return os.WriteFile(outFile, raw, 0o600)
		},
	}
	exportCmd.Flags().StringVarP(&outFile, "out", "o", "-", "Output file path (or - for stdout)")
	exportCmd.Flags().BoolVar(&sign, "sign", true, "Sign export with ML-DSA-87")

	var inFile string
	var dryRun bool
	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Import encrypted logical state snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(inFile)
			if err != nil {
				return err
			}
			var b exportedBundleFile
			if err := json.Unmarshal(raw, &b); err != nil {
				return err
			}
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewStateServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.ImportState(cmd.Context(), connect.NewRequest(&sigilsv1.ImportStateRequest{
				Snapshot:         b.Snapshot,
				Checksum:         b.Checksum,
				Signature:        b.Signature,
				SigningPublicKey: b.SigningPublicKey,
				DryRun:           dryRun,
			}))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "applied=%v clusters=%d machines=%d conflicts=%d\n",
				resp.Msg.GetApplied(), resp.Msg.GetClustersImported(), resp.Msg.GetMachinesImported(), len(resp.Msg.GetConflicts()))
			if !dryRun && (!resp.Msg.GetApplied() || len(resp.Msg.GetConflicts()) > 0) {
				return fmt.Errorf("import did not apply (applied=%v, conflicts=%v)", resp.Msg.GetApplied(), resp.Msg.GetConflicts())
			}
			return nil
		},
	}
	importCmd.Flags().StringVarP(&inFile, "in", "i", "", "Input snapshot file path")
	importCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Check for conflicts without writing")
	_ = importCmd.MarkFlagRequired("in")

	var targetURL, targetToken, targetCA string
	var targetH2C bool
	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Transactionally migrate state from current server to a target Sigils server (with zero-drift verification)",
		RunE: func(cmd *cobra.Command, args []string) error {
			srcCtx, err := gf.resolveContext()
			if err != nil {
				return err
			}
			dstCtx := ClientContext{
				Endpoint:  targetURL,
				Token:     targetToken,
				TLSCAFile: targetCA,
				H2C:       targetH2C,
			}
			res, err := MigrateState(cmd.Context(), srcCtx, dstCtx)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Migration succeeded with zero config-hash drift: clusters=%d machines=%d topology_nodes=%d patches=%d\n",
				res.GetClustersImported(), res.GetMachinesImported(), res.GetTopologyNodesImported(), res.GetPatchesImported())
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Next steps: run `sigils login` against the target server, then securely shred local ./sigils.db and ./sigils.key.")
			return nil
		},
	}
	migrateCmd.Flags().StringVar(&targetURL, "to", "", "Target Sigils server URL (e.g. https://sigils.mgmt.internal:9090)")
	migrateCmd.Flags().StringVar(&targetToken, "target-token", "", "Bearer token for target server")
	migrateCmd.Flags().StringVar(&targetCA, "target-ca", "", "CA bundle PEM for target server")
	migrateCmd.Flags().BoolVar(&targetH2C, "target-h2c", false, "Use h2c for target server")
	_ = migrateCmd.MarkFlagRequired("to")

	rotateCmd := &cobra.Command{
		Use:   "rotate-key",
		Short: "Rotate the active master encryption key and re-wrap all cluster envelopes",
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := gf.resolveContext()
			if err != nil {
				return err
			}
			hc, err := newConnectHTTPClient(cc)
			if err != nil {
				return err
			}
			cli := sigilsv1connect.NewStateServiceClient(hc, cc.Endpoint, clientOpts(cc)...)
			resp, err := cli.RotateMasterKey(cmd.Context(), connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "rotated master key: new_key_id=%s clusters_rewrapped=%d\n",
				resp.Msg.GetNewKeyId(), resp.Msg.GetClustersRewrapped())
			return nil
		},
	}

	stateCmd.AddCommand(exportCmd, importCmd, migrateCmd, rotateCmd)
	return stateCmd
}
