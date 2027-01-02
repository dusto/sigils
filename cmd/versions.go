package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
)

func versionClient(gf *globalFlags) (sigilsv1connect.VersionServiceClient, error) {
	cc, err := gf.resolveContext()
	if err != nil {
		return nil, err
	}
	hc, err := newConnectHTTPClient(cc)
	if err != nil {
		return nil, err
	}
	return sigilsv1connect.NewVersionServiceClient(hc, cc.Endpoint, clientOpts(cc)...), nil
}

// printProto prints a protobuf message as JSON with proto field names, enum names, and
// RFC 3339 timestamps.
func printProto(cmd *cobra.Command, m proto.Message) error {
	b, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(m)
	if err != nil {
		return err
	}
	// protojson output whitespace is intentionally unstable; re-indent for stable output.
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), buf.String())
	return err
}

// errVersionCheckFailed is returned (exit status 1) when CheckVersions reports a rejection.
var errVersionCheckFailed = errors.New("version check failed")

func newVersionsCmd(gf *globalFlags) *cobra.Command {
	vCmd := &cobra.Command{
		Use:   "versions",
		Short: "Inspect supported Talos/Kubernetes versions and manage the default version pair",
		Long: "Support and upgrade paths come only from the Talos SDK compiled into the server plus a " +
			"no-minor-skip rule; the release inventory records which releases exist.",
	}

	vCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List known releases with SDK support, the SDK ceiling, and the resolved default",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.ListVersions(cmd.Context(), connect.NewRequest(&sigilsv1.ListVersionsRequest{}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	})

	var talosVer, k8sVer, curTalos, curK8s string
	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "Dry-run the pair and upgrade checks without changing anything",
		Example: "  sigils versions check --talos v1.14.9 --kubernetes v1.37.1\n" +
			"  sigils versions check --talos v1.14.9 --current-talos v1.13.5 --current-kubernetes v1.36.2",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.CheckVersions(cmd.Context(), connect.NewRequest(&sigilsv1.CheckVersionsRequest{
				TalosVersion:             talosVer,
				KubernetesVersion:        k8sVer,
				CurrentTalosVersion:      curTalos,
				CurrentKubernetesVersion: curK8s,
			}))
			if err != nil {
				return err
			}
			if err := printProto(cmd, resp.Msg); err != nil {
				return err
			}
			if !resp.Msg.GetOk() {
				cmd.SilenceUsage = true
				return errVersionCheckFailed
			}
			return nil
		},
	}
	checkCmd.Flags().StringVar(&talosVer, "talos", "", "Target Talos version")
	checkCmd.Flags().StringVar(&k8sVer, "kubernetes", "", "Target Kubernetes version")
	checkCmd.Flags().StringVar(&curTalos, "current-talos", "", "Cluster's current Talos version (checks a Talos upgrade)")
	checkCmd.Flags().StringVar(&curK8s, "current-kubernetes", "", "Cluster's current Kubernetes version (checks a Kubernetes upgrade)")
	vCmd.AddCommand(checkCmd)

	vCmd.AddCommand(newVersionsDefaultCmd(gf), newVersionsAddReleaseCmd(gf), newVersionsSyncCmd(gf))
	vCmd.AddCommand(&cobra.Command{
		Use:   "release <talos-version>",
		Short: "Show a Talos release with its SDK support and Image Factory extensions/overlays",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.GetTalosRelease(cmd.Context(), connect.NewRequest(&sigilsv1.GetTalosReleaseRequest{Version: args[0]}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	})
	return vCmd
}

func newVersionsSyncCmd(gf *globalFlags) *cobra.Command {
	var dryRun bool
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Sync Talos/Kubernetes releases from upstream (or the configured mirror) now",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.SyncVersions(cmd.Context(), connect.NewRequest(&sigilsv1.SyncVersionsRequest{DryRun: dryRun}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	syncCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Report what would be added without writing anything")
	syncCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show the last sync run per source, the schedule, and whether sync is enabled",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.GetSyncStatus(cmd.Context(), connect.NewRequest(&sigilsv1.GetSyncStatusRequest{}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	})
	return syncCmd
}

func newVersionsDefaultCmd(gf *globalFlags) *cobra.Command {
	defCmd := &cobra.Command{Use: "default", Short: "Show or set the global default version pair"}
	defCmd.AddCommand(&cobra.Command{
		Use:   "get",
		Short: "Show the default mode and the pair new clusters get",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.GetDefaultVersions(cmd.Context(), connect.NewRequest(&sigilsv1.GetDefaultVersionsRequest{}))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg.GetDefaults())
		},
	})

	var pin, latest bool
	var talosVer, k8sVer string
	setCmd := &cobra.Command{
		Use:   "set",
		Short: "Pin the default to a checked pair, or follow the latest supported pair",
		Example: "  sigils versions default set --pin --talos v1.14.9 --kubernetes v1.36.2\n" +
			"  sigils versions default set --latest",
		RunE: func(cmd *cobra.Command, _ []string) error {
			req := &sigilsv1.SetDefaultVersionsRequest{}
			switch {
			case pin:
				if talosVer == "" || k8sVer == "" {
					return errors.New("--pin requires --talos and --kubernetes")
				}
				req.Mode = sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED
				req.TalosVersion, req.KubernetesVersion = talosVer, k8sVer
			case latest:
				if talosVer != "" || k8sVer != "" {
					return errors.New("--latest does not take --talos or --kubernetes")
				}
				req.Mode = sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_LATEST
			default:
				return errors.New("one of --pin or --latest is required")
			}
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.SetDefaultVersions(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg.GetDefaults())
		},
	}
	setCmd.Flags().BoolVar(&pin, "pin", false, "Pin the default to --talos/--kubernetes")
	setCmd.Flags().BoolVar(&latest, "latest", false, "Follow the newest supported pair")
	setCmd.Flags().StringVar(&talosVer, "talos", "", "Talos version to pin")
	setCmd.Flags().StringVar(&k8sVer, "kubernetes", "", "Kubernetes version to pin")
	setCmd.MarkFlagsMutuallyExclusive("pin", "latest")
	defCmd.AddCommand(setCmd)
	return defCmd
}

func newVersionsAddReleaseCmd(gf *globalFlags) *cobra.Command {
	var kind, version, releasedAt string
	addCmd := &cobra.Command{
		Use:   "add-release",
		Short: "Record a release manually (e.g. air-gapped installs); cannot bypass the SDK check",
		RunE: func(cmd *cobra.Command, _ []string) error {
			req := &sigilsv1.AddReleaseRequest{Version: version}
			switch strings.ToLower(kind) {
			case "talos":
				req.Kind = sigilsv1.ReleaseKind_RELEASE_KIND_TALOS
			case "kubernetes", "k8s":
				req.Kind = sigilsv1.ReleaseKind_RELEASE_KIND_KUBERNETES
			default:
				return fmt.Errorf("--kind must be talos or kubernetes, got %q", kind)
			}
			if releasedAt != "" {
				t, err := time.Parse(time.RFC3339, releasedAt)
				if err != nil {
					return fmt.Errorf("--released-at: %w", err)
				}
				req.ReleasedAt = timestamppb.New(t)
			}
			cli, err := versionClient(gf)
			if err != nil {
				return err
			}
			resp, err := cli.AddRelease(cmd.Context(), connect.NewRequest(req))
			if err != nil {
				return err
			}
			return printProto(cmd, resp.Msg)
		},
	}
	addCmd.Flags().StringVar(&kind, "kind", "", "Release kind: talos or kubernetes")
	addCmd.Flags().StringVar(&version, "version", "", "Release version (e.g. v1.14.9)")
	addCmd.Flags().StringVar(&releasedAt, "released-at", "", "Optional release time (RFC 3339)")
	_ = addCmd.MarkFlagRequired("kind")
	_ = addCmd.MarkFlagRequired("version")
	return addCmd
}
