package local

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakeTalosMachineServer struct {
	talosmachine.UnimplementedMachineServiceServer
	versionTag string
}

func (f *fakeTalosMachineServer) Version(_ context.Context, _ *emptypb.Empty) (*talosmachine.VersionResponse, error) {
	return &talosmachine.VersionResponse{
		Messages: []*talosmachine.Version{
			{
				Version: &talosmachine.VersionInfo{Tag: f.versionTag},
			},
		},
	}, nil
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "talos-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestWaitMaintenanceReadyRejectsConfiguredMTLSAndAcceptsMaintenanceAPI(t *testing.T) {
	cert, pool := generateSelfSignedCert(t)

	tests := []struct {
		name       string
		clientAuth tls.ClientAuthType
		clientCAs  *x509.CertPool
		timeout    time.Duration
		wantErr    bool
	}{
		{
			name:       "rejects configured mTLS apid",
			clientAuth: tls.RequireAndVerifyClientCert,
			clientCAs:  pool,
			timeout:    150 * time.Millisecond,
			wantErr:    true,
		},
		{
			name:       "accepts maintenance-mode TLS without client auth",
			clientAuth: tls.NoClientCert,
			timeout:    2 * time.Second,
			wantErr:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
				ClientAuth:   tc.clientAuth,
				ClientCAs:    tc.clientCAs,
			})))
			talosmachine.RegisterMachineServiceServer(srv, &fakeTalosMachineServer{versionTag: "v1.14.9"})
			go func() { _ = srv.Serve(lis) }()
			defer srv.Stop()

			cli := &TalosNodeClient{MaintenancePollInterval: 20 * time.Millisecond}
			err = cli.WaitMaintenanceReady(context.Background(), lis.Addr().String(), tc.timeout)
			if (err != nil) != tc.wantErr {
				t.Fatalf("WaitMaintenanceReady err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func healthyServices(includeEtcd bool) []*talosmachine.ServiceInfo {
	svcs := []*talosmachine.ServiceInfo{
		{Id: "apid", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
		{Id: "machined", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
	}
	if includeEtcd {
		svcs = append(svcs, &talosmachine.ServiceInfo{
			Id: "etcd", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true},
		})
	}
	return svcs
}

func TestValidateUpgradeHealthAffirmativeServicesAndEtcdQuorumMargin(t *testing.T) {
	voters3 := []*talosmachine.EtcdMember{
		{Id: 1, Hostname: "cp-1"},
		{Id: 2, Hostname: "cp-2"},
		{Id: 3, Hostname: "cp-3"},
	}
	voters5 := []*talosmachine.EtcdMember{
		{Id: 1, Hostname: "cp-1"},
		{Id: 2, Hostname: "cp-2"},
		{Id: 3, Hostname: "cp-3"},
		{Id: 4, Hostname: "cp-4"},
		{Id: 5, Hostname: "cp-5"},
	}
	status := func(id, leader uint64) *talosmachine.EtcdMemberStatus {
		return &talosmachine.EtcdMemberStatus{MemberId: id, Leader: leader}
	}

	cases := []struct {
		name        string
		obsTag      string
		wantNorm    string
		services    []*talosmachine.ServiceInfo
		members     []*talosmachine.EtcdMember
		statuses    []*talosmachine.EtcdMemberStatus
		upgraded    *talosmachine.EtcdMemberStatus
		alarms      []*talosmachine.EtcdMemberAlarm
		checkEtcd   bool
		remainingCP int
		wantErr     string
	}{
		{
			name:     "worker missing apid service entry fails",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: []*talosmachine.ServiceInfo{
				{Id: "machined", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
			},
			wantErr: "apid missing",
		},
		{
			name:     "worker nil health entry fails",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: []*talosmachine.ServiceInfo{
				{Id: "apid", State: "Running", Health: nil},
				{Id: "machined", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
			},
			wantErr: "missing health status",
		},
		{
			name:     "worker unknown health fails",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: []*talosmachine.ServiceInfo{
				{Id: "apid", State: "Running", Health: &talosmachine.ServiceHealth{Unknown: true, Healthy: true}},
				{Id: "machined", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
			},
			wantErr: "health is unknown",
		},
		{
			name:     "worker non-running service fails",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: []*talosmachine.ServiceInfo{
				{Id: "apid", State: "Starting", Health: &talosmachine.ServiceHealth{Healthy: true}},
				{Id: "machined", State: "Running", Health: &talosmachine.ServiceHealth{Healthy: true}},
			},
			wantErr: "expected Running",
		},
		{
			name:     "worker affirmative healthy passes",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: healthyServices(false),
		},
		{
			name:        "cp missing etcd service fails",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(false),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 2,
			wantErr:     "etcd missing",
		},
		{
			name:        "cp 3-node with only local status cannot advance (insufficient healthy voters)",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 2,
			wantErr:     "quorum not met",
		},
		{
			name:        "cp 3-node with 2/3 healthy cannot advance when next CP remains",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "insufficient etcd quorum margin",
		},
		{
			name:        "cp 2-voter cluster CANNOT advance because taking either voter offline loses quorum (2-1=1 < quorum 2)",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     []*talosmachine.EtcdMember{{Id: 1, Hostname: "cp-1"}, {Id: 2, Hostname: "cp-2"}},
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "insufficient etcd quorum margin",
		},
		{
			name:        "cp 1-voter single-node cluster passes",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     []*talosmachine.EtcdMember{{Id: 1, Hostname: "cp-1"}},
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 0,
		},
		{
			name:        "cp 3-node with 3/3 healthy can advance",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 2,
		},
		{
			name:        "cp 5-node with 4/5 healthy can advance (4-1=3 >= quorum 3)",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters5,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1), status(4, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
		},
		{
			name:        "cp 5-node with 3/5 healthy cannot advance when next CP remains (3-1=2 < quorum 3)",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters5,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "insufficient etcd quorum margin",
		},
		{
			name:        "cp active etcd alarm blocks advancing",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1), status(3, 1)},
			upgraded:    status(1, 1),
			alarms:      []*talosmachine.EtcdMemberAlarm{{MemberId: 2, Alarm: talosmachine.EtcdMemberAlarm_NOSPACE}},
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "active alarm",
		},
		{
			name:        "cp split-brain conflicting leaders fails",
			obsTag:      "v1.14.9",
			wantNorm:    "1.14.9",
			services:    healthyServices(true),
			members:     voters3,
			statuses:    []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 2), status(3, 2)},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "split-brain",
		},
		{
			name:     "cp learners do not count as voting members",
			obsTag:   "v1.14.9",
			wantNorm: "1.14.9",
			services: healthyServices(true),
			members: []*talosmachine.EtcdMember{
				{Id: 1, Hostname: "cp-1"},
				{Id: 2, Hostname: "cp-2"},
				{Id: 3, Hostname: "cp-3"},
				{Id: 4, Hostname: "cp-4", IsLearner: true},
			},
			statuses: []*talosmachine.EtcdMemberStatus{
				status(1, 1),
				status(2, 1),
				{MemberId: 4, Leader: 1, IsLearner: true},
			},
			upgraded:    status(1, 1),
			checkEtcd:   true,
			remainingCP: 1,
			wantErr:     "insufficient etcd quorum margin",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateUpgradeHealth(tc.obsTag, tc.wantNorm, tc.services, tc.members, tc.statuses, tc.upgraded, tc.alarms, tc.checkEtcd, tc.remainingCP)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected nil error, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}

	// Pre-upgrade quorum-margin check MUST reject a 2-voter cluster BEFORE disrupting the first node.
	voters2 := []*talosmachine.EtcdMember{{Id: 1, Hostname: "cp-1"}, {Id: 2, Hostname: "cp-2"}}
	if err := validateEtcdQuorum(voters2, []*talosmachine.EtcdMemberStatus{status(1, 1), status(2, 1)}, status(1, 1), nil, true); err == nil || !strings.Contains(err.Error(), "insufficient etcd quorum margin") {
		t.Fatalf("expected pre-upgrade disruption check to reject 2-voter cluster, got: %v", err)
	}
}

func TestUpgradeKubernetesUsesTalosSDKInMemoryWithoutExternalCLI(t *testing.T) {
	// Ensure UpgradeKubernetes never looks up or requires any external CLI binary on PATH.
	t.Setenv("PATH", "")

	cli := NewTalosNodeClient()
	tests := []struct {
		name        string
		addr        string
		talosConfig []byte
		wantErrSub  string
	}{
		{
			name:        "empty management address rejected",
			addr:        "",
			talosConfig: []byte("invalid"),
			wantErrSub:  "management address",
		},
		{
			name:        "invalid talosconfig parsed in-memory without talosctl lookup",
			addr:        "127.0.0.1:50000",
			talosConfig: []byte("not-a-talosconfig"),
			wantErrSub:  "parse ephemeral talosconfig",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := cli.UpgradeKubernetes(context.Background(), tc.addr, tc.talosConfig, "v1.33.1", true)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("UpgradeKubernetes err=%v, want substring %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestApplyRequiresReboot(t *testing.T) {
	tests := []struct {
		name    string
		mode    talosmachine.ApplyConfigurationRequest_Mode
		details string
		want    bool
	}{
		{name: "talos v1.14 no-reboot apply", mode: talosmachine.ApplyConfigurationRequest_NO_REBOOT, details: "Applied configuration without a reboot", want: false},
		{name: "talos v1.14 no-reboot dry run", mode: talosmachine.ApplyConfigurationRequest_NO_REBOOT, details: "Dry run summary:\nApplied configuration without a reboot (skipped in dry-run).\nConfig diff:\n+ labels", want: false},
		{name: "staged apply waits for next reboot", mode: talosmachine.ApplyConfigurationRequest_STAGED, details: "Staged configuration to be applied after the next reboot", want: true},
		//nolint:staticcheck // legacy REBOOT mode
		{name: "legacy reboot mode", mode: talosmachine.ApplyConfigurationRequest_REBOOT, details: "Applied configuration with a reboot", want: true},
		{name: "explicit reboot requirement in details", mode: talosmachine.ApplyConfigurationRequest_NO_REBOOT, details: "change requires a reboot", want: true},
		{name: "empty response", mode: talosmachine.ApplyConfigurationRequest_NO_REBOOT, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := applyRequiresReboot(tc.mode, tc.details); got != tc.want {
				t.Fatalf("applyRequiresReboot(%s, %q) = %v, want %v", tc.mode, tc.details, got, tc.want)
			}
		})
	}
}
