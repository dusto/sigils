## MODIFIED Requirements

### Requirement: Deterministic 7-stage rendering and two-phase stage gating
Stage 0 SHALL render each machine against its own `observed_talos_version` and the cluster's observed Kubernetes
version (the lowest `observed_k8s_version` across control-plane machines), or the machine's `catchup_k8s_version`
while it is mid-chain. It SHALL fall back to the cluster's desired versions only when nothing has been observed. The
rendered Talos version SHALL pass the SDK ceiling check and never be replaced by desired when it fails.

#### Scenario: Desired Kubernetes bump does not leak kubelet images
- **WHEN** `cluster.kubernetes_version` is raised while every control plane still observes the old version
- **THEN** every machine's rendered kubelet image and `desired_config_hash` stay unchanged until the Kubernetes rollout records the new observed version
