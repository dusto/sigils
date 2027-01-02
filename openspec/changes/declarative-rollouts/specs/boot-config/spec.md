## MODIFIED Requirements

### Requirement: Machine configuration HTTP endpoint
`GET /machineconfig` SHALL render the same observed-version contract as `RenderMachineConfig`; a machine that has
never reported a version renders against the cluster's desired versions.
