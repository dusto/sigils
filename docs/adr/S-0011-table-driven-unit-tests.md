# S-0011: Table-driven unit tests for deterministic logic

- Status: accepted
- Date: 2026-12-29
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils contains substantial deterministic business logic across validation, state-machine transitions, RBAC and policy evaluation, error mapping, label precedence, and multi-stage configuration rendering. When unit tests for these behaviors are written as copy-pasted standalone functions or sequential assertions inside a single test body, new edge cases are harder to add, failures obscure which scenario broke, and subtle state leaks between assertions can hide regressions.

Standardizing on Go's idiomatic table-driven subtest pattern (`[]struct{ name string; ... }` with `t.Run(tc.name, ...)`) keeps unit tests concise, makes matrix gaps immediately visible in code review, and allows running or isolating any individual case with `go test -run`.

## Decision

- **R1** Unit tests covering input validation, state-machine transitions, authorization/policy evaluation, error mapping, or rendering/precedence logic MUST be structured as table-driven tests (`[]struct{ name string; ... }` with `t.Run(tc.name, ...)`).
- **R2** Each table-driven subtest row MUST have a descriptive `name`, isolate mutable fixtures per subtest so cases do not depend on execution order, and assert specific error codes/types or outputs rather than only checking `err != nil`.
- **R3** Multi-step stateful integration, concurrency/barrier, and end-to-end workflow tests MAY remain standalone `Test*` functions when expressing them as a table would obscure lifecycle ordering or synchronization.

## Consequences

- Adding a new regression case to validation, RBAC, rendering, or state-transition logic typically requires appending one row to an existing test table rather than duplicating test boilerplate.
- `go test -v -run TestFoo/case_name` can target individual scenarios directly during debugging and CI triage.
- Reviewers can distinguish intentional standalone lifecycle/concurrency tests (`R3`) from unit-level decision matrices that belong in a table (`R1`, `R2`).
