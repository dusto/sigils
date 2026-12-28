<!--
Self-contained implementation slice derived from openspec/changes/<id>/tasks.md.
Paste the governing ADR rule text verbatim so an implementer can pick it up cold.
-->

# Sub-task: <short action title>

- **Change**: `openspec/changes/<change-id>/`
- **Target files**: `<path1>`, `<path2>`
- **Contract**: `docs/contracts/<file>.md` (section `<heading>`)
- **Dependencies**: `<prior task or none>`

## Governing ADR rules (snapshot — source of truth is `docs/adr/`)

- `S-NNNN R1`: <paste rule text verbatim>

## Specification slice

<Link or summary of the WHEN/THEN scenarios this slice satisfies.>

## Verify

```sh
go test ./...
scripts/check-adr-refs.sh .
```
