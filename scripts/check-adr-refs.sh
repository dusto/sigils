#!/usr/bin/env bash
# Verify ADR files in docs/adr/ and every ADR citation in the repo.
#   usage: scripts/check-adr-refs.sh [repo-root]
#
# Checks:
#   - Every ADR file in docs/adr/ is named S-NNNN-<slug>.md
#   - Status is proposed|accepted|rejected|withdrawn|superseded
#   - rejected/withdrawn have an "## Outcome" section
#   - superseded names its successor in Superseded-by
#   - any "## Discussion archive" is wrapped in <!-- adr-discussion:start --> .. <!-- adr-discussion:end -->
#   - Every cited S-NNNN (and optional Rn) across the repo exists and has rule Rn
#   - Outside docs/adr/, only accepted ADRs may be cited (S-0010 R3)
#
# A line containing "adr-check:ignore" is skipped (use sparingly for examples).
set -euo pipefail
shopt -s nullglob

root=$(cd "${1:-.}" && pwd)
adr_dir="$root/docs/adr"
prefix="S"

if [ ! -d "$adr_dir" ]; then
  echo "error: ADR directory '$adr_dir' not found" >&2
  exit 1
fi

errs=0
err() { echo "error: $*" >&2; errs=$((errs + 1)); }

strip_discussion() {
  awk '
    /^<!-- adr-discussion:start -->/ { in_disc = 1; print ""; next }
    /^<!-- adr-discussion:end -->/   { in_disc = 0; print ""; next }
    in_disc { print ""; next }
    { print }
  ' "$1"
}
status_of() {
  awk '
    /^<!-- adr-discussion:start -->/ { in_disc = 1; next }
    /^<!-- adr-discussion:end -->/   { in_disc = 0; next }
    !in_disc && /^- Status: */ { sub(/^- Status: */, ""); print; exit }
  ' "$1"
}
superseded_by_of() {
  awk '
    /^<!-- adr-discussion:start -->/ { in_disc = 1; next }
    /^<!-- adr-discussion:end -->/   { in_disc = 0; next }
    !in_disc && /^- Superseded-by: */ { sub(/^- Superseded-by: */, ""); print; exit }
  ' "$1"
}
has_outcome() {
  awk '
    /^<!-- adr-discussion:start -->/ { in_disc = 1; next }
    /^<!-- adr-discussion:end -->/   { in_disc = 0; next }
    !in_disc && /^## Outcome/ { found = 1; exit }
    END { exit !found }
  ' "$1"
}
has_rule() {
  awk -v prefix="- **$2**" '
    /^<!-- adr-discussion:start -->/ { in_disc = 1; next }
    /^<!-- adr-discussion:end -->/   { in_disc = 0; next }
    !in_disc && index($0, prefix) == 1 { found = 1; exit }
    END { exit !found }
  ' "$1"
}

# 1. Validate every ADR file in docs/adr/
for f in "$adr_dir"/*.md; do
  b=$(basename "$f")
  [ "$b" = "README.md" ] && continue
  fr=${f#"$root"/}
  [[ $b =~ ^${prefix}-[0-9]{4}-.+\.md$ ]] || err "$fr: must be named ${prefix}-NNNN-<slug>.md (S-0010 R1)"
  if grep -q '^<!-- adr-discussion:start -->' "$f"; then
    grep -q '^<!-- adr-discussion:end -->' "$f" || err "$fr: unclosed <!-- adr-discussion:start --> block"
  elif grep -q '^## Discussion archive' "$f"; then
    err "$fr: '## Discussion archive' must be wrapped in <!-- adr-discussion:start --> .. <!-- adr-discussion:end -->"
  fi
  s=$(status_of "$f")
  case $s in
    proposed|accepted) ;;
    rejected|withdrawn)
      has_outcome "$f" || err "$fr: $s ADR needs an '## Outcome' section"
      ;;
    superseded)
      sb=$(superseded_by_of "$f")
      [[ $sb =~ ^${prefix}-[0-9]{4}$ ]] || err "$fr: superseded ADR must name its successor in Superseded-by"
      ;;
    *) err "$fr: invalid Status '$s'" ;;
  esac
done

# 2. Scan files for ADR citations (S-NNNN or S-NNNN Rn)
if git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then
  files=$(git -C "$root" ls-files --cached --others --exclude-standard)
else
  files=$(cd "$root" && find . -type f -not -path './.git/*' | sed 's|^\./||')
fi

while IFS= read -r file; do
  [ -f "$root/$file" ] || continue
  # Skip templates and scripts containing placeholder patterns
  case "$file" in
    docs/templates/*|scripts/*) continue ;;
  esac
  in_adr=0
  [[ $file == docs/adr/* ]] && in_adr=1

  while IFS=: read -r line cite; do
    id=${cite%% *}
    rule=""
    [[ $cite == *" "* ]] && rule=${cite#* }
    where="$file:$line: $cite"

    adr=( "$adr_dir/$id"-*.md )
    if [ ${#adr[@]} -eq 0 ]; then
      err "$where: no such ADR"
      continue
    fi
    s=$(status_of "${adr[0]}")
    if [ $in_adr -eq 0 ] && [ "$s" != "accepted" ]; then
      case $s in
        superseded)
          err "$where: $id is superseded by $(superseded_by_of "${adr[0]}"); cite that instead (S-0010 R3)"
          ;;
        proposed)
          err "$where: $id is not decided yet; accept its ADR first (S-0010 R3)"
          ;;
        *)
          err "$where: $id was $s; it cannot be cited (S-0010 R3)"
          ;;
      esac
      continue
    fi
    if [ -n "$rule" ] && ! has_rule "${adr[0]}" "$rule"; then
      err "$where: $id has no rule $rule"
    fi
  done < <({
    if [ $in_adr -eq 1 ]; then
      strip_discussion "$root/$file" | grep -In -v 'adr-check:ignore'
    else
      grep -In -v 'adr-check:ignore' "$root/$file"
    fi
  } 2>/dev/null \
    | grep -oE "^[0-9]+:|\b${prefix}-[0-9]{4}( R[0-9]+)?\b" \
    | awk '/^[0-9]+:$/ { n = $0; next } { print n $0 }' || true)
done <<<"$files"

if [ $errs -gt 0 ]; then
  echo "$errs ADR error(s)" >&2
  exit 1
fi
echo "ADRs OK (sigils, prefix $prefix)"
