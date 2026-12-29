#!/usr/bin/env bash
# Print an ADR without its archived PR discussion (to save tokens for agents).
#   usage: scripts/read-adr.sh <adr-file> [--with-discussion]
# Everything from <!-- adr-discussion:start --> onward is omitted by default,
# with a one-line footer noting how much archived discussion was skipped.
set -euo pipefail

file=${1:?usage: scripts/read-adr.sh <adr-file> [--with-discussion]}
flag=${2:-}

if [ ! -f "$file" ]; then
  echo "error: file not found: $file" >&2
  exit 1
fi

case "$flag" in
  "")
    awk '
      /^<!-- adr-discussion:start -->/ { skipping = 1; skipped_lines++; next }
      skipping {
        skipped_lines++
        skipped_words += NF
        next
      }
      { print }
      END {
        if (skipping) {
          printf "[Discussion archive omitted: %d lines (~%d words). Pass --with-discussion to read.]\n", skipped_lines, skipped_words
        }
      }
    ' "$file"
    ;;
  --with-discussion)
    cat "$file"
    ;;
  *)
    echo "error: unknown option '$flag' (expected --with-discussion)" >&2
    exit 1
    ;;
esac
