#!/usr/bin/env bash
# Extracts the CHANGELOG.md section for a release version (without the "v"
# prefix), stopping before the next "## [" section. Used by the release
# workflow to build GitHub Release notes.
set -euo pipefail
version="${1:?usage: extract-changelog.sh <version> [changelog-file]}"
file="${2:-CHANGELOG.md}"
if [[ ! -f "$file" ]]; then
  echo "changelog file not found: $file" >&2
  exit 1
fi
awk -v ver="$version" '
  BEGIN {
    found = 0
    plain = "## [" ver "]"
    prefixed = "## [v" ver "]"
  }
  index($0, plain) == 1 || index($0, prefixed) == 1 {
    found = 1
    next
  }
  found && index($0, "## [") == 1 { exit }
  found && /^\[[^]]+\]: / { exit }
  found { print }
' "$file"
