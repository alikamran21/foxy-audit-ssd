#!/usr/bin/env bash
# CY321 SSD course repo (plan ssd-1, amendment A3).
#
# Prints the pytest arguments that leave out the tests listed in
# ci/excluded-path-tests.txt (they read a file this repository does not hold)
# and ci/changed-ci-tests.txt (they pin production's ci.yml, which this
# repository changes), one argument per line. Use it as
#   mapfile -t ARGS < <(bash ci/pytest-args.sh CWD ROOTDIR SCOPE)
#   pytest ... "${ARGS[@]}"
# where, all relative to the repository root:
#   CWD     the folder pytest runs in (--ignore paths are relative to it)
#   ROOTDIR pytest's rootdir (node IDs are relative to it): sdk for sdk/,
#           backend for backend/, . for verifier/ and demo/
#   SCOPE   only list entries under this path are used
# List entries are repository-relative. A line "ignore: PATH" ignores a test
# file that fails at collection; any other non-comment line is a node ID to
# deselect.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cwd="${1:?CWD}"; rootdir="${2:?ROOTDIR}"; scope="${3:?SCOPE}"
strip() {
  if [ "$2" = "." ]; then printf '%s' "$1"; else printf '%s' "${1#"$2"/}"; fi
}
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  case "$line" in ''|'#'*) continue ;; esac
  if [[ "$line" == ignore:* ]]; then
    path="${line#ignore:}"; path="${path# }"
    [[ "$path" == "$scope"/* ]] || continue
    printf -- '--ignore=%s\n' "$(strip "$path" "$cwd")"
  else
    [[ "$line" == "$scope"/* ]] || continue
    printf -- '--deselect=%s\n' "$(strip "$line" "$rootdir")"
  fi
done < <(cat "$here/excluded-path-tests.txt" "$here/changed-ci-tests.txt")
