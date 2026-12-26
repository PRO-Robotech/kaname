#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/previous-image.sh
source "$fixtures/previous-image.sh"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
mode=invitation
# The second checkout is only available during image construction.
migration_manifest . HEAD > "$temp/current"
head -n 190 "$temp/current" > "$temp/old"
compare_migrations "$temp/old" "$temp/current"

reject_pair() {
  if compare_migrations "$1" "$2" >/dev/null 2>&1; then
    printf 'Invalid invitation image pair accepted (%s)\n' "$3" >&2
    exit 1
  fi
}

sed '1d' "$temp/old" > "$temp/missing"
sed '1s/100644/100755/' "$temp/old" > "$temp/mode"
sed '100s/blob [0-9a-f]*/blob 0000000000000000000000000000000000000000/' "$temp/old" > "$temp/content"
sed '190s/20261227060000/20261227060001/' "$temp/current" > "$temp/wrong-boundary"
sed '191s/20261227063000/20261227063001/' "$temp/current" > "$temp/wrong-transition"
head -n 191 "$temp/current" > "$temp/extra"
head -n 190 "$temp/wrong-boundary" > "$temp/wrong-prefix"
for change in missing mode content extra; do
  reject_pair "$temp/$change" "$temp/current" "$change"
done
reject_pair "$temp/old" "$temp/old" no-transition
reject_pair "$temp/old" "$temp/wrong-transition" wrong-transition
reject_pair "$temp/wrong-prefix" "$temp/wrong-boundary" wrong-boundary
