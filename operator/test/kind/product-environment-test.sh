#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077

fixtures=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(cd -- "$fixtures/../../.." && pwd)
fixture_dir=$(mktemp -d)
trap 'rm -rf -- "$fixture_dir"' EXIT
work="$fixture_dir/work"
mkdir "$work"
trace="$fixture_dir/trace"
printf '%s\n' '{"values":[]}' > "$fixture_dir/env-template.json"

# Load the two probe paths without invoking the Kind dispatcher.
# shellcheck source=/dev/null
source <(sed -n '/^product_tests() ($/,/^)$/p' "$fixtures/product.sh")
declare -F product_tests >/dev/null

fail() { printf '%s\n' "$1" >&2; exit 1; }
assert_kind_context() { :; }
assert_provenance() { :; }
cleanup_forwards() { :; }
public_bundle() { printf '%s\n' fixture-ca; }
# shellcheck disable=SC2034 # product_tests uses the port supplied by this fixture.
forward() { forward_port=12345; }

kn() {
  [[ $1 == get && $2 == secret && $3 == kaname-ci-edge-client ]] ||
    fail 'Unexpected Kubernetes call in the fixture'
  printf '%s\n' Zml4dHVyZQ==
}

openssl() {
  case "$*" in
    'rand -hex 8') printf '%s\n' "$fixture_address_id" ;;
    'rand -hex 32') printf '%s\n' fixture-password ;;
    *) fail 'Unexpected random input request in the fixture' ;;
  esac
}

python3() {
  local script=${1##*/} destination=''
  shift
  while (($#)); do
    if [[ $1 == --env-file ]]; then
      destination=$2
      shift
    fi
    shift
  done
  [[ $KANAME_STAND_LANE_EMAIL == "kind-$fixture_address_id@kaname.example.test" &&
    $KANAME_STAND_LANE_PASSWORD == fixture-password ]] ||
    fail 'Probe did not use its own fixture credentials'
  case "$script" in
    seed_login_lane.py)
      if [[ -n $destination ]]; then
        [[ $destination == "$work/"* ]] || fail 'Probe tried to write outside its work directory'
        command python3 -B - "$repo/tests/authz-fixtures" "$destination" "$fixture_dir/env-template.json" <<'PYCODE'
import os
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from seed_own_stand import Unmet, write_env

try:
    write_env(
        {
            "loginLaneEmail": os.environ["KANAME_STAND_LANE_EMAIL"],
            "loginLanePassword": os.environ["KANAME_STAND_LANE_PASSWORD"],
        },
        Path(sys.argv[2]),
        Path(sys.argv[3]),
    )
except (OSError, ValueError, Unmet):
    raise SystemExit("The probe environment could not be initialized") from None
PYCODE
        printf '%s\n' "$destination" >> "$fixture_dir/env-paths"
        printf '%s\n' seed >> "$trace"
      else
        printf '%s\n' internal-seed >> "$trace"
      fi
      ;;
    owner-session.py) printf '%s\n' session >> "$trace" ;;
    product-folders.py) printf '%s\n' folders >> "$trace" ;;
    *) fail 'Unexpected Python call in the fixture' ;;
  esac
}

curl() {
  case "${*: -1}" in
    */iam/v1/accounts/acc0000000000000000)
      printf '%s\n' anonymous >> "$trace"
      printf '%s' 401
      ;;
    */readyz)
      printf '%s\n' diagnostics >> "$trace"
      printf '%s' 404
      ;;
    *) fail 'Unexpected HTTP call in the fixture' ;;
  esac
}

stamp() {
  [[ $* == 'User registered, verified email and signed in through the HTTPS edge; anonymous Account.Get and diagnostics denied' ]] ||
    fail 'Unexpected product test milestone in the fixture'
  printf '%s\n' edge-complete >> "$trace"
}

fixture_address_id=1111111111111111
product_tests
[[ -s $work/edge-environment.json ]] || fail 'Initial product test did not save the fixture environment'
cp "$work/edge-environment.json" "$fixture_dir/original-environment.json"

fixture_address_id=2222222222222222
product_tests edge-only

cat > "$fixture_dir/expected-trace" <<'TRACE'
seed
session
anonymous
diagnostics
edge-complete
internal-seed
folders
seed
session
anonymous
diagnostics
edge-complete
TRACE
cmp -s "$fixture_dir/expected-trace" "$trace" ||
  fail 'The initial and edge-only probes did not both complete their expected steps'
cmp -s "$fixture_dir/original-environment.json" "$work/edge-environment.json" ||
  fail 'The edge-only probe changed the original product test environment'
mapfile -t env_paths < "$fixture_dir/env-paths"
[[ ${#env_paths[@]} == 2 && ${env_paths[0]} == "$work/edge-environment.json" &&
  ${env_paths[1]} != "${env_paths[0]}" && ! -e ${env_paths[1]} ]] ||
  fail 'The edge-only probe did not clean up its own environment'
printf '%s\n' 'Both product probes completed and retained the original environment'
