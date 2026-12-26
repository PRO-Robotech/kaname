#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/port-forward.sh
source "$fixtures/port-forward.sh"
declare -a forwards=()
work=$(mktemp -d)
trap 'cleanup_forwards; wait || true; rm -rf -- "$work"' EXIT

kn() {
  [[ "$1 $2 $3" == "port-forward --address 127.0.0.1" ]] || return 1
  case "$4 $5" in
    "pod/api :9100") echo 'Forwarding from 127.0.0.1:30001 -> 9100' ;;
    "pod/api :9096")
      echo 'Forwarding from 127.0.0.1:30001 -> 9100'
      echo 'Forwarding from 127.0.0.1:30002 -> 9096' ;;
    "pod/api :9098") echo 'Forwarding from 127.0.0.1:30003 -> 9098' ;;
    "service/kaname-ci-edge :443") echo 'Forwarding from 127.0.0.1:30004 -> 8443' ;;
    "pod/api :9095")
      echo 'Forwarding from 127.0.0.1:30003 -> 9098'
      return 1 ;;
    *) return 1 ;;
  esac
  exec sleep 30
}

echo 'Forwarding from 127.0.0.1:33333 -> 9100' > "$work/api-forward.log"
forward pod/api 9100
[[ $forward_port == 30001 ]]
forward pod/api 9096
[[ $forward_port == 30002 ]]
forward pod/api 9098
[[ $forward_port == 30003 ]]
forward kaname-ci-edge 443 8443
[[ $forward_port == 30004 ]]
if forward pod/api 9095 2>/dev/null; then exit 1; fi
[[ -z $forward_port ]]
forward pod/api 9100
[[ $forward_port == 30001 ]]
logs=("$work"/api-9100-forward.*)
[[ ${#logs[@]} == 2 && ${#forwards[@]} == 6 ]]
echo 'Concurrent forwards use independent listeners and exact target ports'
