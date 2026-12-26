#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # work, cluster, config and forwards belong to the caller.

# kubectl prints the target container port, which may differ from the Service
# port. Multiple concurrent forwards to the same pod need independent output.
forward() {
  local target=$1 remote=$2 container=${3:-$2} pid i logfile
  forward_port=
  [[ $remote =~ ^[0-9]+$ && $container =~ ^[0-9]+$ ]] || return 1
  logfile=$(mktemp "$work/${target##*/}-$remote-forward.XXXXXXXX") || return 1
  if [[ $target != pod/* ]]; then target="service/$target"; fi
  # Track kubectl itself. A background shell wrapper can exit on TERM
  # while its child still listens on the local port.
  kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname \
    port-forward --address 127.0.0.1 "$target" ":$remote" > "$logfile" 2>&1 &
  pid=$!
  forwards+=("$pid")
  for ((i=0; i<50; i++)); do
    forward_port=$(awk -v port="$container" '
      $1 == "Forwarding" && $2 == "from" && $3 ~ /^127[.]0[.]0[.]1:[0-9]+$/ &&
      $4 == "->" && $5 == port && NF == 5 {
        split($3, addr, ":")
        if (addr[2] > 0 && addr[2] <= 65535) { print addr[2]; exit }
      }' "$logfile")
    kill -0 "$pid" 2>/dev/null || break
    if [[ -n $forward_port ]]; then return 0; fi
    sleep 0.2
  done
  forward_port=
  cat "$logfile" >&2
  return 1
}

cleanup_forwards() {
  local pid
  if ((${#forwards[@]})); then
    kill "${forwards[@]}" 2>/dev/null || true
    for pid in "${forwards[@]}"; do wait "$pid" 2>/dev/null || true; done
    forwards=()
  fi
}
