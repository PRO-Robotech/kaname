#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # product.sh supplies fixtures and the isolated Kind clients.

pg_project_sql() {
  local backend=$1 database=$2 query=$3 payload=$4 statement
  # The caller has already validated every fixture address or work ID.
  [[ $payload != *"'"* && $payload != *\\* ]] || return 1
  statement="SET statement_timeout='15s'; PREPARE kind_aa_project(jsonb) AS
    $(cat "$fixtures/pg-project-$query.sql")
    EXECUTE kind_aa_project('$payload');"
  case "$backend" in
    pg_admin) [[ -z $database ]] && pg_admin "$statement" ;;
    pg_restore_sql) [[ -n $database ]] && pg_restore_sql "$database" "$statement" ;;
    *) return 1 ;;
  esac
}

pg_project_readers() {
  local backend=$1 database=$2 expected=$3 emails=$4 tickets ack seen='[]' round deadline=$((SECONDS+75))
  local size verifiers
  size=$(jq -er 'select(type=="array" and (length==1 or length==4) and (unique|length)==length
    and all(.[]; test("^aa-[0-9a-f]{12}-(queue|expiry)@kaname[.]example[.]test$"))) | length' <<< "$emails") || return
  verifiers=$(jq -ce --argjson size "$size" '
    select(type=="object" and (length==1 or length==2) and all(keys[];test("^[a-z0-9-]+$"))) |
    [.[]] | unique | select(
      ($size==1 and (.==["v3"] or .==["v4"])) or
      ($size==4 and (.==["v2","v3"] or .==["v3","v4"])))' <<< "$expected") || return
  # The caller maps ready Pods to reader versions by image. One queue ACK
  # suffices for a homogeneous rollout, and the mixed batch needs both.
  # Every submitted generation must pass before contributing to coverage.
  # In particular a fast pod with two free consumers can drain a batch
  # before a peer's next 250ms poll. Vary the submission phase and count
  # every receipt, including a valid full pass which absorbed the work.
  for round in 1 2 3 4 5 6 7 8; do
    tickets=$(pg_project_sql "$backend" "$database" request "$emails" |
      jq -ce --argjson size "$size" 'select(type=="object" and length==$size and
        all(keys[];test("^[a-zA-Z0-9_-]{1,96}$")) and all(.[];test("^[1-9][0-9]*$")))') || return
    while true; do
      ack=$(pg_project_sql "$backend" "$database" ack "$tickets") || return
      [[ $ack == '"pending"' ]] || break
      (( SECONDS < deadline )) || { echo "Timed out waiting for project generation $round" >&2; return 1; }
      sleep 1
    done
    seen=$(jq -cse --argjson expected "$expected" --argjson size "$size" --argjson seen "$seen" '
      select(length==1) | .[0] | select(type=="array" and length==$size and
      all(.[]; (.worker|type)=="string" and (.sweep|type)=="boolean" and
        ($expected[.worker] != null and $expected[.worker]==.verifier)))
      | ([.[] | select(.sweep) | .verifier] + $seen | unique)' <<< "$ack") || return
    if [[ $seen == "$verifiers" ]]; then
      return 0
    fi
    (( SECONDS < deadline && round < 8 )) || break
    sleep "0.$((100+(round*73)%250))"
  done
  printf '%s\n' 'Missing a confirmed project verifier on one of the ready revisions' >&2
  return 1
}
