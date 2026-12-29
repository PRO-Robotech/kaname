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

pg_project_clock_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

# The raw worker is used solely to check the reader version against the ready
# image map. Downstream code receives only ordinal, generation and enums.
pg_project_observations() {
  local tickets=$1 expected=$2 ack=$3 phase=${4:-}
  jq -rse --argjson tickets "$tickets" --argjson expected "$expected" --arg phase "$phase" '
    select(length==1) | .[0] | select(type=="array") |
    select(map([.ordinal,.generation]) == ($tickets | [.[] | [.ordinal,.generation]] | sort)) |
    select(all(.[]; keys==["generation","ordinal","source","status","verifier","worker"] and
      (.source | IN("selector","p8","unresolved")) and
      (.status | IN("pending","duplicate_receipt","invalid_origin","invalid_receipt","converged")) and
      (.verifier | IN(null,"v2","v3","v4","v5")) and (.worker | type | IN("null","string")) and
      (if (.status | IN("pending","duplicate_receipt")) then
        .source=="unresolved" and .worker==null and .verifier==null
      else true end))) |
    .[] | .worker as $worker | .verifier as $verifier |
      (if .status!="converged" then .status
      elif .source=="unresolved" then "invalid_origin"
      elif $worker==null or $expected[$worker]==null then "unexpected_worker"
      elif $expected[$worker]!=$verifier then "unexpected_verifier"
      else "converged" end) as $status |
    [.ordinal,.generation,.source,(.verifier // "unresolved"),$status,
      (if $status=="converged" and $phase=="mixed_213"
       then (($expected|keys|index($worker))+1|tostring) else "none" end)] | @tsv' <<< "$ack"
}

pg_project_readers() {
  local backend=$1 database=$2 expected=$3 emails=$4 ack_phase=$5
  local tickets ack outcomes parsed ordinal generation source verifier status worker_slot
  local size readers round started deadline submitted observed confirmed failure pending invalid
  local receipt_failure late_outcomes elapsed
  local -a timely_receipts=()
  local -A seen=()
  case "$ack_phase" in
    previous_only|mixed|mixed_213|upgrade|rollback|restored|restore_c07|restore_i06) ;;
    *) return 1 ;;
  esac
  size=$(jq -er 'select(type=="array" and (length==1 or length==4) and (unique|length)==length
    and all(.[]; test("\\Aaa-[0-9a-f]{12}-(queue|expiry)@kaname[.]example[.]test\\z"))) | length' <<< "$emails" 2>/dev/null) || return
  readers=$(jq -ce --argjson size "$size" --arg phase "$ack_phase" '
    select(type=="object" and (length==1 or length==2) and all(keys[];test("\\A[a-z0-9-]+\\z"))) |
    if $phase=="mixed_213" then
      select($size==4 and length==2 and all(.[]; .=="v5")) | length
    else [.[]] | unique | select(
      ($size==1 and (.==["v3"] or .==["v4"] or .==["v5"])) or
      ($size==4 and (.==["v2","v3"] or .==["v3","v4"] or .==["v3","v5"]))) | length end' <<< "$expected" 2>/dev/null) || return
  # One selector ACK suffices for a homogeneous rollout, and the mixed
  # batch needs both revisions. Every submitted generation must pass before
  # contributing to coverage, including generations absorbed by a full pass.
  started=$(pg_project_clock_ns) || return
  deadline=$((started+75000000000))
  for round in 1 2 3 4 5 6 7 8; do
    observed=$(pg_project_clock_ns) || return
    (( observed <= deadline )) || break
    failure=''
    # Diagnostics from psql can include statement text, including input IDs.
    if ! tickets=$(pg_project_sql "$backend" "$database" request "$emails" 2>/dev/null); then
      failure=submission_error
    elif ! tickets=$(jq -cse --argjson size "$size" '
      select(length==1) | .[0] | select(type=="object" and length==$size and
        all(keys[];test("\\A[a-zA-Z0-9_-]{1,96}\\z")) and all(.[]; type=="object" and
          keys==["generation","ordinal","pass_id"] and (.generation|test("\\A[1-9][0-9]{0,18}\\z")) and
          (.pass_id==null or (.pass_id|test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z")))) and
        ([.[].ordinal] | sort)==[range(1;$size+1)])' <<< "$tickets" 2>/dev/null); then
      failure=invalid_submission
    fi
    submitted=$(pg_project_clock_ns) || return
    if [[ -n $failure ]]; then
      printf 'Project ACK group=%d submitted_elapsed_ns=%d scenario=%s result=%s\n' \
        "$round" "$((submitted-started))" "$ack_phase" "$failure" >&2
      return 1
    fi
    outcomes=$(jq -r '[.[]] | sort_by(.ordinal) | .[] |
      [.ordinal,.generation,"unresolved","unresolved","pending","none"] | @tsv' <<< "$tickets") || return
    confirmed=$submitted
    timely_receipts=()
    late_outcomes=''
    receipt_failure=''
    if (( submitted > deadline )); then
      failure=late_submission
    else
      while true; do
        if ! ack=$(pg_project_sql "$backend" "$database" ack "$tickets" 2>/dev/null); then
          receipt_failure=receipt_error
        fi
        observed=$(pg_project_clock_ns) || return
        if [[ -z $receipt_failure ]] &&
           ! parsed=$(pg_project_observations "$tickets" "$expected" "$ack" "$ack_phase" 2>/dev/null); then
          receipt_failure=invalid_response
        fi
        confirmed=$(pg_project_clock_ns) || return
        if (( observed > deadline || confirmed > deadline )); then
          failure=late_receipt
          if [[ -z $receipt_failure ]]; then late_outcomes=$parsed; fi
          break
        fi
        if [[ -n $receipt_failure ]]; then
          failure=$receipt_failure
          break
        fi
        outcomes=$parsed
        pending=false
        invalid=false
        while IFS=$'\t' read -r ordinal generation source verifier status worker_slot; do
          case "$status" in
            converged)
              # Keep the first timely proof for this exact submitted pair.
              if [[ -z ${timely_receipts[ordinal]:-} ]]; then
                timely_receipts[ordinal]="$source"$'\t'"$verifier"$'\t'"$((confirmed-submitted))"
              fi ;;
            pending) pending=true ;;
            *) invalid=true ;;
          esac
        done <<< "$outcomes"
        if [[ $invalid == true ]]; then
          failure=invalid_receipts
          break
        fi
        [[ $pending == true ]] || break
        if (( confirmed >= deadline )); then
          failure=receipt_timeout
          break
        fi
        sleep 1
        observed=$(pg_project_clock_ns) || return
        if (( observed > deadline )); then
          confirmed=$observed
          failure=receipt_timeout
          break
        fi
      done
    fi
    # A late vector can explain individual failures but cannot replace timely proof.
    while IFS=$'\t' read -r ordinal generation source verifier status worker_slot; do
      elapsed=$((confirmed-submitted))
      if [[ -n $failure && -n ${timely_receipts[ordinal]:-} &&
            ( $failure == late_receipt || $status == converged || $status == pending ) ]]; then
        IFS=$'\t' read -r source verifier elapsed <<< "${timely_receipts[ordinal]}"
        status=converged
      elif [[ $failure == late_receipt && $status == converged ]]; then
        status=late_receipt
      elif [[ $status == pending && $failure != invalid_receipts ]]; then
        status=${receipt_failure:-$failure}
      fi
      printf 'Project ACK ticket scenario=%s group=%d ordinal=%s generation=%s source=%s verifier=%s result=%s elapsed_ns=%d\n' \
        "$ack_phase" "$round" "$ordinal" "$generation" "$source" "$verifier" "$status" "$elapsed" >&2
    done <<< "${late_outcomes:-$outcomes}"
    if [[ -n $failure ]]; then
      printf 'Project ACK group=%d submitted_elapsed_ns=%d observed_elapsed_ns=%d scenario=%s result=%s\n' \
        "$round" "$((submitted-started))" "$((confirmed-started))" "$ack_phase" "$failure" >&2
      return 1
    fi
    printf 'Project ACK group=%d submitted_elapsed_ns=%d confirmed_elapsed_ns=%d scenario=%s\n' \
      "$round" "$((submitted-started))" "$((confirmed-started))" "$ack_phase" >&2
    while IFS=$'\t' read -r ordinal generation source verifier status worker_slot; do
      if [[ $source == selector ]]; then
        if [[ $ack_phase == mixed_213 ]]; then
          seen[$worker_slot]=1
        else
          seen[$verifier]=1
        fi
      fi
    done <<< "$outcomes"
    if (( ${#seen[@]} == readers )); then
      return 0
    fi
    (( confirmed < deadline && round < 8 )) || break
    sleep "0.$((100+(round*73)%250))"
  done
  printf 'Missing a confirmed project verifier on one of the ready revisions scenario=%s
' "$ack_phase" >&2
  return 1
}
