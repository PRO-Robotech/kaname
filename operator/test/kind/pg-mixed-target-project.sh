#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

pg_mixed_target_project_binding() {
  jq -ser 'select(length==1) | .[0] | select(type=="object" and keys==["account","binding","member","project","role"] and
    (.account|test("\\Aacc[a-z0-9]{17}\\z")) and (.project|test("\\Aprj[a-z0-9]{17}\\z")) and
    (.role|test("\\Arol[a-z0-9]{17}\\z")) and (.member|test("\\Ausr[a-z0-9]{17}\\z"))) |
    .binding | select(test("\\Aacb[a-z0-9]{17}\\z"))' <<< "$1"
}

pg_mixed_target_project_stage() {
  local binding=$1
  [[ $binding =~ ^acb[a-z0-9]{17}$ ]] || return 1
  # Hold this synthetic queue row through image termination. A new pass
  # preserves the backoff of already pending work until this probe resumes it.
  pg_admin "UPDATE ONLY kaname.binding_reconcile_work
    SET requested=requested+1,queued_at=statement_timestamp(),available_at='infinity',failures=1
    WHERE binding_id='$binding' AND completed=requested AND failures=0 AND lease_token IS NULL
    RETURNING requested;" 2>/dev/null |
    jq -Rser 'split("\n") | select(length==2 and .[1]=="") | .[0] | select(test("\\A[1-9][0-9]{0,18}\\z"))'
}

pg_mixed_target_project_resume() {
  local binding=$1 ticket=$2 resumed
  [[ $binding =~ ^acb[a-z0-9]{17}$ && $ticket =~ ^(0|[1-9][0-9]{0,18})$ ]] || return 1
  resumed=$(pg_admin "
    UPDATE ONLY kaname.binding_reconcile_work
    SET available_at=statement_timestamp(),failures=0
    WHERE binding_id='$binding' AND available_at='infinity' AND failures=1 AND lease_token IS NULL
      AND ($ticket::bigint=0 OR (completed=$ticket::bigint-1 AND requested>=$ticket::bigint
        AND EXISTS (SELECT FROM ONLY kaname.binding_reconcile_census p
          WHERE (p.pass_id,p.binding_id)=(binding_reconcile_work.pass_id,binding_reconcile_work.binding_id)
            AND p.generation>=$ticket::bigint AND p.result IS NULL)))
    RETURNING true;" 2>/dev/null) || return
  [[ $resumed == t ]]
}

pg_mixed_target_project_receipts() {
  local fixture=$1 boundary=$2 search=$3 binding account project role member filter
  binding=$(pg_mixed_target_project_binding "$fixture" 2>/dev/null) || return
  [[ $boundary =~ ^[1-9][0-9]{0,18}$ ]] || return 1
  case "$search" in
    requested) filter="$boundary::bigint BETWEEN c.first_generation AND c.generation" ;;
    later) filter="p.generation>=$boundary::bigint AND $boundary::bigint BETWEEN c.first_generation AND c.generation" ;;
    exact) filter="c.generation=$boundary::bigint" ;;
    *) return 1 ;;
  esac
  account=$(jq -er '.account' <<< "$fixture") &&
    project=$(jq -er '.project' <<< "$fixture") &&
    role=$(jq -er '.role' <<< "$fixture") &&
    member=$(jq -er '.member' <<< "$fixture") || return
  # Require the application ACK, observation, and (for P8) census to attest
  # the same transaction. Match the member ledger by binding and verb.
  local query
  query=$(<"${fixtures:?}/pg-mixed-target-project.sql") || return
  query=${query//\$binding/$binding}
  query=${query//\$account/$account}
  query=${query//\$project/$project}
  query=${query//\$role/$role}
  query=${query//\$member/$member}
  query=${query//\$filter/$filter}
  pg_admin "$query" 2>/dev/null |
    jq -csSe 'select(length==1) | .[0] | select(type=="array")'
}

pg_mixed_target_project_receipt() {
  local expected_workers=$1 source=$2 census=$3 rows=$4
  [[ $source == selector || $source == p8 ]] && [[ $census == scoped_v1 || $census == target_v1 ]] || return 1
  jq -ce --argjson expected "$expected_workers" --arg source "$source" --arg census "$census" '
    def positive_decimal: type=="string" and test("\\A[1-9][0-9]{0,18}\\z");
    [.[] | select(.source==$source and (.worker | $expected[.]!=null))] |
    select(length==1) | .[0] |
    select(.census==$census and (.coordinates | type=="number" and floor==. and
      (if $census=="target_v1" then .==2 else .>2 end)) and
      ([.generation,.first_generation,.xid] | all(.[]; positive_decimal)) and
      ([.commit_ns,.receipt_ns] | all(.[]; type=="number" and .>=0)) and
      ([.claimed_at,.completed_at] | all(.[]; type=="string" and length>0)) and
      (if $source=="p8" then (.pass | type=="string" and test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z"))
         and (.planned_generation | positive_decimal)
       else .pass==null and .planned_generation==null end))
  ' <<< "$rows" 2>/dev/null
}

pg_mixed_target_project_selector() {
  local fixture=$1 workers=$2 census=$3 prior=$4 binding requested rows receipt
  local started deadline confirmed attempt
  binding=$(pg_mixed_target_project_binding "$fixture") || return
  started=$(pg_project_clock_ns) || return
  deadline=$((started+75000000000))
  for ((attempt = 0; attempt < 4; attempt++)); do
    confirmed=$(pg_project_clock_ns) || return
    (( confirmed < deadline )) || return 1
    requested=$(pg_mixed_account_binding_request "$binding" "$prior" 2>/dev/null) || return
    while (( confirmed <= deadline )); do
      rows=$(pg_mixed_target_project_receipts "$fixture" "$requested" requested) || return
      confirmed=$(pg_project_clock_ns) || return
      (( confirmed <= deadline )) || return 1
      if [[ $rows != '[]' ]]; then
        if receipt=$(pg_mixed_target_project_receipt "$workers" selector "$census" "$rows"); then
          printf '%s\n' "$receipt"
          return
        fi
        # A concurrent full pass can absorb this selector generation.
        # Require a valid receipt for that exact ticket before resubmitting.
        receipt=$(pg_mixed_target_project_receipt "$workers" p8 "$census" "$rows") || return
        prior=$(jq -er '.generation' <<< "$receipt") || return
        break
      fi
      sleep 0.5 || return
      confirmed=$(pg_project_clock_ns) || return
    done
  done
  return 1
}

pg_mixed_target_project_p8() {
  local fixture=$1 workers=$2 census=$3 prior=$4 rows
  rows=$(pg_mixed_target_project_receipts "$fixture" "$prior" later) || return
  pg_mixed_target_project_receipt "$workers" p8 "$census" "$rows"
}

pg_mixed_target_project_preserved() {
  local fixture=$1 receipt generation actual
  shift
  for receipt; do
    generation=$(jq -er '.generation' <<< "$receipt") || return
    actual=$(pg_mixed_target_project_receipts "$fixture" "$generation" exact) || return
    jq -e --argjson receipt "$receipt" '.==[$receipt]' <<< "$actual" >/dev/null || return
  done
}
