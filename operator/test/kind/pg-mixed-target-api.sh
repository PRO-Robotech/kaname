#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # product.sh supplies work, fixtures and forward_port.

pg_mixed_target_project_cleanup() {
  local run=$1 directory
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return 1
  directory="$work/pg-mixed-target-$run"
  [[ ! -L $directory ]] || return 1
  if [[ -d $directory ]]; then
    rm -f -- "$directory/state.json" && rmdir -- "$directory"
  fi
}

pg_mixed_target_project_owners_ready() {
  local run=$1 cutoff=$2 ready
  (( SECONDS < cutoff )) || return 1
  [[ $run =~ ^[0-9a-f]{12}$ ]] || return 1
  # The same evidence as the account-binding witness, scoped to the three
  # personal grants that registration created for this fixture.
  ready=$(pg_admin "
    SELECT count(*)=3 AND count(DISTINCT u.email)=3 AND count(DISTINCT a.id)=3
    FROM ONLY kaname.users u
    JOIN ONLY kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
    JOIN ONLY kaname.access_bindings b ON b.resource_type='account' AND b.resource_id=a.id
      AND b.subject_type='user' AND b.subject_id=u.id AND b.role_id='rol72122ce96bfec66e2'
      AND b.status='ACTIVE' AND b.expires_at IS NULL AND b.deletion_protection
      AND b.target='{\"allInScope\":true}'::jsonb
    JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=b.id AND w.completed>0
      AND (w.applied_generation>w.completed OR (w.applied_generation=w.completed AND w.applied_result='converged'))
    WHERE u.email IN ('aa-$run-target-owner@kaname.example.test',
                      'aa-$run-target-member@kaname.example.test',
                      'aa-$run-target-foreign@kaname.example.test')
      AND u.invite_status='ACTIVE'
      AND (SELECT count(*)=1 AND bool_and((s.subject_type,s.subject_id,s.resource_type,s.resource_id)=('user',u.id,'account',a.id))
           FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=b.id)
      AND EXISTS (SELECT FROM ONLY kaname.access_binding_emitted_tuples t WHERE t.binding_id=b.id AND t.source='binding'
                  AND (t.fga_user,t.relation,t.object)=('user:'||u.id,'owner','account:'||a.id))
      AND EXISTS (SELECT FROM ONLY kaname.access_binding_target_members m WHERE m.binding_id=b.id)
      AND (SELECT count(*)=1 AND bool_and(r.subject='user:'||u.id AND r.condition_name='')
           FROM ONLY kaname.relation_fact r WHERE (r.object_type,r.object_id,r.relation)=('account',a.id,'owner'));" '' "$cutoff" 2>/dev/null) || return
  [[ $ready == t ]]
}

pg_mixed_target_project_fixture() (
  local pod=$1 run=$2 directory client_run lane issuance rest mailbox keep=false
  local fixture_pid='' deadline marker receive_fd send_fd status=0 stage=actors
  local coproc_read coproc_write
  local -a result=()
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  [[ $run =~ ^[0-9a-f]{12}$ && $pod =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || return 1
  directory="$work/pg-mixed-target-$run"
  mkdir -m 700 -- "$directory" || return
  trap '
    if [[ -n $fixture_pid ]]; then
      kill "$fixture_pid" 2>/dev/null || :
      wait "$fixture_pid" 2>/dev/null || :
    fi
    if (( status == 124 || status == 137 )); then
      printf "%s\n" "Kind target project fixture failed (stage=$stage kind=timeout)" >&2
    fi
    cleanup_forwards
    if [[ $keep == false ]]; then pg_mixed_target_project_cleanup "$run"; fi
  ' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  pg_mixed_endpoint "$pod" || return
  client_run=$(openssl rand -hex 6) || return
  pg_signing_seed_client pg_admin "$client_run" || return
  forward "pod/$pod" 9100 || return
  lane=$forward_port
  forward "pod/$pod" 9096 || return
  issuance=$forward_port
  forward "pod/$pod" 9098 || return
  rest=$forward_port
  forward kaname-ci-mail 8025 || return
  mailbox=$forward_port
  deadline=$((SECONDS + 150))
  coproc target_api {
    export NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1
    exec timeout --kill-after=5s 150s python3 -B "$fixtures/pg-mixed-target-api.py" \
      fixture "$run" "$directory" "$work/pki" "$rest" --lane "$lane" --issuance "$issuance" \
      --mailbox "$mailbox" --client-run "$client_run"
  }
  fixture_pid=$!
  # Own both pipe descriptors even if Bash reaps the coprocess.
  coproc_read=${target_api[0]-} coproc_write=${target_api[1]-}
  if [[ -z $coproc_read || -z $coproc_write ]] ||
    ! { exec {receive_fd}<&"$coproc_read" {send_fd}>&"$coproc_write"; } 2>/dev/null; then
    wait "$fixture_pid" || status=$?
    fixture_pid=
    (( status == 0 )) || return "$status"
    return 1
  fi
  exec {coproc_read}<&- {coproc_write}>&-
  if ! IFS= read -r marker <&"$receive_fd"; then
    wait "$fixture_pid" || status=$?
    fixture_pid=
    (( status == 0 )) || return "$status"
    marker=
  fi
  if [[ $marker != actors-registered ]]; then
    printf '%s\n' 'Kind target project fixture failed (stage=owner-grants-ready kind=protocol)' >&2
    return 1
  fi
  if (( SECONDS >= deadline )) ||
    ! pg_wait "$((deadline - SECONDS))" 'three fixture owner grants (stage=owner-grants-ready)' \
      pg_mixed_target_project_owners_ready "$run" "$deadline" || (( SECONDS >= deadline )); then
    printf '%s\n' 'Kind target project fixture failed (stage=owner-grants-ready kind=timeout)' >&2
    return 1
  fi
  if ! (trap '' PIPE; printf '%s\n' owner-grants-ready >&"$send_fd") 2>/dev/null; then
    printf '%s\n' 'Kind target project fixture failed (stage=owner-grants-ready kind=io)' >&2
    return 1
  fi
  stage=after-owner-grants
  exec {send_fd}>&-
  mapfile -t result <&"$receive_fd" || return
  wait "$fixture_pid" || status=$?
  fixture_pid=
  (( status == 0 )) || return "$status"
  [[ ${#result[@]} == 1 ]] || return 1
  pg_mixed_endpoint "$pod" || return
  keep=true
  printf '%s\n' "${result[0]}"
)

pg_mixed_target_project_command() (
  local action=$1 pod=$2 run=$3 handoff=$4
  shift 4
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  [[ $run =~ ^[0-9a-f]{12}$ && $pod =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || return 1
  trap cleanup_forwards EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  pg_mixed_endpoint "$pod" || return
  forward "pod/$pod" 9098 || return
  timeout --kill-after=5s 45s python3 -B "$fixtures/pg-mixed-target-api.py" \
    "$action" "$run" "$work/pg-mixed-target-$run" "$work/pki" "$forward_port" "$@" <<< "$handoff" || return
  pg_mixed_endpoint "$pod"
)

pg_mixed_target_project_access() {
  [[ $4 == allowed || $4 == denied ]] || return 1
  pg_mixed_target_project_command access "$1" "$2" "$3" --expect "$4"
}

pg_mixed_target_project_revoke() {
  pg_mixed_target_project_command revoke "$1" "$2" "$3"
}
