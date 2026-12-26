#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-invitation.sh
source "$fixtures/pg-invitation.sh"

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

pg_invitation_name=$(pg_invitation_installation_name 0123456789ab)
test "$pg_invitation_name" = kaname-invitation-0123456789ab
test "$pg_invitation_name" != "$(pg_invitation_installation_name fedcba987654)"
expect_failure pg_invitation_installation_name '../other-installation'
for suffix in -api-0123456789-abcde -internal-abcde -pg-rw -pg-12345 -pg-role-writer-password \
  -postgres-replication-tls-abcde -delivery-activation -migrator; do
  derived_name="$pg_invitation_name$suffix"
  [[ $derived_name =~ ^[a-z][a-z0-9-]*[a-z0-9]$ && ${#derived_name} -le 63 ]]
done

migration_error="Error: ERROR ${pg_invitation_after}_invitation_delivery.sql: failed to run SQL migration:"
# shellcheck disable=SC2016 # These are literal Goose log fixtures.
busy_query='failed to execute SQL query "DO $delivery_authority$\nBEGIN\nRAISE EXCEPTION '\''rollback authority protocol is busy'\'' USING ERRCODE='\''55P03'\'';\nEND\n$delivery_authority$;":'
busy_cause='ERROR: rollback authority protocol is busy (SQLSTATE 55P03)'
pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query $busy_cause"
registration_error="Error: ERROR ${pg_invitation_registration}_registration_order.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "${pg_invitation_registration}_registration_order" <<< "$registration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "${pg_invitation_registration}_registration_order" <<< "$migration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$registration_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: wrong predecessor (SQLSTATE 55000)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: could not obtain lock on relation (SQLSTATE 55P03)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: rollback authority protocol is busy (SQLSTATE 55000)"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error $busy_query ERROR: other lock refusal\": $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin <<< "$migration_error ${busy_query//delivery_authority/other} $busy_cause"
carrier_migration=20261227065000_registration_carrier
carrier_error="Error: ERROR $carrier_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$carrier_migration" <<< "$carrier_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$carrier_migration" <<< "$registration_error $busy_query $busy_cause"
retention_migration="${pg_invitation_retention}_bearer_letter_retention"
retention_error="Error: ERROR $retention_migration.sql: failed to run SQL migration:"
operation_migration="${pg_invitation_operation}_operation_execution"
operation_error="Error: ERROR $operation_migration.sql: failed to run SQL migration:"
pg_invitation_down_busy /dev/stdin "$retention_migration" <<< "$retention_error $busy_query $busy_cause"
pg_invitation_down_busy /dev/stdin "$operation_migration" <<< "$operation_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$retention_migration" <<< "$carrier_error $busy_query $busy_cause"
expect_failure pg_invitation_down_busy /dev/stdin "$operation_migration" <<< "$retention_error $busy_query $busy_cause"

(
  invitation_dir=$(mktemp -d)
  trap 'rm -rf -- "$invitation_dir"' EXIT
  current_catalog=invite
  product_image=current
  pg_lock_key=100
  pg_lock_namespace=200
  call_count=0
  pg_invitation_lock_start() { [[ $* == "busy 0 $pg_invitation_authority" ]]; }
  pg_wait() { [[ $1 == 20 && $3 == pg_invitation_lock_state ]]; }
  pg_invitation_lock_state() { [[ $* == "busy 0 $pg_invitation_authority true" || $* == 'init 100 200 true' ]]; }
  pg_invitation_preserved() { [[ $* == "ledger invite registration carrier $expected_retention" ]]; }
  pg_invitation_release() { [[ $1 == busy ]]; }
  pg_invitation_initializer() { [[ $* == 'current 100 false' ]]; }
  pg_invitation_migrate() {
    call_count=$((call_count + 1))
    if [[ $call_count == 1 ]]; then
      [[ $* == "down $busy_target 20s" ]] || return 99
      printf '%s\n' "$busy_error $busy_query $busy_cause" > "$invitation_dir/down.log"
      return 1
    fi
    [[ $call_count == 2 && $* == "down $down_target 20s" ]] || return 99
    printf '%s\n' "$down_error" > "$invitation_dir/down.log"
    return "$down_status"
  }

  check_down() {
    local expected_status=$1 diagnostic=$2 status=0
    call_count=0
    pg_invitation_down_step "$down_migration" "$down_target" ledger registration carrier "$busy_target" "$expected_retention" \
      2> "$invitation_dir/diagnostic" || status=$?
    [[ $status == "$expected_status" && $call_count == 2 && $(cat "$invitation_dir/diagnostic") == "$diagnostic" ]]
  }

  expected_retention=current busy_target=$pg_invitation_before
  down_status=0 down_error=''
  down_migration=$operation_migration busy_error=$operation_error down_target=$pg_invitation_retention
  check_down 0 ''
  down_migration=$retention_migration busy_error=$retention_error down_target=$pg_invitation_carrier
  check_down 0 ''
  down_migration=$carrier_migration busy_error=$carrier_error down_target=$pg_invitation_registration
  busy_target=$down_target
  expected_retention=legacy
  check_down 0 ''
  expected_retention=absent
  check_down 0 ''
  down_status=1 down_error='Error: private test identifier (SQLSTATE 55P03)'
  check_down 1 'Invitation Down phase=064500 failure=sqlstate_55P03'
  down_error="$carrier_error $busy_query $busy_cause"
  check_down 1 'Invitation Down phase=064500 failure=sqlstate_55P03_authority'
  down_error='Error: ERROR: could not obtain lock on relation "private test relation" (SQLSTATE 55P03)'
  check_down 1 'Invitation Down phase=064500 failure=sqlstate_55P03_relation'
  down_error='Error: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)'
  check_down 1 'Invitation Down phase=064500 failure=sqlstate_55P03_lock_timeout'
  down_error='Error: private test identifier (SQLSTATE 55000)'
  check_down 1 'Invitation Down phase=064500 failure=sqlstate_55000'
  down_error='error: unable to upgrade connection: private pod identifier'
  check_down 1 'Invitation Down phase=064500 failure=kubectl_transport'
  down_error='command terminated with exit code 1'
  check_down 1 'Invitation Down phase=064500 failure=remote_process'
  down_error='Error: private test identifier (SQLSTATE ABCDE)'
  check_down 1 'Invitation Down phase=064500 failure=cli_or_transport'
  down_status=124 down_error='private test timeout'
  check_down 124 'Invitation Down phase=064500 failure=timeout_or_killed'
  expect_failure pg_invitation_report_down_failure private-identifier 1
)

(
  # shellcheck disable=SC2329 # Called by the witness verifier.
  witness_runner() {
    [[ $# == 1 && $1 == BEGIN* && $1 == *'SET LOCAL ROLE kaname_runtime;'* &&
      $1 == *'kind-invite-0123456789ab-owner@kaname.example.test'* &&
      $1 == *"COALESCE((payload->>'code_valid_minutes')::int,0)"* &&
      $1 == *'retired IS DISTINCT FROM -2 OR NOT EXISTS'* &&
      $1 == *'ROLLBACK;'* && $1 != *'COMMIT;'* ]] || return
    printf '%s\n' "$witness_result"
  }
  witness_result=t
  pg_invitation_legacy_retention_witness witness_runner 0123456789ab
  expect_failure pg_invitation_legacy_retention_witness witness_runner invalid
  witness_result=f
  expect_failure pg_invitation_legacy_retention_witness witness_runner 0123456789ab

  # shellcheck disable=SC2329 # Called by the catalog verifier.
  catalog_runner() {
    [[ $# == 1 &&
      $1 == *'bearer_letter_deadline_v1(text,jsonb,text,timestamptz)'* &&
      $1 == *'guard_bearer_letter_retention_v1()'* &&
      $1 == *"tgname IN ('bearer_letter_retention','bearer_letter_retention_legacy')"* &&
      $1 == *"tgname='$expected_trigger'"* ]] || return
    printf '%s\n' "$catalog_result"
  }
  catalog_result=t
  expected_trigger=''
  pg_invitation_retention_catalog_matches absent catalog_runner
  expected_trigger=bearer_letter_retention
  pg_invitation_retention_catalog_matches current catalog_runner
  expected_trigger=bearer_letter_retention_legacy
  pg_invitation_retention_catalog_matches legacy catalog_runner
  expect_failure pg_invitation_retention_catalog_matches current catalog_runner
  expect_failure pg_invitation_retention_catalog_matches unknown catalog_runner
  catalog_result=f
  expect_failure pg_invitation_retention_catalog_matches legacy catalog_runner
)

cancel_cause='ERROR: canceling statement due to user request (SQLSTATE 57014)'
pg_invitation_up_canceled /dev/stdin <<< "$migration_error failed to commit transaction: $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$registration_error failed to commit transaction: $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$migration_error $busy_query $cancel_cause"
expect_failure pg_invitation_up_canceled /dev/stdin <<< "$migration_error failed to commit transaction: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)"

invitation_old_pods=(first second)
invitation_old_processes=(before-first before-second)
invitation_old_ports=(10001 10002)
pg_invitation_probe() {
  if [[ $1 == first ]]; then
    [[ $2 == before-first && $3 == 10001 && $4 == "$ready_first" ]]
  else
    [[ $1 == second && $2 == before-second && $3 == 10002 && $4 == "$ready_second" ]]
  fi
}
ready_first=200 ready_second=200
pg_invitation_probe_old 200
ready_first=503
expect_failure pg_invitation_probe_old 503
expect_failure pg_invitation_probe_old 200
ready_second=503
pg_invitation_probe_old 503

# Read the ledger, catalog and delivery obligations while the original pods
# are probed. A failed observation must still cancel the exact pending COMMIT.
(
  marker=$(mktemp)
  trap 'rm -f -- "$marker"' EXIT
  previous_history=history previous_catalog=catalog debt=debt
  pg_wait() { [[ $3 == pg_invitation_commit_waiting && $fault != missing ]]; }
  pg_invitation_commit_waiter() {
    [[ $1 == 'pg_cancel_backend(a.pid)' ]] || return 1
    printf 'cancel\n' >> "$marker"
    if [[ $fault == refused ]]; then echo f; else echo t; fi
    [[ $fault != disconnect ]]
  }
  observation() {
    if [[ $fault == "$1" ]]; then echo changed; else echo "$1"; fi
    [[ $fault != "error-$1" ]]
  }
  pg_invitation_history() { observation history; }
  pg_invitation_catalog() { [[ $1 == pg_invitation_admin ]] && observation catalog; }
  pg_invitation_debt() { observation debt; }
  for fault in none missing history catalog debt error-history error-catalog error-debt first second refused disconnect; do
    : > "$marker"
    ready_first=200 ready_second=200
    if [[ $fault == first ]]; then ready_first=503; fi
    if [[ $fault == second ]]; then ready_second=503; fi
    if [[ $fault == none ]]; then pg_invitation_observe_commit; else expect_failure pg_invitation_observe_commit; fi
    if [[ $fault == missing ]]; then test ! -s "$marker"; else test "$(cat "$marker")" = cancel; fi
  done
)

kn() { printf '%s\n' "$kn_reply"; }
kn_reply='{"items":[{"endpoints":[{"targetRef":{"name":"api","uid":"observed"},"conditions":{"ready":true}}]}]}'
pg_invitation_endpoint observed true
expect_failure pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint replaced true
kn_reply=$(jq -c '.items[0].endpoints[0].conditions.terminating=true' <<< "$kn_reply")
pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint observed true
kn_reply=$(jq -c '.items[0].endpoints[0].conditions.ready=false' <<< "$kn_reply")
pg_invitation_endpoint observed false
expect_failure pg_invitation_endpoint observed true
kn_reply='{"items":[]}'
expect_failure pg_invitation_endpoint observed false

pg_invitation_admin() { printf '%s\n' "$test_history"; }
test_history='[{"id":1,"version_id":0,"is_applied":true},{"id":2,"version_id":1,"is_applied":true},{"id":3,"version_id":2,"is_applied":true}]'
versions=$'1\n2'
pg_invitation_applied "$versions"
expect_failure pg_invitation_applied '2'
for change in '.[1:]' '.[1].is_applied=false' '.[1:3] |= reverse' \
  '. += [{id:4,version_id:2,is_applied:true}]' '. += [{id:4,version_id:2,is_applied:false}]'; do
  invalid_history=$(jq -c "$change" <<< "$test_history")
  test_history=$invalid_history expect_failure pg_invitation_applied "$versions"
done

versions=$(
  seq 158
  printf '%s\n' 20261224020000
  seq 20261225000000 20261225000029
  printf '%s\n' "$pg_invitation_before" "$pg_invitation_after" "$pg_invitation_registration" "$pg_invitation_carrier"
)
pg_invitation_verify_versions "$versions"
retention_versions="$versions"$'\n'"$pg_invitation_retention"
pg_invitation_verify_versions "$retention_versions"
pg_invitation_verify_versions "$retention_versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${versions%$'\n'*}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_after/20261227063100}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_registration/20261227064600}"
expect_failure pg_invitation_verify_versions "${versions/$pg_invitation_carrier/20261227065100}"
expect_failure pg_invitation_verify_versions "$versions"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${retention_versions/$pg_invitation_retention/20261227065600}"
expect_failure pg_invitation_verify_versions "$retention_versions"$'\n'"$pg_invitation_operation"$'\n'20261227080000
expect_failure pg_invitation_verify_versions "${versions%$'\n'*}"$'\n'"$pg_invitation_operation"
expect_failure pg_invitation_verify_versions "${versions/20261224020000/20261224020001}"
expect_failure pg_invitation_verify_versions "${versions/20261225000001/20261225000002}"
expect_failure pg_invitation_verify_versions "$versions"$'\n'20261227080000

(
phase_fixture=$(mktemp -d)
trap 'rm -rf -- "$phase_fixture"' EXIT
# Feed the verifier all three legitimate Git trees, independent of the local
# checkout's head. The application side still reads the exact requested tree.
bash "$fixtures/previous-image.sh" manifest . HEAD > "$phase_fixture/current"
head -n 193 "$phase_fixture/current" > "$phase_fixture/carrier"
cp "$phase_fixture/carrier" "$phase_fixture/retention"
printf '100644 blob %040d\t20261227065500_bearer_letter_retention.sql\n' 1 >> "$phase_fixture/retention"
cp "$phase_fixture/retention" "$phase_fixture/operation"
printf '100644 blob %040d\t20261227070000_operation_execution.sql\n' 2 >> "$phase_fixture/operation"
sed '194d' "$phase_fixture/operation" > "$phase_fixture/incomplete"
# shellcheck disable=SC2329 # Exported for the Bash verifier called by Python.
git() {
  [[ $# == 4 && $1 == -C && $3 == ls-tree && $4 == "$GITHUB_SHA:internal/migrations" ]] || return 1
  cat -- "$TEST_KIND_MANIFEST"
}
export -f git
python3 -B - "$fixtures" "$phase_fixture" <<'PYTHON'
import os
from pathlib import Path
import runpy
import subprocess
import sys

fixtures = Path(sys.argv[1])
manifest_fixtures = Path(sys.argv[2])
checker = fixtures / "check-phases.py"
verdict = runpy.run_path(str(checker))
restore = verdict["INVITATION_RESTORE"]
sha = "a" * 40

def line(profile, phase, fields):
    header = f"2026-12-26T10:10:10Z [{profile} {sha}] {phase} revision={sha} ".encode()
    return header + b" ".join(fields) + b"\n"

def check(profile, action, lines, passed, manifest="carrier"):
    proc = subprocess.run(
        [sys.executable, str(checker), action], input=b"".join(lines),
        env=dict(os.environ, KANAME_KIND_PROFILE=profile, GITHUB_SHA=sha,
                 TEST_KIND_MANIFEST=str(manifest_fixtures / manifest)), capture_output=True, check=False,
    )
    if (proc.returncode == 0) != passed:
        raise SystemExit(f"Unexpected {profile} {action} verdict for anonymized markers: {proc.stderr!r}")

required = verdict["PHASES"]["cnpg", "invitation-upgrade"]
carrier, retention, future = b"20261227065000", b"20261227065500", b"20261227070000"

def invitation_markers(schema):
    return [line("cnpg", phase, verdict["invitation_fields"](phase, schema)) for phase in required]

markers = invitation_markers(carrier)
retained = invitation_markers(retention)
later = invitation_markers(future)
check("cnpg", "invitation-upgrade", markers, True)
check("cnpg", "invitation-upgrade", retained, True, "retention")
check("cnpg", "invitation-upgrade", later, True, "operation")
check("cnpg", "invitation-upgrade", markers, False, "retention")
check("cnpg", "invitation-upgrade", retained, False, "operation")
check("cnpg", "invitation-upgrade", later, False, "retention")
check("cnpg", "invitation-upgrade", later, False, "incomplete")
check("cnpg", "invitation-upgrade", markers[:-1] + retained[-1:], False)
check("cnpg", "invitation-upgrade", retained[:-1] + later[-1:], False, "retention")
check("cnpg", "invitation-upgrade", markers[:-1], False)
check("cnpg", "invitation-upgrade", [markers[1], markers[0], markers[2]], False)
check("cnpg", "invitation-upgrade", markers + markers[:1], False)
check("cnpg", "invitation-upgrade", [m.replace(b"old_endpoint=false", b"old_endpoint=true") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"old_live=200", b"old_live=503") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"busy=55P03", b"busy=55000") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"canceled_version=20261227063000", b"canceled_version=20261227064500") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"registration_version=20261227064500", b"registration_version=20261227070000") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"carrier_version=20261227065000", b"carrier_version=20261227064500") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"schema_version=20261227065000", b"schema_version=20261227064500") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"carrier_restored=true", b"carrier_restored=false") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=35", b"suite_migrations=34") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=36", b"suite_migrations=35") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"suite_migrations=37", b"suite_migrations=36") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"retention_version=20261227065500", b"retention_version=20261227070000") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"retention_restored=true", b"") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"legacy_retention_live_recovery=preserved", b"") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"legacy_retention_live_recovery=preserved", b"legacy_retention_live_recovery=deleted") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=190,191,192,193", b"migrations=190,191,192") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=190,191,192,193,194", b"migrations=190,191,192,194") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"migrations=190,191,192,193,194,195", b"migrations=190,191,192,193,195") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=193,192,191,190", b"down_migrations=193,191,192,190") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=194,193,192,191,190", b"down_migrations=194,192,191,190") for m in retained], False, "retention")
check("cnpg", "invitation-upgrade", [m.replace(b"down_migrations=195,194,193,192,191,190", b"down_migrations=195,193,192,191,190") for m in later], False, "operation")
check("cnpg", "invitation-upgrade", [m.replace(b"intermediate_ready=200", b"intermediate_ready=503") for m in markers], False)
check("cnpg", "invitation-upgrade", [m.replace(b"revision=" + sha.encode(), b"revision=" + b"b" * 40) for m in markers], False)

restores = []
for method in verdict["RESTORES"]:
    method_field = ("method=" + method).encode()
    oid_field = b"new_role_oids=true" if method == "fresh-cluster-logical" else b"new_role_oids=false"
    restores.append(line("external", "K07 Kind external signing restore", [method_field, oid_field]))
    restores.append(line("external", "R07 Kind external response review", [method_field]))
marker = line("external", restore, verdict["INVITATION_FIELDS"][restore])
check("external", "test", restores + [marker], True)
check("external", "test", restores, False)
check("external", "test", restores + [marker.replace(b"method=fresh-cluster-logical", b"method=logical")], False)
check("external", "test", restores + [marker.replace(b"new_role_oids=true", b"new_role_oids=false")], False)
PYTHON
)

printf 'Invitation phase, migration history, exact migrator errors and readiness controls passed\n'
