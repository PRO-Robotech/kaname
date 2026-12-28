#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # product.sh supplies the isolated Kind context and helpers.

# shellcheck source=operator/test/kind/pg-response-review.sh
source "$fixtures/pg-response-review.sh"
# shellcheck source=operator/test/kind/pg-signing-retirement.sh
source "$fixtures/pg-signing-retirement.sh"

readonly pg_legacy_name=kaname-legacy
readonly pg_legacy_sha=ee5ff5e20d58bc59f865fbad6b7edfc0ec01cf4c
readonly pg_legacy_finalizer=kind.kaname.cloud/observe-delivery-drain

pg_legacy_admin() {
  timeout 25s kubectl --context "kind-$cluster" --kubeconfig "$config" -n kaname exec "$legacy_primary" -c postgres -- \
    env PGOPTIONS='-c statement_timeout=15000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname -c "$1"
}

pg_legacy_migrations() {
  local expected applied
  expected=$(awk -F '\t' '{printf "%.0f\n", $2+0}' "$1" | sort -n) || return
  applied=$(pg_legacy_admin 'SET search_path=kaname,public;
    SELECT version_id FROM goose_db_version WHERE is_applied AND version_id>0 ORDER BY version_id;') || return
  diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$applied")
}

pg_legacy_identity() {
  kn get "clusters.postgresql.cnpg.io/$pg_legacy_name-pg" "secret/$pg_legacy_name-authn" -o json |
    jq -ce '[.items | sort_by(.kind) | .[].metadata.uid] | select(length == 2 and all(.[]; length > 0))' || return
  pg_legacy_admin "SELECT jsonb_build_object(
     'db',(SELECT oid FROM pg_database WHERE datname=current_database()),
     'roles',(SELECT jsonb_object_agg(rolname,oid::bigint) FROM pg_roles
       WHERE rolname IN ('kaname_runtime','kaname_migrator','kaname_role_writer')));"
}

pg_legacy_rollout() {
  local image=$1 sha=$2 deployment pods image_id
  deployment=$(kn get "deploy/$pg_legacy_name-api" -o json) || return
  assert_api_deployment "$image" 2 "$deployment" || return
  pods=$(api_pods_for_current_revision "$legacy_uid" "$deployment") || return
  image_id=$(jq -er '[.items[].status.containerStatuses[]? | select(.name=="kaname" and .ready) |
    .imageID] | unique | if length == 1 then .[0] else empty end' <<< "$pods") || return
  assert_api_pods "$image" 2 "$pods" "$image_id" "$sha" "$pg_legacy_name" || return
  jq -e --arg image "$operator_image" 'all(.items[];
    .spec.initContainers[0].image == $image and
    any(.status.initContainerStatuses[]?; .name=="db-check" and
      (.state.terminated.message | fromjson | .user=="kaname_runtime" and (.hasSchema | type == "boolean"))))' \
    <<< "$pods" >/dev/null || return
  printf '%s\n' "$image_id"
}

pg_legacy_readyz() {
  local port=$1 expected=$2 code name=${3:-$pg_legacy_name} directory=${4:-$legacy_dir} dependency=${5:-schema-version}
  local host="$name-internal.kaname.svc.cluster.local"
  code=$(curl -sS --max-time 8 --cacert "$directory/pki/ca.crt" --noproxy "$host" \
    --resolve "$host:$port:127.0.0.1" -o "$directory/readiness.json" -w '%{http_code}' \
    "https://$host:$port/readyz") || return
  [[ $code == "$expected" ]] || return
  if [[ $code == 200 ]]; then
    jq -e '.status == "ready"' "$directory/readiness.json" >/dev/null
  else
    jq -e --arg dependency "$dependency" '.status == "not_ready" and
      any(.dependencies[]?; .name == $dependency and .status == "down") and
      all(.dependencies[]?; .name != "database")' "$directory/readiness.json" >/dev/null
  fi
}

pg_legacy_livez() {
  local port=$1 name=${2:-$pg_legacy_name} directory=${3:-$legacy_dir}
  local host="$name-internal.kaname.svc.cluster.local"
  test "$(curl -sS --max-time 8 --cacert "$directory/pki/ca.crt" --noproxy "$host" \
    --resolve "$host:$port:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$host:$port/healthz")" = 200
}

pg_legacy_stage_responses() {
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  # The successor closes operation admission during handoff, even for
  # completed operations. Keep both historical responses outside the old
  # scanner's window until the migration has committed.
  pg_legacy_admin "INSERT INTO kaname.operations
    (id,description,created_at,modified_at,done,response_type,response_data)
    SELECT 'op_kind_review_${run}_'||stage,'synthetic kind response',
      statement_timestamp()-interval '26 hours',statement_timestamp()+interval '1 day',
      true,'$pg_response_type',decode('$pg_response_staged','hex')
    FROM (VALUES ('post'),('neighbor')) AS pending(stage);" 2>/dev/null
}

pg_legacy_check_closed_admission() {
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  local id="op_kind_review_${run}_closed"
  # A previous row may still receive the old response UPDATE. A new row
  # must be rejected even when the caller declares it complete at birth.
  pg_legacy_admin "DO \$check\$
    DECLARE failed_constraint text;
    BEGIN
      IF NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol
                     WHERE singleton AND response_review_pending) THEN
        RAISE EXCEPTION 'expected response review pending';
      END IF;
      BEGIN
        INSERT INTO kaname.operations
          (id,description,created_at,modified_at,done,response_type,response_data)
        VALUES ('$id','synthetic kind response',now(),now(),true,
                '$pg_response_type',decode('$pg_response_staged','hex'));
        RAISE EXCEPTION 'completed operation unexpectedly admitted';
      EXCEPTION WHEN SQLSTATE '55000' THEN
        GET STACKED DIAGNOSTICS failed_constraint = CONSTRAINT_NAME;
        IF failed_constraint IS DISTINCT FROM 'operation_admission_closed' THEN RAISE; END IF;
      END;
      IF EXISTS (SELECT FROM ONLY kaname.operations WHERE id='$id') THEN
        RAISE EXCEPTION 'unexpected operation after closed admission';
      END IF;
    END \$check\$;" 2>/dev/null
}

pg_legacy_review_lock() {
  local stage=$1 id="op_kind_review_${run}_$1" age="-235 seconds" seed
  [[ $run =~ ^[a-f0-9]{12}$ && $stage =~ ^(pre|post|repeat)$ ]] || return 1
  # The retired image has a four-minute settlement period. Leave its row
  # briefly ineligible so the independent session can lock it before a tick.
  if [[ $stage == post ]]; then
    # The old API must issue the real response UPDATE. Only change the
    # two fixture timestamps, and reject missing, altered or reviewed rows.
    seed="DO \$stage\$
      DECLARE moved int;
      BEGIN
        UPDATE ONLY kaname.operations SET modified_at=statement_timestamp()+
          CASE WHEN id='$id' THEN interval '$age' ELSE interval '-25 hours' END
        WHERE id IN ('$id','op_kind_review_${run}_neighbor') AND done
          AND modified_at>statement_timestamp() AND response_type='$pg_response_type'
          AND response_data=decode('$pg_response_staged','hex')
          AND ROW(secret_response_state,secret_response_id,secret_response_type,secret_response_at,secret_response_hash) IS NULL;
        GET DIAGNOSTICS moved = ROW_COUNT;
        IF moved<>2 THEN RAISE EXCEPTION 'legacy response fixtures changed during upgrade'; END IF;
      END \$stage\$;"
  else
    if [[ $stage == repeat ]]; then age='-25 hours'; fi
    seed="INSERT INTO kaname.operations
      (id,description,created_at,modified_at,done,response_type,response_data)
      VALUES ('$id','synthetic kind response',clock_timestamp()-interval '26 hours',
        clock_timestamp()+interval '$age',true,'$pg_response_type',decode('$pg_response_staged','hex'));"
  fi
  if [[ $stage == pre || $stage == post ]]; then
    response_hold_app="kaname-ci-review-$run-$stage"
    pg_response_hold_start "$legacy_primary" "$response_hold_app" \
      "SELECT id FROM kaname.operations WHERE id='$id' FOR NO KEY UPDATE" "$seed"
  else
    pg_legacy_admin "$seed" 2>/dev/null
  fi
}

pg_legacy_review_held() {
  local mode=$1
  test "$(pg_legacy_admin "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE l.relation='kaname.operations'::regclass AND l.locktype='relation' AND l.mode='$mode' AND l.granted
      AND a.datname=current_database() AND a.application_name='$response_hold_app' AND a.wait_event='PgSleep');")" = t
}

pg_legacy_review_update_waiting() {
  test "$(pg_legacy_admin "SELECT EXISTS (SELECT FROM pg_stat_activity a
    JOIN pg_stat_activity holder ON holder.pid=ANY(pg_blocking_pids(a.pid))
    WHERE a.datname=current_database() AND a.usename='kaname_runtime' AND a.wait_event_type='Lock'
      AND host(a.client_addr) IN (SELECT jsonb_array_elements_text('$legacy_ips'::jsonb))
      AND a.query='UPDATE \"kaname\".\"operations\" SET response_data = \$2 WHERE id = \$1'
      AND holder.application_name='$response_hold_app' AND holder.wait_event='PgSleep');")" = t
}

pg_legacy_review_release() {
  pg_response_hold_release pg_legacy_admin "$response_hold_app" || return
  wait "$response_hold_pid" 2>/dev/null || true
  response_hold_pid=''
  response_hold_app=''
}

pg_legacy_review_bytes() {
  local stage=$1 body=$2 mark=$3 predicate
  [[ $run =~ ^[a-f0-9]{12}$ && $stage =~ ^(pre|post|neighbor|repeat)$ ]] || return 1
  case "$mark" in
    original) predicate=true ;;
    absent) predicate='ROW(secret_response_state,secret_response_id,secret_response_type,secret_response_at,secret_response_hash) IS NULL' ;;
    checked) predicate='secret_response_state=1 AND secret_response_id=id AND secret_response_type=response_type
      AND secret_response_at=modified_at AND secret_response_hash=sha256(response_data)' ;;
    *) return 1 ;;
  esac
  test "$(pg_legacy_admin "SELECT done AND response_type='$pg_response_type' AND ($predicate)
    AND response_data=decode('$body','hex') FROM kaname.operations WHERE id='op_kind_review_${run}_$stage';" 2>/dev/null)" = t
}

pg_legacy_review_pending_rows() {
  pg_legacy_review_bytes pre "$pg_response_open" absent &&
    pg_legacy_review_bytes post "$pg_response_open" absent &&
    pg_legacy_review_bytes neighbor "$pg_response_staged" absent
}

pg_legacy_review_completed() {
  local stage
  for stage in pre post neighbor; do
    pg_legacy_review_bytes "$stage" "$pg_response_open" checked || return
  done
  test "$(pg_legacy_admin 'SELECT leased AND NOT pending AND NOT response_review_pending FROM kaname.delivery_protocol WHERE singleton;')" = t
}

pg_legacy_review_snapshot() {
  pg_legacy_admin "SELECT jsonb_agg(jsonb_build_array(id, xmin::text, extract(epoch FROM modified_at),
    encode(response_data,'hex'),secret_response_state,secret_response_id,secret_response_type,
    extract(epoch FROM secret_response_at),encode(secret_response_hash,'hex')) ORDER BY id)
    FROM kaname.operations WHERE id IN ('op_kind_review_${run}_pre','op_kind_review_${run}_post','op_kind_review_${run}_neighbor');"
}

pg_legacy_review_sessions_gone() {
  test "$(pg_legacy_admin "SELECT NOT EXISTS (SELECT FROM pg_stat_activity
    WHERE datname=current_database() AND usename='kaname_runtime'
      AND (host(client_addr) IN (SELECT jsonb_array_elements_text('$legacy_ips'::jsonb))
        OR application_name NOT LIKE 'kaname-review:%'));")" = t
}

pg_legacy_review_rollback() {
  local ddl
  ddl=$(awk '/^ALTER TABLE kaname.delivery_protocol/{exit} {print}' \
    "$repo/internal/migrations/20261228044118_operation_response_review.sql") || return
  response_hold_app="kaname-ci-review-$run-pre"
  pg_response_hold_start "$legacy_primary" "$response_hold_app" "$ddl
    INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (20261228044118,true)"
  pg_wait 20 'the uncommitted response review DDL' pg_legacy_review_held AccessExclusiveLock || return
  pg_legacy_livez "$old_ready_port" && pg_legacy_readyz "$old_ready_port" 200 || return
  pg_legacy_review_release || return
  pg_legacy_migrations "$artifact/previous-migrations.txt" &&
    pg_legacy_livez "$old_ready_port" && pg_legacy_readyz "$old_ready_port" 200
}

pg_legacy_register() (
  local pod=$1 email=$2
  forwards=()
  trap cleanup_forwards EXIT
  forward "pod/$pod" 9100
  python3 -B - "$fixtures/pg-ha-load.py" "$legacy_dir" "$forward_port" "$email" <<'PY'
import runpy
import sys
from pathlib import Path

fixture = runpy.run_path(sys.argv[1])
result = fixture["DirectLane"](Path(sys.argv[2]), int(sys.argv[3]), None).register(sys.argv[4], None)
if result["outcome"] != "registered":
    sys.exit("Legacy handoff fixture registration failed: " + result["outcome"])
PY
)

pg_legacy_snapshot() {
  local email=$1
  [[ $email =~ ^aa-legacy-[a-f0-9]{12}-(baseline|carry|pending|uncertain)@kaname\.example\.test$ ]] || return
  pg_legacy_admin "SELECT jsonb_build_object('audit',a.id,'mail',m.id,
    'auditSent',a.status='sent' AND a.sent_at IS NOT NULL,
    'auditDue',a.next_attempt_at<=clock_timestamp(),
    'mailSent',m.sent_at IS NOT NULL,'mailAttempts',m.attempt_count)
    FROM kaname.users u
    JOIN kaname.audit_outbox a ON a.tenant_account_id=u.account_id AND a.event_payload->>'user_id'=u.id
    JOIN kaname.invite_mail_outbox m ON m.resource_id=u.id AND m.payload->>'to'=u.email
    WHERE u.email='$email' AND a.event_type='iam.user.registered' AND m.event_type='mail.verification.send';" |
    jq -sce 'if length == 1 then .[0] else empty end'
}

pg_legacy_mailbox() {
  curl -fsS --max-time 8 "$legacy_mailbox/$1"
}

pg_legacy_mail_received() {
  local email=$1 expected=$2 message_id=${3:-}
  curl -fsS --max-time 8 --get --data-urlencode "to=$email" "$legacy_mailbox/messages" |
    jq -e --argjson expected "$expected" --arg id "$message_id" '
      (.messages | length) == $expected and
      ($id == "" or all(.messages[]; .data | split("\n") | map(sub("\r$";"")) | index("Message-ID: " + $id) != null))' >/dev/null
}

pg_legacy_audit_received() {
  local id=$1 image=$2 pods pod
  pods=$(pg_mixed_image_pods "$legacy_uid" "$image" | jq -r '.items[].metadata.name') || return
  for pod in $pods; do
    if kn logs "$pod" -c kaname --since=8m 2>/dev/null |
       jq -Rne --arg id "$id" 'reduce (inputs | fromjson?) as $record (false;
         . or ($record.stream=="audit" and $record.audit.event_type=="iam.user.registered" and $record.audit.id==$id))' >/dev/null; then
      return 0
    fi
  done
  return 1
}

pg_legacy_delivered() {
  local email=$1 image=$2 snapshot
  snapshot=$(pg_legacy_snapshot "$email") || return
  jq -e '.auditSent and .mailSent' <<< "$snapshot" >/dev/null || return
  pg_legacy_mail_received "$email" 1 || return
  pg_legacy_audit_received "$(jq -er '.audit' <<< "$snapshot")" "$image"
}

pg_legacy_mail_deferred() {
  local initial_refusals=$1
  pg_legacy_snapshot "$legacy_carry" | jq -e '.mailAttempts > 0 and (.mailSent | not)' >/dev/null || return
  pg_legacy_mailbox hold | jq -e --argjson initial "$initial_refusals" '
    .hold and .refusedWhileHeld > $initial' >/dev/null
}

# Isolate the retry after the legacy relay really refused this letter.
# Otherwise the two minute-boundary sweeps can exhaust the sender's retry
# cycle before the interrupted send that this handoff is meant to exercise.
# SKIP LOCKED leaves other mail available. No delivery data is rewritten.
pg_legacy_hold_retry() {
  kn exec "$legacy_primary" -c postgres -- env "PGAPPNAME=$legacy_retry" \
    PGOPTIONS='-c statement_timeout=360000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    -c "BEGIN;
        SELECT 1/count(*) FROM (SELECT id FROM kaname.invite_mail_outbox
          WHERE id=$carry_mail AND event_type='mail.verification.send'
            AND sent_at IS NULL AND attempt_count BETWEEN 1 AND 7 FOR UPDATE) m;" \
    -c 'SELECT pg_sleep(330);' >/dev/null 2>&1 &
  legacy_retry_pid=$!
}

pg_legacy_retry_held() {
  test "$(pg_legacy_admin "SELECT count(*)=1 FROM pg_stat_activity a JOIN pg_locks l USING(pid)
    WHERE a.datname=current_database() AND a.application_name='$legacy_retry'
      AND a.usename='postgres' AND a.client_addr IS NULL AND a.wait_event='PgSleep'
      AND l.database=a.datid AND l.relation='kaname.invite_mail_outbox'::regclass
      AND l.mode='RowShareLock' AND l.granted;")" = t
}

pg_legacy_release_retry() {
  test "$(pg_legacy_admin "SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity
    WHERE datname=current_database() AND application_name='$legacy_retry'
      AND usename='postgres' AND client_addr IS NULL;")" = t || return
  wait "$legacy_retry_pid" || true
  legacy_retry_pid=''
}

pg_legacy_delay_carry_audit() {
  # Defer only the scheduling timestamp of this genuinely produced event.
  # The application supplies the event ID and payload through its usual transaction.
  pg_legacy_admin "BEGIN; SET LOCAL ROLE kaname_migrator;
    CREATE FUNCTION kaname.kind_legacy_defer_registration() RETURNS trigger
    LANGUAGE plpgsql SET search_path=pg_catalog AS \$fixture\$
    BEGIN
      IF NEW.event_type='iam.user.registered' AND EXISTS (
        SELECT FROM kaname.users u WHERE u.id=NEW.event_payload->>'user_id' AND u.email='$legacy_carry')
      THEN NEW.next_attempt_at=clock_timestamp()+interval '20 minutes'; END IF;
      RETURN NEW;
    END
    \$fixture\$;
    CREATE TRIGGER kind_legacy_defer_registration BEFORE INSERT ON kaname.audit_outbox
    FOR EACH ROW EXECUTE FUNCTION kaname.kind_legacy_defer_registration();
    COMMIT;"
}

pg_legacy_release_carry_audit() {
  test "$(pg_legacy_admin "BEGIN; SET LOCAL ROLE kaname_migrator;
    DROP TRIGGER kind_legacy_defer_registration ON kaname.audit_outbox;
    DROP FUNCTION kaname.kind_legacy_defer_registration();
    UPDATE kaname.audit_outbox SET next_attempt_at=clock_timestamp()
    WHERE id='$legacy_carry_audit' AND status='pending' AND sent_at IS NULL RETURNING true;
    COMMIT;")" = t
}

pg_legacy_auth_hold() {
  kn exec "$legacy_primary" -c postgres -- env "PGAPPNAME=$legacy_auth" \
    PGOPTIONS='-c statement_timeout=240000' psql -XqAtw -v ON_ERROR_STOP=1 -U postgres -d kaname \
    -c "SELECT pg_advisory_lock($pg_lock_namespace,$pg_mixed_authority_key);" -c 'SELECT pg_sleep(200);' \
    >/dev/null 2>&1 &
  legacy_lock_pid=$!
}

pg_legacy_auth_held() {
  test "$(pg_legacy_admin "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE a.application_name='$legacy_auth' AND a.usename='postgres' AND a.client_addr IS NULL
      AND l.locktype='advisory' AND l.database=a.datid AND l.classid=$pg_lock_namespace::oid
      AND l.objid=$pg_mixed_authority_key::oid AND l.objsubid=2 AND l.granted);")" = t
}

pg_legacy_migrated_under_auth_hold() {
  pg_legacy_migrations "$1" >/dev/null 2>&1 || return
  test "$(pg_legacy_admin "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING(pid)
    WHERE a.usename='kaname_migrator' AND l.locktype='advisory' AND l.database=a.datid
      AND l.classid=$pg_lock_namespace::oid AND l.objid=$pg_mixed_authority_key::oid
      AND l.objsubid=2 AND NOT l.granted);")" = t
}

pg_legacy_release_auth() {
  pg_legacy_admin "SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE datname=current_database()
    AND usename='postgres' AND client_addr IS NULL AND application_name='$legacy_auth';" >/dev/null
}

pg_legacy_retirement_witness() {
  local desired=$1 pod resource patch
  pod=$(kn get "pod/$legacy_old_pod" -o json) || return
  resource=$(jq -er '.metadata.resourceVersion' <<< "$pod") || return
  patch=$(jq -cen --arg revision "$resource" --arg gate "$pg_legacy_finalizer" --argjson desired "$desired" '
    if $desired then
      {metadata:{resourceVersion:$revision,finalizers:[$gate]}}
    else
      [{op:"test",path:"/metadata/resourceVersion",value:$revision},
       {op:"test",path:"/metadata/finalizers",value:[$gate]},
       {op:"remove",path:"/metadata/finalizers/0"}]
    end') || return
  if [[ $desired == true ]]; then
    jq -e '(.metadata.finalizers // []) == [] and .metadata.deletionTimestamp == null' <<< "$pod" >/dev/null || return
    kn patch "pod/$legacy_old_pod" --type=merge -p "$patch" >/dev/null
  else
    kn patch "pod/$legacy_old_pod" --type=json -p "$patch" >/dev/null
  fi
}

pg_legacy_paused_cutover() {
  local expected=${1:-} generation
  generation=$(pg_legacy_admin "SELECT generation::text FROM kaname.delivery_protocol
    WHERE singleton AND pending AND NOT leased AND response_review_pending;" 2>/dev/null) || return
  [[ $generation =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && ( -z $expected || $generation == "$expected" ) ]] || return
  kn get "kanameinstallation/$pg_legacy_name" -o json | jq -e '
    .status | (.deliveryGeneration // "") == "" and (.deliveryDatabase // "") == "" and
    (.deliveryReceipt // "") == ""' >/dev/null || return
  printf '%s\n' "$generation"
}

pg_legacy_terminated_and_draining() {
  pg_mixed_image_pods "$legacy_uid" "$legacy_image" | jq -e --arg pod "$legacy_old_pod" '
    .items | length == 1 and .[0].metadata.name == $pod and .[0].metadata.deletionTimestamp != null and
    any(.[0].status.containerStatuses[]?; .name=="kaname" and .state.terminated != null)' >/dev/null || return
  kn get "kanameinstallation/$pg_legacy_name" -o json |
    jq -e '.metadata.generation as $g | (.status.previousProcessesChallenge // "") == "" and
      (.status.deliveryHandoff == null) and any(.status.conditions[]?;
      .type=="DeliveryReady" and .observedGeneration==$g and .status=="False" and .reason=="DeliveryDraining")' >/dev/null
}

pg_legacy_queued() {
  local email=$1 snapshot event id
  snapshot=$(pg_legacy_snapshot "$email") || return
  jq -e '.auditDue and ((.auditSent or .mailSent) | not)' <<< "$snapshot" >/dev/null || return
  event=$(jq -er '.audit | select(test("^evt_[A-Za-z0-9]+$"))' <<< "$snapshot") || return
  id=$(jq -er '.mail | select(type=="number")' <<< "$snapshot") || return
  [[ $id =~ ^[0-9]+$ ]] || return
  test "$(pg_legacy_admin "SELECT NOT EXISTS (SELECT FROM kaname.audit_delivery WHERE event_id='$event')
    AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery WHERE mail_id=$id);")" = t || return
  pg_legacy_mail_received "$email" 0
}

pg_legacy_mail_stamp() {
  local id=$1 live=$2
  [[ $id =~ ^[0-9]+$ ]] || return
  [[ $live == true || $live == false ]] || return
  pg_legacy_admin "SELECT '<'||replace(d.message_key::text,'-','')||'@'||d.message_domain||'>'
    FROM kaname.invite_mail_delivery d JOIN kaname.invite_mail_outbox m ON m.id=d.mail_id
    WHERE d.mail_id=$id AND m.sent_at IS NULL AND (NOT $live OR d.lease_until>clock_timestamp());" |
    awk 'NF {print; found=1} END {exit !found}'
}

pg_legacy_acknowledged() {
  test "$(pg_legacy_admin "SELECT (SELECT count(*)=2 FROM kaname.invite_mail_outbox
      WHERE id IN ($carry_mail,$pending_mail) AND sent_at IS NOT NULL)
    AND (SELECT count(*)=2 FROM kaname.audit_outbox
      WHERE id IN ('$legacy_carry_audit','$pending_audit') AND status='sent' AND sent_at IS NOT NULL)
    AND NOT EXISTS(SELECT FROM kaname.invite_mail_delivery WHERE mail_id IN ($carry_mail,$pending_mail))
    AND NOT EXISTS(SELECT FROM kaname.audit_delivery WHERE event_id IN ('$legacy_carry_audit','$pending_audit'));")" = t
}

pg_legacy_smtp_worker() {
  local peers image=${1:-$product_image}
  # While the disposable relay withholds its greeting, identify the actual
  # sending Pod from an established SMTP connection, without inspecting data.
  peers=$(kn exec deploy/kaname-ci-mail -c mail -- python3 -c '
import json, socket
with open("/proc/net/tcp", encoding="ascii") as status:
    rows = (line.split() for line in status.readlines()[1:])
    print(json.dumps(sorted({socket.inet_ntoa(bytes.fromhex(row[2].split(":")[0])[::-1])
        for row in rows if row[1].endswith(":05B9") and row[3] == "01"})))') || return
  pg_mixed_image_pods "$legacy_uid" "$image" |
    jq -er --argjson peers "$peers" 'first(.items[] | .status.podIP as $ip |
      select(.metadata.deletionTimestamp == null and .status.phase=="Running" and ($peers | index($ip) != null)) |
      .metadata.name)'
}

pg_legacy_waiting_ack() {
  pg_legacy_mailbox delay-ack | jq -e --argjson prior "$lost_before" '
    .waiting == true and .armed == false and .dropped == $prior' >/dev/null
}

pg_legacy_lose_reply() {
  # The original sender holds the outbox row while it waits for the last
  # SMTP reply. Disconnect only that transaction, with its socket still live.
  local sender ip snapshot
  lost_before=$(curl -fsS --max-time 8 -X POST "$legacy_mailbox/delay-ack?to=$uncertain" |
    jq -er 'select(.armed == true and .waiting == false) | .dropped | select(type=="number")')
  pg_legacy_register "$legacy_old_pod" "$uncertain"
  pg_wait 45 'legacy SMTP receiver waiting after accepting DATA' pg_legacy_waiting_ack
  snapshot=$(pg_legacy_snapshot "$uncertain")
  uncertain_mail=$(jq -er 'select(.mailSent == false) | .mail' <<< "$snapshot")
  [[ $uncertain_mail =~ ^[0-9]+$ ]]
  uncertain_audit=$(jq -er '.audit | select(test("^evt_[A-Za-z0-9]+$"))' <<< "$snapshot")
  sender=$(pg_legacy_smtp_worker "$legacy_image")
  ip=$(kn get "pod/$sender" -o 'jsonpath={.status.podIP}')
  [[ $ip =~ ^[0-9]+(\.[0-9]+){3}$ ]]
  test "$(pg_legacy_admin "WITH holder AS MATERIALIZED (
    SELECT a.pid FROM kaname.invite_mail_outbox m
    JOIN pg_stat_activity a ON a.backend_xid=m.xmax
    WHERE m.id=$uncertain_mail AND m.sent_at IS NULL AND a.usename='kaname_runtime'
    AND a.datname=current_database() AND a.client_addr='$ip'::inet AND a.state='idle in transaction'
    AND EXISTS (SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.granted
        AND l.relation='kaname.invite_mail_outbox'::regclass))
    SELECT pg_terminate_backend(pid,5000) FROM holder WHERE (SELECT count(*) FROM holder)=1;")" = t
  test "$(pg_legacy_smtp_worker "$legacy_image")" = "$sender"
  pg_legacy_waiting_ack
  pg_legacy_mail_received "$uncertain" 1
  pg_wait 60 'audit for the legacy registration awaiting SMTP confirmation' pg_legacy_audit_received "$uncertain_audit" "$legacy_image"
  pg_legacy_snapshot "$uncertain" | jq -e '.mailSent == false' >/dev/null
  stamp 'A legacy sender lost its database transaction while the SMTP receiver held an accepted message'
}

pg_legacy_manual_pause() {
  # A disconnected database session is not an approval to replay mail.
  # Rotate under the owner's lock before removing the retirement witness.
  local old=$1
  [[ $old =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]] || return
  pg_legacy_admin "BEGIN; SET LOCAL ROLE kaname_migrator;
    UPDATE kaname.delivery_protocol SET pending=false,generation=gen_random_uuid()
      WHERE singleton AND pending AND NOT leased AND response_review_pending AND generation='$old'::uuid
      RETURNING generation; COMMIT;"
}

pg_legacy_still_paused() {
  test "$(pg_legacy_admin "SELECT NOT leased AND NOT pending AND response_review_pending AND generation='$paused_generation'::uuid
    FROM kaname.delivery_protocol WHERE singleton;")" = t || return
  kn get "kanameinstallation/$pg_legacy_name" -o json | jq -e '
    .metadata.generation as $g | .status |
    (.previousProcessesChallenge // "") == "" and .deliveryHandoff == null and
    (.deliveryGeneration // "") == "" and (.deliveryDatabase // "") == "" and
    any(.conditions[]?; .type=="DeliveryReady" and .observedGeneration==$g and
      .status=="False" and .reason=="DeliveryPaused")' >/dev/null
}

pg_legacy_paused_after_replacement() {
  local baseline=$1 deployment pods
  pg_legacy_still_paused || return
  deployment=$(kn get "deploy/$pg_legacy_name-api" -o json) || return
  pods=$(api_pods_for_current_revision "$legacy_uid" "$deployment") || return
  jq -e --argjson baseline "$baseline" '
    .items | length==2 and all(.[]; .metadata.uid as $uid |
      ($baseline | index($uid)) == null and
      any(.status.containerStatuses[]?; .name=="kaname" and .ready))
  ' <<< "$pods" >/dev/null
}

pg_legacy_reply_lost() {
  pg_legacy_mailbox delay-ack | jq -e --argjson prior "$lost_before" '
    .waiting == false and .armed == false and .dropped == $prior+1' >/dev/null
}

pg_legacy_verified_receipt() {
  # With no persistent Message-ID, this fixture has exactly one unique
  # registration, one matching outbox record and one observed acceptance.
  curl -fsS --max-time 8 --get --data-urlencode "to=$uncertain" "$legacy_mailbox/messages" |
    jq -er --arg to "$uncertain" '.messages | select(length==1) | .[0] |
      select(.to==[$to]) | .receivedAt | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z$"))'
}

pg_legacy_resolve_reply() {
  local receipt snapshot
  pg_mixed_image_retired "$legacy_uid" "$legacy_image"
  pg_legacy_still_paused
  pg_legacy_waiting_ack
  curl -fsS --max-time 8 -X POST "$legacy_mailbox/drop-ack" >/dev/null
  pg_wait 15 'loss of the final legacy SMTP reply' pg_legacy_reply_lost
  receipt=$(pg_legacy_verified_receipt)
  snapshot=$(pg_legacy_snapshot "$uncertain")
  jq -e --arg id "$uncertain_audit" --argjson mail "$uncertain_mail" '
    .audit==$id and .auditSent and .mail==$mail and .mailSent==false' <<< "$snapshot" >/dev/null
  # Only a positive relay receipt permits the schema owner to record
  # acceptance. An ambiguous result must leave both queues paused.
  test "$(pg_legacy_admin "BEGIN; SET LOCAL ROLE kaname_migrator;
    WITH paused AS MATERIALIZED (
      SELECT singleton FROM kaname.delivery_protocol
      WHERE singleton AND NOT pending AND NOT leased AND response_review_pending AND generation='$paused_generation'::uuid FOR UPDATE NOWAIT)
    UPDATE kaname.invite_mail_outbox m SET sent_at='$receipt'::timestamptz
      FROM paused WHERE m.id=$uncertain_mail AND m.event_type='mail.verification.send'
        AND m.payload->>'to'='$uncertain' AND m.sent_at IS NULL
        AND NOT EXISTS(SELECT FROM kaname.invite_mail_delivery d WHERE d.mail_id=m.id)
      RETURNING m.id; COMMIT;")" = "$uncertain_mail"
  pg_legacy_snapshot "$uncertain" | jq -e '.mailSent and .auditSent' >/dev/null
  pg_legacy_still_paused
}

pg_legacy_resume() {
  pg_legacy_admin "BEGIN; SET LOCAL ROLE kaname_migrator;
    UPDATE kaname.delivery_protocol SET pending=true,generation=gen_random_uuid()
      WHERE singleton AND NOT pending AND NOT leased AND response_review_pending AND generation='$paused_generation'::uuid
      RETURNING generation; COMMIT;"
}

pg_legacy_owner_challenge() {
  kn get "kanameinstallation/$pg_legacy_name" -o json | jq -er --arg uid "$legacy_uid" '
    .metadata.generation as $g | select(.metadata.uid==$uid and .metadata.deletionTimestamp==null) |
    select(.status.deliveryHandoff == null and (.status.deliveryGeneration // "") == "") |
    select(any(.status.conditions[]?; .type=="Ready" and .observedGeneration==$g and
      .status=="False" and .reason=="PreviousProcessesUnconfirmed")) |
    .status.previousProcessesChallenge | strings | select(test("^[a-f0-9]{96}$"))'
}

# Only this isolated fixture witnessed the old processes terminate and owns all
# external workers. A production controller cannot make that decision for the owner.
pg_legacy_confirm_isolation() {
  local proof patch
  pg_wait 150 'the owner decision after the current rollout' pg_legacy_owner_challenge >/dev/null
  proof=$(pg_legacy_owner_challenge)
  pg_mixed_image_retired "$legacy_uid" "$legacy_image"
  pg_legacy_review_sessions_gone
  pg_legacy_paused_cutover "$generation" >/dev/null
  pg_legacy_review_pending_rows
  pg_legacy_queued "$legacy_carry"
  pg_legacy_queued "$pending"
  test "$(pg_signing_snapshot pg_legacy_admin "$signing_old,$signing_pending")" = "$signing_before"
  patch=$(kn get "kanameinstallation/$pg_legacy_name" -o json |
    jq -ce --arg uid "$legacy_uid" --arg challenge "$proof" '
      select(.metadata.uid==$uid and .status.previousProcessesChallenge==$challenge) |
      [{op:"test",path:"/metadata/uid",value:$uid},
       {op:"test",path:"/status/previousProcessesChallenge",value:$challenge},
       {op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
       {op:"add",path:"/metadata/annotations",value:((.metadata.annotations // {})+
         {"install.kaname.cloud/previous-processes-isolated":$challenge})}]')
  kn patch "kanameinstallation/$pg_legacy_name" --type=json -p "$patch" >/dev/null
}

pg_legacy_cleanup() {
  rm -f -- "$legacy_dir/k07-issue.json"
  if [[ -n $legacy_retry_pid ]]; then
    pg_legacy_release_retry 2>/dev/null || kill "$legacy_retry_pid" 2>/dev/null || true
  fi
  if [[ -n $response_hold_pid ]]; then
    pg_legacy_review_release 2>/dev/null || kill "$response_hold_pid" 2>/dev/null || true
  fi
  if [[ -n $legacy_mailbox ]]; then
    curl -fsS --max-time 5 -X POST "$legacy_mailbox/drop-ack" >/dev/null 2>&1 || true
    curl -fsS --max-time 5 -X POST "$legacy_mailbox/speak" >/dev/null 2>&1 || true
    curl -fsS --max-time 5 -X POST "$legacy_mailbox/release" >/dev/null 2>&1 || true
  fi
  if [[ -n $legacy_lock_pid ]]; then
    pg_legacy_release_auth 2>/dev/null || true
    kill "$legacy_lock_pid" 2>/dev/null || true
  fi
  if [[ -n $legacy_old_pod ]]; then
    pg_legacy_retirement_witness false 2>/dev/null || true
  fi
  cleanup_forwards
}

pg_verify_legacy_upgrade() (
  [[ $scenario == cnpg ]]
  assert_kind_context
  local artifact="${RUNNER_TEMP:?}/kaname-legacy-product"
  local -a pair
  mapfile -t pair < "$artifact/pair.txt"
  [[ ${#pair[@]} == 3 && ${pair[0]} == "$revision" && ${pair[1]} == "$pg_legacy_sha" && ${pair[1]} != "$revision" ]]
  test "$(wc -l < "$artifact/previous-migrations.txt")" = 188
  local legacy_image="kaname:${pair[1]}" legacy_uid legacy_carry legacy_carry_audit legacy_ips response_completed
  # With redirected output Bash can unwind function locals before EXIT
  # after a failed command substitution. Keep cleanup state in this subshell.
  # shellcheck disable=SC2034 # forward and cleanup_forwards share this array.
  forwards=()
  legacy_primary='' legacy_dir='' legacy_auth=''
  legacy_mailbox='' legacy_lock_pid='' legacy_old_pod=''
  legacy_retry='' legacy_retry_pid=''
  response_hold_pid='' response_hold_app=''
  local signing_old signing_peer signing_pending signing_before signing_first signing_start signing_new
  local uncertain uncertain_mail uncertain_audit lost_before paused_generation
  local old_ready_port old_image_id new_image_id database_before run baseline pending generation snapshot sample initial_refusals
  local carry_mail carry_attempts pending_mail pending_audit carry_stamp pending_stamp worker new_pod pending_revision pending_pods
  test "$(docker image inspect --format '{{.Id}}' "$legacy_image")" = "${pair[2]}"
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$legacy_image")" = "${pair[1]}"
  kind load docker-image --name "$cluster" "$legacy_image"
  legacy_dir=$(mktemp -d "$work/pg-legacy.XXXXXXXX")
  mkdir "$legacy_dir/pki"
  trap pg_legacy_cleanup EXIT
  installation | jq --arg name "$pg_legacy_name" --arg image "$legacy_image" '
    .metadata.name=$name | .spec.image=$image' | kn create -f -
  kn wait --for=condition=Ready "kanameinstallation/$pg_legacy_name" --timeout=6m
  legacy_uid=$(kn get "kanameinstallation/$pg_legacy_name" -o 'jsonpath={.metadata.uid}')
  legacy_primary=$(kn get "clusters.postgresql.cnpg.io/$pg_legacy_name-pg" -o 'jsonpath={.status.currentPrimary}')
  [[ $legacy_primary == "$pg_legacy_name-pg-"* && ${legacy_primary##*-} =~ ^[0-9]+$ ]]
  old_image_id=$(pg_legacy_rollout "$legacy_image" "${pair[1]}")
  test "$(kn get "kanameinstallation/$pg_legacy_name" -o 'jsonpath={.status.image}')" = "$old_image_id"
  kn get "kanameinstallation/$pg_legacy_name" -o json | jq -e '
    any(.status.conditions[]?; .type=="DeliveryReady" and .status=="True" and .reason=="LegacyDelivery")' >/dev/null
  pg_legacy_migrations "$artifact/previous-migrations.txt"
  test "$(pg_legacy_admin "SELECT to_regclass('kaname.delivery_protocol') IS NULL
    AND to_regclass('kaname.audit_delivery') IS NULL AND to_regclass('kaname.invite_mail_delivery') IS NULL;")" = t
  database_before=$(pg_legacy_identity)
  kn get "secret/$pg_legacy_name-trust-bundle" -o 'jsonpath={.data.ca\.crt}' | base64 -d > "$legacy_dir/pki/ca.crt"
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$legacy_dir/pki/edge.crt"
  kn get secret/kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$legacy_dir/pki/edge.key"
  forward kaname-ci-mail 8025
  legacy_mailbox="http://127.0.0.1:$forward_port"
  legacy_old_pod=$(pg_mixed_ready_pod "$legacy_uid" "$legacy_image" | jq -er '.items[0].metadata.name')
  run=$(openssl rand -hex 6)
  baseline="aa-legacy-$run-baseline@kaname.example.test"
  uncertain="aa-legacy-$run-uncertain@kaname.example.test"
  legacy_carry="aa-legacy-$run-carry@kaname.example.test"
  pending="aa-legacy-$run-pending@kaname.example.test"
  legacy_auth="kaname-ci-legacy-$run-auth"
  legacy_retry="kaname-ci-legacy-$run-retry"
  pg_signing_seed_client pg_legacy_admin "$run"
  pg_signing_legacy_http register "$legacy_old_pod" "$legacy_old_pod" ''
  pg_wait 75 'legacy SMTP acceptance and audit receipt' pg_legacy_delivered "$baseline" "$legacy_image"
  pg_legacy_lose_reply
  pg_legacy_delay_carry_audit
  initial_refusals=$(curl -fsS --max-time 8 -X POST "$legacy_mailbox/hold" | jq -er '
    select(.hold == true) | .refusedWhileHeld | select(type=="number")')
  pg_legacy_register "$legacy_old_pod" "$legacy_carry"
  pg_wait 45 'a real legacy SMTP retry before migration' pg_legacy_mail_deferred "$initial_refusals"
  snapshot=$(pg_legacy_snapshot "$legacy_carry")
  jq -e '(.auditSent or .auditDue or .mailSent) | not' <<< "$snapshot" >/dev/null
  legacy_carry_audit=$(jq -er '.audit | select(test("^evt_[A-Za-z0-9]+$"))' <<< "$snapshot")
  carry_mail=$(jq -er '.mail | select(type=="number")' <<< "$snapshot")
  [[ $carry_mail =~ ^[0-9]+$ ]]
  pg_legacy_hold_retry
  pg_wait 10 'the single refused legacy letter to be locked' pg_legacy_retry_held
  carry_attempts=$(pg_legacy_snapshot "$legacy_carry" | jq -er '.mailAttempts | select(. >= 1 and . <= 7)')
  pg_legacy_mail_received "$legacy_carry" 0
  forward "pod/$legacy_old_pod" 9095
  old_ready_port=$forward_port
  pg_legacy_livez "$old_ready_port"
  pg_legacy_readyz "$old_ready_port" 200
  legacy_ips=$(pg_mixed_image_pods "$legacy_uid" "$legacy_image" | jq -ce '
    [.items[].status.podIP] | select(length == 2 and all(.[]; type == "string" and test("^[0-9.]+$")))')
  # Check the historical process's actual settlement interval before staging.
  kn logs "$legacy_old_pod" -c kaname | jq -Rne 'reduce (inputs | fromjson?) as $record (false;
    . or ($record.msg=="one-shot credential backstop started" and $record.settled_after=="4m0s"))' >/dev/null
  pg_legacy_review_rollback
  pg_legacy_review_lock pre
  pg_wait 10 'the held legacy response before DDL' pg_legacy_review_held RowShareLock
  pg_wait 68 'the original legacy UPDATE before DDL' pg_legacy_review_update_waiting
  pg_legacy_review_bytes pre "$pg_response_staged" original
  pg_legacy_review_release
  pg_wait 15 'the committed original legacy UPDATE' pg_legacy_review_bytes pre "$pg_response_open" original
  stamp 'The legacy product served registrations on its exact old schema and delivered audit and verification mail'

  signing_start=$SECONDS
  signing_old=$(pg_signing_active pg_legacy_admin)
  signing_peer=$(pg_mixed_image_pods "$legacy_uid" "$legacy_image" | jq -er --arg pod "$legacy_old_pod" '
    .items[] | select(.metadata.name != $pod) | .metadata.name')
  pg_signing_legacy_http previous "$legacy_old_pod" "$signing_peer" "$signing_old"
  test "$(pg_legacy_admin "SELECT to_regprocedure('kaname.guard_signing_retirement_v1()') IS NULL;")" = t
  signing_pending="kind-k07-$run-legacy"
  pg_signing_seed_retired pg_legacy_admin "$signing_pending"
  pg_legacy_stage_responses
  pg_legacy_retirement_witness true
  pg_legacy_auth_hold
  pg_wait 25 'the legacy upgrade AUTH lock' pg_legacy_auth_held
  kn patch "kanameinstallation/$pg_legacy_name" --type=json -p '[{"op":"remove","path":"/spec/image"}]' >/dev/null
  pg_wait 130 'the real pre-protocol database migration and waiting initializer' pg_legacy_migrated_under_auth_hold "$artifact/migrations.txt"
  generation=$(pg_legacy_paused_cutover)
  pg_legacy_auth_held
  pg_legacy_livez "$old_ready_port"
  pg_legacy_readyz "$old_ready_port" 503
  pg_signing_protection pg_legacy_admin
  signing_before=$(pg_signing_snapshot pg_legacy_admin "$signing_old,$signing_pending")
  jq -e --arg active "$signing_old" --arg retired "$signing_pending" '
    keys == ([$active,$retired] | sort) and .[$active].state=="ACTIVE" and
    (.[$retired] | .state=="RETIRED" and .seen==null and .xid==null and .removed==null)
  ' <<< "$signing_before" >/dev/null
  pg_signing_probe observe pg_legacy_admin "$signing_pending" ''
  pg_signing_probe remove pg_legacy_admin "$signing_pending" ''
  test "$(pg_signing_snapshot pg_legacy_admin "$signing_old,$signing_pending")" = "$signing_before"
  if ! pg_legacy_check_closed_admission; then
    printf 'Legacy response handoff could not verify closed admission of a new completed operation\n' >&2
    return 1
  fi
  pg_legacy_review_lock post
  pg_wait 10 'the held legacy response after committed DDL' pg_legacy_review_held RowShareLock
  pg_wait 68 'the original legacy UPDATE after committed DDL' pg_legacy_review_update_waiting
  pg_legacy_paused_cutover "$generation" >/dev/null
  pg_legacy_review_bytes post "$pg_response_staged" absent
  pg_legacy_review_release
  pg_wait 15 'the committed legacy UPDATE on the current schema' pg_legacy_review_bytes post "$pg_response_open" absent
  pg_legacy_review_pending_rows
  pg_legacy_auth_held
  stamp 'The same running legacy API refused the new schema while current initialization held before completion'
  pg_legacy_release_auth
  wait "$legacy_lock_pid" || true
  legacy_lock_pid=''
  pg_wait 120 'the current rollout and retained terminating legacy Pod' pg_legacy_terminated_and_draining
  pg_wait 25 'legacy processes to disconnect before releasing the refused letter' pg_legacy_review_sessions_gone
  pg_legacy_retry_held
  pg_legacy_release_retry
  test "$(pg_legacy_snapshot "$legacy_carry" | jq -er '.mailAttempts')" = "$carry_attempts"
  new_image_id=$(pg_legacy_rollout "$product_image" "$revision")
  [[ $new_image_id != "$old_image_id" ]]
  pending_revision=$(kn get "deploy/$pg_legacy_name-api" -o json | jq -er '
    .spec.template.metadata.annotations["install.kaname.cloud/revision"] | select(length > 0)')
  pg_legacy_paused_cutover "$generation" >/dev/null
  pg_legacy_review_pending_rows
  pg_response_permissions pg_legacy_admin
  new_pod=$(pg_mixed_ready_pod "$legacy_uid" "$product_image" | jq -er '.items[0].metadata.name')
  forward "pod/$new_pod" 9095
  pg_legacy_livez "$forward_port"
  pg_legacy_readyz "$forward_port" 200
  pg_legacy_register "$new_pod" "$pending"
  snapshot=$(pg_legacy_snapshot "$pending")
  pending_audit=$(jq -er '.audit | select(test("^evt_[A-Za-z0-9]+$"))' <<< "$snapshot")
  pending_mail=$(jq -er '.mail | select(type=="number")' <<< "$snapshot")
  [[ $pending_mail =~ ^[0-9]+$ && $pending_mail != "$carry_mail" && $pending_audit != "$legacy_carry_audit" ]]
  pg_legacy_release_carry_audit
  curl -fsS --max-time 8 -X POST "$legacy_mailbox/release" | jq -e '.hold == false' >/dev/null
  # Observe both workers across several polling intervals with eligible sources
  # and a responsive relay, while the previous terminal Pod is still recorded.
  for sample in 1 2 3; do
    pg_legacy_queued "$legacy_carry"
    test "$(pg_legacy_snapshot "$legacy_carry" | jq -er '.mailAttempts')" = "$carry_attempts"
    pg_legacy_queued "$pending"
    if [[ $sample != 3 ]]; then sleep 2; fi
  done
  test "$(pg_legacy_admin "SELECT count(*) FROM kaname.invite_mail_outbox WHERE sent_at IS NULL;")" = 3

  curl -fsS --max-time 8 -X POST "$legacy_mailbox/silence" | jq -e '.silence == true' >/dev/null
  pg_legacy_terminated_and_draining
  pg_legacy_paused_cutover "$generation" >/dev/null
  pg_legacy_waiting_ack
  paused_generation=$(pg_legacy_manual_pause "$generation")
  [[ $paused_generation =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ && $paused_generation != "$generation" ]]
  pg_wait 20 'removal of the test retirement witness' pg_legacy_retirement_witness false
  pg_wait 75 'the last legacy Pod to retire' pg_mixed_image_retired "$legacy_uid" "$legacy_image"
  legacy_old_pod=''
  pg_wait 25 'all original legacy runtime connections to retire' pg_legacy_review_sessions_gone
  pg_legacy_review_pending_rows
  pending_pods=$(pg_mixed_image_pods "$legacy_uid" "$product_image" | jq -ce '
    [.items[].metadata.uid] | select(length==2 and all(.[]; length>0))')
  kn patch "kanameinstallation/$pg_legacy_name" --type=merge -p '{"spec":{"restartToken":"legacy-manual-pause"}}' >/dev/null
  pg_wait 150 'the owner pause after both current pods were replaced' pg_legacy_paused_after_replacement "$pending_pods"
  pg_legacy_queued "$legacy_carry"
  pg_legacy_queued "$pending"
  pg_legacy_resolve_reply
  pg_legacy_review_pending_rows
  test "$(pg_legacy_admin "SELECT count(*) FROM kaname.invite_mail_outbox WHERE sent_at IS NULL;")" = 2
  test "$(pg_signing_snapshot pg_legacy_admin "$signing_old,$signing_pending")" = "$signing_before"
  signing_first=$(pg_signing_now pg_legacy_admin)
  generation=$(pg_legacy_resume)
  [[ $generation =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ && $generation != "$paused_generation" ]]
  kn patch "kanameinstallation/$pg_legacy_name" --type=merge -p '{"spec":{"restartToken":"legacy-owner-resume"}}' >/dev/null
  pg_legacy_confirm_isolation
  stamp 'Manual pause survived retirement and restart until the owner verified the unique relay receipt'
  pg_wait 100 'the carried mail to obtain a real lease' pg_legacy_mail_stamp "$carry_mail" true >/dev/null
  pg_wait 35 'the pending mail to obtain a real lease' pg_legacy_mail_stamp "$pending_mail" true >/dev/null
  pg_wait 30 'the current audit receiver to see the carried event' pg_legacy_audit_received "$legacy_carry_audit" "$product_image"
  pg_wait 30 'the current audit receiver to see the pending event' pg_legacy_audit_received "$pending_audit" "$product_image"
  carry_stamp=$(pg_legacy_mail_stamp "$carry_mail" false)
  pending_stamp=$(pg_legacy_mail_stamp "$pending_mail" false)
  [[ $carry_stamp != "$pending_stamp" ]]
  pg_wait 30 'a current Pod blocked in SMTP after activation' pg_legacy_smtp_worker >/dev/null
  worker=$(pg_legacy_smtp_worker)
  kn delete "pod/$worker" --grace-period=1 --wait=false >/dev/null
  kn wait --for=delete "pod/$worker" --timeout=45s >/dev/null
  pg_legacy_mail_received "$legacy_carry" 0
  pg_legacy_mail_received "$pending" 0
  curl -fsS --max-time 8 -X POST "$legacy_mailbox/speak" | jq -e '.silence == false' >/dev/null
  pg_wait 100 'SMTP acceptance for the original carried message identity' pg_legacy_mail_received "$legacy_carry" 1 "$carry_stamp"
  pg_wait 90 'SMTP acceptance for the original pending message identity' pg_legacy_mail_received "$pending" 1 "$pending_stamp"
  wait_current_installation "$legacy_uid" "$pg_legacy_name"
  pg_legacy_rollout "$product_image" "$revision" >/dev/null
  kn get "deploy/$pg_legacy_name-api" -o json | jq -e --arg prior "$pending_revision" '
    .spec.template.metadata.annotations["install.kaname.cloud/revision"] | strings | length > 0 and . != $prior' >/dev/null
  kn get "kanameinstallation/$pg_legacy_name" -o json | jq -e '
    .status | (.deliveryGeneration // "") == "" and (.deliveryDatabase // "") == "" and
    (.previousProcessesChallenge // "") == "" and
    any(.conditions[]?; .type=="DeliveryReady" and .status=="True" and .reason=="LeasedDelivery")' >/dev/null
  test "$(pg_legacy_admin "SELECT generation::text='$generation' AND leased AND NOT pending
    FROM kaname.delivery_protocol WHERE singleton;")" = t
  pg_wait 30 'both durable database ACKs without unresolved delivery attempts' pg_legacy_acknowledged
  pg_wait 75 'the old signing retirement to be observed after issuer retirement' \
    pg_signing_observed "$signing_before" "$signing_pending" "$signing_first" pg_legacy_admin
  pg_signing_probe remove pg_legacy_admin "$signing_pending" ''
  new_pod=$(pg_mixed_ready_pod "$legacy_uid" "$product_image" | jq -er '.items[0].metadata.name')
  signing_peer=$(pg_mixed_image_pods "$legacy_uid" "$product_image" | jq -er --arg pod "$new_pod" '
    .items[] | select(.metadata.name != $pod and .metadata.deletionTimestamp == null and
      any(.status.conditions[]?; .type=="Ready" and .status=="True")) | .metadata.name')
  pg_signing_retire "$new_pod" "$signing_old"
  signing_new=$(pg_signing_active pg_legacy_admin)
  pg_signing_check_rotation pg_legacy_admin "$signing_old" "$signing_new"
  pg_signing_legacy_http current "$new_pod" "$signing_peer" "$signing_new"
  pg_signing_probe remove pg_legacy_admin "$signing_old" ''
  stamp "K07 Kind cnpg signing legacy revision=$revision previous=${pair[1]} issuance_http=200 peer_verification_http=200 transitions=1 observed=1 early_removal_rows=0 duration_s=$((SECONDS-signing_start))"
  pg_wait 68 'three version-bound response decisions after automatic activation' pg_legacy_review_completed
  response_completed=$(pg_legacy_review_snapshot)
  pg_legacy_review_lock repeat
  pg_wait 68 'a subsequent product sweep with an eligible control' pg_legacy_review_bytes repeat "$pg_response_open" checked
  test "$(pg_legacy_review_snapshot)" = "$response_completed"
  stamp "R01 Kind legacy response review revision=$revision previous=${pair[1]} pre_ddl_update=1 post_ddl_update=1 held_until_retired=true manual_pause=true resumed=true checked=3 unchanged_on_repeat=3"
  pg_legacy_mail_received "$uncertain" 1
  pg_legacy_snapshot "$uncertain" | jq -e '.mailSent and .auditSent' >/dev/null
  pg_legacy_mail_received "$legacy_carry" 1 "$carry_stamp"
  pg_legacy_mail_received "$pending" 1 "$pending_stamp"
  test "$(pg_legacy_identity)" = "$database_before"
  pg_legacy_migrations "$artifact/migrations.txt"
  assert_no_installation_jobs "$legacy_uid"
  stamp 'The real migration held both queues through retirement, then audit and SMTP recovered after loss of a sending Pod'
)
