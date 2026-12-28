#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # The existing Kind scenarios supply the stand context.
if declare -F pg_signing_active >/dev/null; then return; fi

pg_signing_active() {
  local sql=$1 kid
  shift
  kid=$("$sql" "$@" "SELECT kid FROM kaname.token_signing_keys WHERE state='ACTIVE';") || return
  [[ $kid =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  printf '%s\n' "$kid"
}

pg_signing_protection() {
  local sql=$1
  shift
  test "$("$sql" "$@" "SELECT (SELECT count(*)=2 FROM public.goose_db_version
      WHERE is_applied AND version_id IN (20261228044118,20261228044119))
    AND (SELECT count(*)=1 FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
      AND tgname='signing_retirement_observation' AND tgenabled='O')
    AND NOT pg_has_role('kaname_runtime', (SELECT relowner FROM pg_class
      WHERE oid='kaname.token_signing_keys'::regclass),'MEMBER');")" = t
}

pg_signing_seed_retired() {
  local sql=$1 kid=$2
  shift 2
  [[ $kid =~ ^kind-k07-[a-f0-9]{12}-(seen|pending|legacy|writer)$ ]] || return 1
  # Give the fixture an old lifecycle date and reuse only the disposable
  # installation's wrapped material. No material leaves PostgreSQL.
  test "$("$sql" "$@" "INSERT INTO kaname.token_signing_keys
      (kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,activated_at,retired_at,not_after)
    SELECT '$kid',algorithm,'RETIRED',public_key_pem,private_key_wrapped,
      statement_timestamp()-interval '4 hours',statement_timestamp()-interval '3 hours',
      statement_timestamp()-interval '2 hours',not_after
    FROM kaname.token_signing_keys WHERE state='ACTIVE' RETURNING true;" 2>/dev/null)" = t
}

pg_signing_snapshot() {
  local sql=$1 kids=$2
  shift 2
  [[ $kids =~ ^[a-zA-Z0-9._:-]{1,128}(,[a-zA-Z0-9._:-]{1,128})*$ ]] || return 1
  "$sql" "$@" "SELECT jsonb_object_agg(kid,jsonb_build_object(
    'state',state,'created',extract(epoch FROM created_at),'not_after',extract(epoch FROM not_after),
    'activated',extract(epoch FROM activated_at),'retired',extract(epoch FROM retired_at),
    'seen',extract(epoch FROM retirement_seen_at),'xid',retirement_xid::text,
    'removed',extract(epoch FROM removed_at),'alg',algorithm,'public',encode(sha256(convert_to(public_key_pem,'UTF8')),'hex')))
    FROM kaname.token_signing_keys WHERE kid=ANY(string_to_array('$kids',','));"
}

pg_signing_probe() {
  local kind=$1 sql=$2 kid=$3 expected=$4 query result
  shift 4
  [[ $kid =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  case "$kind" in
    observe) query="SET retirement_seen_at=clock_timestamp() WHERE kid='$kid' AND state='RETIRED' AND retirement_seen_at IS NULL" ;;
    remove) query="SET state='REMOVED', removed_at=clock_timestamp() WHERE kid='$kid' AND state='RETIRED'" ;;
    *) return 1 ;;
  esac
  result=$("$sql" "$@" "BEGIN; SET LOCAL SESSION AUTHORIZATION kaname_runtime;
    UPDATE kaname.token_signing_keys $query RETURNING true; COMMIT;") || return
  test "$result" = "$expected"
}

pg_signing_now() {
  local sql=$1
  shift
  "$sql" "$@" 'SELECT extract(epoch FROM clock_timestamp());'
}

pg_signing_staged() {
  local active=$1 seen=$2 pending=$3
  jq -e --arg active "$active" --arg seen "$seen" --arg pending "$pending" '
    def retired: .state=="RETIRED" and .removed==null and (.retired | type)=="number";
    keys == ([$active,$seen,$pending] | sort) and .[$active].state=="ACTIVE" and
    (.[$seen] | retired and (.seen | type)=="number" and .seen >= .retired) and
    (.[$pending] | retired and .seen==null)
  ' >/dev/null
}

pg_signing_observed() {
  local before=$1 pending=$2 earliest=$3 sql=$4 snapshot latest kids
  shift 4
  kids=$(jq -er 'keys | join(",")' <<< "$before") || return
  snapshot=$(pg_signing_snapshot "$sql" "$kids" "$@") || return
  latest=$(pg_signing_now "$sql" "$@") || return
  jq -e --argjson prior "$before" --arg pending "$pending" --argjson earliest "$earliest" --argjson latest "$latest" '
    .[$pending].seen as $seen |
    ($seen | type)=="number" and $seen >= $earliest and $seen <= $latest and
    (.[$pending].seen=null) == $prior
  ' <<< "$snapshot" >/dev/null
}

pg_signing_retire() {
  local pod=$1 kid=$2
  [[ $pod =~ ^[a-z0-9-]+$ && $kid =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  kn --request-timeout=75s exec "pod/$pod" -c kaname -- /run/kaname/tools/kaname-launch serve /usr/local/bin/kaname \
    signing-key retire "-kid=$kid" -decided-by=kaname-kind-k07 >/dev/null 2>&1
}

pg_signing_held_rotation() {
  local sql=$1 app=$2 pod_uid=$3
  shift 3
  test "$("$sql" "$@" "SELECT EXISTS (SELECT FROM pg_stat_activity a
    JOIN pg_stat_activity holder ON holder.pid=ANY(pg_blocking_pids(a.pid))
    WHERE a.datname=current_database() AND a.usename='kaname_runtime'
      AND a.application_name='kaname-review:$pod_uid' AND a.wait_event_type='Lock'
      AND a.query LIKE '%FROM kaname.token_signing_keys%WHERE state = ''ACTIVE''%FOR UPDATE%'
      AND holder.application_name='$app' AND holder.wait_event='PgSleep');")" = t
}

pg_signing_barrier_active() {
  local primary=$1 app=$2
  test "$(pg_admin "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
    AND usename='postgres' AND application_name='$app' AND wait_event='PgSleep');" "$primary")" = t
}

pg_signing_start_held() {
  local primary=$1 pod=$2 uid=$3 kid=$4 app=$5 response_hold_pid
  pg_response_hold_start "$primary" "$app" "SELECT kid FROM kaname.token_signing_keys WHERE kid='$kid' FOR UPDATE"
  signing_hold_pid=$response_hold_pid
  pg_wait 10 'the independent signing row lock' pg_signing_barrier_active "$primary" "$app" || return
  pg_signing_retire "$pod" "$kid" &
  signing_command_pid=$!
  pg_wait 25 'the product signing handover blocked on the current ACTIVE row' \
    pg_signing_held_rotation pg_ha_fixture_sql "$app" "$uid" "$primary"
}

pg_signing_clean_up() {
  if [[ -n $signing_hold_pid ]]; then
    pg_response_hold_release pg_ha_fixture_sql "$signing_hold_app" "$primary" 2>/dev/null ||
      kill "$signing_hold_pid" 2>/dev/null || true
  fi
  if [[ -n $signing_command_pid ]]; then kill "$signing_command_pid" 2>/dev/null || true; fi
}

pg_signing_check_rotation() {
  local sql=$1 old=$2 new=$3
  shift 3
  [[ $old != "$new" && $old =~ ^[a-zA-Z0-9._:-]{1,128}$ && $new =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  test "$("$sql" "$@" "SELECT count(*)=2 AND bool_and((kid='$old' AND state='RETIRED' AND removed_at IS NULL
    AND retired_at IS NOT NULL AND retirement_xid IS NOT NULL)
    OR (kid='$new' AND state='ACTIVE' AND activated_at IS NOT NULL AND retirement_seen_at IS NULL))
    FROM kaname.token_signing_keys WHERE kid IN ('$old','$new');")" = t
}

pg_signing_stage_external() {
  local run=$1 active seen="kind-k07-$1-seen" pending="kind-k07-$1-pending" snapshot
  active=$(pg_signing_active pg_admin) || return
  pg_signing_protection pg_admin || return
  pg_signing_seed_retired pg_admin "$seen" || return
  pg_signing_seed_retired pg_admin "$pending" || return
  pg_signing_probe observe pg_admin "$seen" t || return
  snapshot=$(pg_signing_snapshot pg_admin "$active,$seen,$pending") || return
  pg_signing_staged "$active" "$seen" "$pending" <<< "$snapshot" || return
  pg_signing_probe remove pg_admin "$seen" '' && pg_signing_probe remove pg_admin "$pending" '' || return
  printf '%s\n' "$snapshot" > "$work/pg-external-signing"
}

pg_signing_compare_external() {
  local sql=$1 snapshot kids
  shift
  IFS= read -r snapshot < "$work/pg-external-signing" || return
  kids=$(jq -er 'keys | join(",")' <<< "$snapshot") || return
  test "$(pg_signing_snapshot "$sql" "$kids" "$@")" = "$snapshot"
}

pg_signing_candidate() {
  local sql=$1 since=$2 kid
  shift 2
  [[ $since =~ ^[0-9]+([.][0-9]+)?$ ]] || return 1
  kid=$("$sql" "$@" "SELECT kid FROM kaname.token_signing_keys WHERE state='PUBLISHED'
    AND extract(epoch FROM created_at)>=$since;") || return
  [[ $kid =~ ^[a-zA-Z0-9._:-]{1,128}$ ]] || return 1
  printf '%s\n' "$kid"
}

pg_signing_unfinished() {
  local sql=$1 id=$2 previous=$3 current
  shift 3
  current=$(pg_signing_snapshot "$sql" "$id" "$@") || return
  jq -e --arg kid "$id" --argjson prior "$previous" '
    keys == [$kid] and ($prior | keys) == [$kid] and
    ($prior[$kid] | .state=="PUBLISHED" and .activated==null and .removed==null) and
    (.[$kid] | .activated==null and .removed==null and
      (.state=="PUBLISHED" or (.state=="RETIRED" and (.retired | type)=="number"))) and
    ((.[$kid] | {created,not_after,alg,public}) == ($prior[$kid] | {created,not_after,alg,public}))
  ' <<< "$current" >/dev/null
}

pg_signing_ha_stop_pod() {
  local now started target target_uid active pending="kind-k07-$run-pending" seen="kind-k07-$run-seen"
  local before unpublished unpublished_before recovered_active
  started=$SECONDS
  active=$(pg_signing_active pg_ha_fixture_sql "$primary") || return
  pg_signing_seed_retired pg_ha_fixture_sql "$seen" "$primary" || return
  pg_signing_seed_retired pg_ha_fixture_sql "$pending" "$primary" || return
  pg_signing_probe observe pg_ha_fixture_sql "$seen" t "$primary" || return
  before=$(pg_signing_snapshot pg_ha_fixture_sql "$active,$seen,$pending" "$primary") || return
  pg_signing_staged "$active" "$seen" "$pending" <<< "$before" || return
  IFS=$'\t' read -r target target_uid < <(jq -er '.items[0].metadata | [.name,.uid] | @tsv' <<< "$api")
  [[ $target =~ ^kaname-api-[a-z0-9-]+$ && $target_uid =~ ^[a-f0-9-]+$ ]] || return 1
  now=$(pg_signing_now pg_ha_fixture_sql "$primary") || return
  signing_hold_app="kaname-ci-signing-$run-pod"
  pg_signing_start_held "$primary" "$target" "$target_uid" "$active" "$signing_hold_app" || return
  unpublished=$(pg_signing_candidate pg_ha_fixture_sql "$now" "$primary") || return
  unpublished_before=$(pg_signing_snapshot pg_ha_fixture_sql "$unpublished" "$primary") || return
  test "$(kn get "pod/$target" -o 'jsonpath={.metadata.uid}')" = "$target_uid" || return
  kn --request-timeout=10s delete "pod/$target" --grace-period=1 --wait=false >/dev/null || return
  kn wait --for=delete "pod/$target" --timeout=45s >/dev/null || return
  if wait "$signing_command_pid"; then return 1; fi
  signing_command_pid=''
  pg_response_hold_release pg_ha_fixture_sql "$signing_hold_app" "$primary" || return
  wait "$signing_hold_pid" 2>/dev/null || true
  signing_hold_pid=''
  test "$(pg_signing_active pg_ha_fixture_sql "$primary")" = "$active" || return
  pg_signing_unfinished pg_ha_fixture_sql "$unpublished" "$unpublished_before" "$primary" || return
  api=$(pg_wait 75 'the signing observer on the replacement API pod' pg_ha_review_replacement "$uid" "$target_uid") || return
  pg_wait 75 'the previously unseen retirement to be observed after pod loss' \
    pg_signing_observed "$before" "$pending" "$now" pg_ha_fixture_sql "$primary" || return
  pg_signing_probe remove pg_ha_fixture_sql "$seen" '' "$primary" &&
    pg_signing_probe remove pg_ha_fixture_sql "$pending" '' "$primary" || return
  target=$(jq -er '.items[0].metadata.name' <<< "$api") || return
  pg_signing_retire "$target" "$active" || return
  recovered_active=$(pg_signing_active pg_ha_fixture_sql "$primary") || return
  pg_signing_check_rotation pg_ha_fixture_sql "$active" "$recovered_active" "$primary" || return
  # shellcheck disable=SC2034 # The HA caller checks this commit after primary loss.
  signing_pod_retired=$active
  stamp "K07 Kind cnpg-ha signing pod-stop revision=$revision transitions=1 unfinished=1 observed=1 early_removal_rows=0 duration_s=$((SECONDS-started))"
}

pg_signing_seed_client() {
  local sql=$1 run=$2
  [[ $run =~ ^[a-f0-9]{12}$ ]] || return 1
  "$sql" "INSERT INTO kaname.interactive_clients
    (id,name,client_id,redirect_uris,grant_types,token_endpoint_auth_method,audiences)
    VALUES ('ic-${run}00000','kind-k07-$run','kind-k07-$run',
      ARRAY['https://kaname.example.test/k07/callback'],ARRAY['authorization_code','refresh_token'],
      'none',ARRAY['https://kaname.example.test']);" >/dev/null
}

pg_signing_legacy_http() {
  pg_signing_http "$@" "$pg_legacy_name" "$legacy_dir" "$legacy_dir/pki" "$run" "$baseline" "$legacy_mailbox" pg_legacy_admin
}

pg_signing_mixed_http() (
  local previous=$1 current=$2 active=$3 identity directory email
  directory=$(mktemp -d "$work/k07-mixed.XXXXXXXX")
  trap 'rm -f -- "$directory/k07-issue.json"; rmdir "$directory"' EXIT
  identity=$(jq -ce '[.values[] | select(.key=="loginLaneEmail" or .key=="loginLanePassword") | {key,value}] |
    from_entries | select((.loginLaneEmail | type)=="string" and (.loginLanePassword | type)=="string")' "$work/edge-environment.json")
  email=$(jq -er '.loginLaneEmail' <<< "$identity")
  jq -ce '{password:.loginLanePassword}' <<< "$identity" > "$directory/k07-issue.json"
  pg_signing_seed_client pg_admin "$run"
  pg_signing_http previous "$previous" "$current" "$active" kaname "$directory" "$work/pki" "$run" "$email" '' pg_admin
  pg_signing_http compatible "$current" "$previous" "$active" kaname "$directory" "$work/pki" "$run" "$email" '' pg_admin
)

pg_signing_http() (
  local mode=$1 pod=$2 peer=$3 expected=$4 installation_name=$5 directory=$6 pki=$7
  local probe_run=$8 email=$9 mailbox=${10} sql=${11} login_port issuance_port=0 rest_port=0 jwks_port=0 earliest=0 latest
  # shellcheck disable=SC2034 # forward and cleanup_forwards use this array.
  local -a forwards=()
  trap cleanup_forwards EXIT
  forward "pod/$pod" 9100 || return
  login_port=$forward_port
  if [[ $mode != register ]]; then
    forward "pod/$pod" 9096 || return
    issuance_port=$forward_port
    forward "pod/$peer" 9098 || return
    rest_port=$forward_port
    forward "pod/$peer" 9097 || return
    jwks_port=$forward_port
    earliest=$(pg_signing_now "$sql") || return
  fi
  timeout 65s python3 -B - "$fixtures" "$directory" "$pki" "$installation_name" "$mode" "$email" "$probe_run" "$mailbox" \
    "$expected" "$earliest" "$login_port" "$issuance_port" "$rest_port" "$jwks_port" <<'PY' || return
import base64
import hashlib
import http.client
import json
import math
from pathlib import Path
import re
import runpy
import secrets
import ssl
import sys
from urllib.parse import parse_qs, urlencode

fixtures, root, pki, installation, mode, email, run, mailbox, expected, earliest, *ports = sys.argv[1:]
login_port, issuance, rest, jwks = map(int, ports)
root = Path(root)
cache = root / 'k07-issue.json'
runpy.run_path(str(Path(fixtures) / 'owner-session.py'))
import seed_login_lane as login_lane
edge = runpy.run_path(str(Path(fixtures) / 'binding-registrations.py'))

def require(condition):
    if not condition:
        raise ValueError('signing fixture did not meet the contract')

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def decode(part):
    return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))

def request(host, port, method, path, headers=None, fields=None):
    connection = edge['EdgeConnection'](host, port, '127.0.0.1', tls, 12)
    try:
        headers = {'Accept': 'application/json', **(headers or {})}
        if fields is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        connection.request(method, path, urlencode(fields) if fields is not None else None, headers)
        with connection.getresponse() as response:
            return response.status, response.headers, response.read(128 * 1024)
    finally:
        connection.close()

try:
    lane = login_lane.LaneHttp(f'https://localhost:{login_port}', Path(pki))
    if mode == 'register':
        password = 'A1!' + secrets.token_urlsafe(24)
        login_lane.register(lane, email, password)
        cache.write_text(json.dumps({'password': password}), encoding='utf-8')
        sys.exit(0)

    memory = json.loads(cache.read_text(encoding='utf-8'))
    session = login_lane.login(lane, email, memory['password'])
    require(session is not None)
    if mode == 'previous' and not session['verified']:
        require(bool(mailbox))
        letters = login_lane.Mailbox(mailbox).letters(email)
        code = login_lane.code_of(letters[-1]) if letters else None
        require(bool(code))
        login_lane.confirm(lane, session['bearer'], code)
        session = login_lane.login(lane, email, memory['password'])
    require(session is not None and session['verified'])

    host = 'kaname.example.test'
    tls = ssl.create_default_context(cafile=str(Path(pki) / 'ca.crt'))
    redirect = f'https://{host}/k07/callback'
    client = f'kind-k07-{run}'
    verifier, state = b64(secrets.token_bytes(32)), b64(secrets.token_bytes(32))
    query = urlencode({'response_type': 'code', 'client_id': client, 'redirect_uri': redirect,
                       'scope': 'openid', 'state': state, 'code_challenge_method': 'S256',
                       'code_challenge': b64(hashlib.sha256(verifier.encode()).digest())})
    status, headers, _ = request(host, issuance, 'GET', '/iam/v1/authorize?' + query,
                                 {'Cookie': f"kaname_session={session['bearer']}"})
    url, _, args = headers.get('Location', '').partition('?')
    fields = parse_qs(args, keep_blank_values=True, strict_parsing=True)
    require(status == 302 and url == redirect and '#' not in args and
            set(fields) == {'code', 'state', 'scope'} and fields['scope'] == ['openid'] and
            fields['state'] == [state] and len(fields['code']) == 1 and bool(fields['code'][0]))
    status, _, body = request(host, issuance, 'POST', '/iam/v1/token', fields={
        'grant_type': 'authorization_code', 'client_id': client, 'code': fields['code'][0],
        'code_verifier': verifier, 'redirect_uri': redirect,
    })
    require(status == 200)
    token = json.loads(body).get('access_token')
    header, payload, _ = token.split('.')
    kid, claims = decode(header).get('kid'), decode(payload)
    require(kid == expected and type(claims['iat']) is int and type(claims['exp']) is int and
            math.floor(float(earliest)) <= claims['iat'] < claims['exp'] and claims['exp'] - claims['iat'] <= 1800 and
            re.fullmatch(r'usr[0-9a-z]{17}', claims['sub']) is not None and claims['iss'] == f'https://{host}')
    status, _, body = request(f'{installation}-internal.kaname.svc.cluster.local', jwks,
                              'GET', '/.well-known/kaname/jwks.json')
    require(status == 200)
    keys = json.loads(body)['keys']
    by_kid = {key['kid']: key for key in keys}
    require(len(keys) == len(by_kid) and kid in by_kid)
    tokens = [token]
    if mode in ('current', 'compatible'):
        require((kid != memory['kid']) == (mode == 'current') and by_kid.get(memory['kid']) == memory['key'])
        tokens.append(memory['token'])
    for bearer in tokens:
        status, _, body = request(host, rest, 'GET', '/iam/v1/me', {'Authorization': f'Bearer {bearer}'})
        require(status == 200 and json.loads(body).get('userId') == claims['sub'])
    if mode == 'previous':
        memory.update(token=token, kid=kid, key=by_kid[kid])
    memory['iat'] = claims['iat']
    cache.write_text(json.dumps(memory), encoding='utf-8')
except (KeyError, OSError, TypeError, ValueError, http.client.HTTPException, login_lane.Finding, login_lane.Unmet):
    raise SystemExit(f'K07 {mode} OAuth issuance, JWKS or peer verification failed') from None
PY
  if [[ $mode != register ]]; then
    latest=$(pg_signing_now "$sql") || return
    jq -e --argjson latest "$latest" '.iat <= ($latest | floor)' "$directory/k07-issue.json" >/dev/null
  fi
)
