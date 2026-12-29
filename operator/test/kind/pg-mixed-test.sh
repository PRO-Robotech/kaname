#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
# product.sh owns the immutable installation profile. ACK phases are
# independent labels even when only one revision is serving requests.
readonly scenario=cnpg
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=operator/test/kind/pg-mixed.sh
source "$fixtures/pg-mixed.sh"

expect_failure() {
  if "$@" >/dev/null 2>&1; then
    printf 'Expected failure from %s\n' "$1" >&2
    exit 1
  fi
}

kn() {
  case "$2" in
    pod) printf '%s\n' "$pods" ;;
    endpointslices.discovery.k8s.io) printf '%s\n' "$endpoints" ;;
    kanameinstallation/kaname) printf '%s\n' "$installation" ;;
    deploy/kaname-api) printf '%s\n' "$deployment" ;;
    *) return 1 ;;
  esac
}
api_pods_for_current_revision() { printf '%s\n' "$current_pods"; }
pg_mixed_initializer_locks() { printf '%s\n' "$lock_rows"; }
pg_admin() { printf '%s\n' "${admin_result:-t}"; }
assert_api_pods() { return 0; }

ready_pair='{"items":[
  {"metadata":{"name":"previous"},"spec":{"containers":[{"name":"kaname","image":"kaname:previous"}]},
    "status":{"conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"current"},"spec":{"containers":[{"name":"kaname","image":"kaname:current"}]},
    "status":{"conditions":[{"type":"Ready","status":"True"}]}}
]}'
pods=$ready_pair
pg_mixed_ready_pair fixture kaname:previous kaname:current
expect_failure pg_mixed_ready_pair fixture kaname:previous kaname:previous
expect_failure pg_mixed_ready_pair fixture kaname:current kaname:unknown
pods=$(jq -c '.items[0].status.conditions[0].status="False"' <<< "$ready_pair")
expect_failure pg_mixed_ready_pair fixture kaname:previous kaname:current
pods=$(jq -c '.items[0].metadata.deletionTimestamp="2026-12-26T00:00:00Z"' <<< "$ready_pair")
expect_failure pg_mixed_ready_pair fixture kaname:previous kaname:current
expect_failure pg_mixed_image_retired fixture kaname:previous
pods=$(jq -c '.items |= .[1:]' <<< "$ready_pair")
pg_mixed_image_retired fixture kaname:previous

endpoints='{"items":[{"endpoints":[{"targetRef":{"name":"previous"},"conditions":{"ready":true}}]}]}'
pg_mixed_endpoint previous
expect_failure pg_mixed_endpoint current
endpoints=$(jq -c '.items[0].endpoints[0].conditions.terminating=true' <<< "$endpoints")
expect_failure pg_mixed_endpoint previous

initializer='{"items":[{"metadata":{"uid":"first"},"spec":{"containers":[{"name":"kaname","image":"kaname:current"}]},
  "status":{"podIP":"192.0.2.10","initContainerStatuses":[
  {"name":"db-check","state":{"terminated":{"exitCode":0}}},
  {"name":"initialize-db","state":{"running":{}}}
]}}]}'
waiting='[{"pid":101,"client":"192.0.2.10","user":"kaname_migrator","key":"INIT",
  "mode":"ExclusiveLock","granted":false,"advisory_wait":true}]'
first='{"uid":"first","client":"192.0.2.10","pid":101}'
current_pods=$initializer
lock_rows=$waiting
test "$(pg_mixed_initializer_phase fixture kaname:current first-init false)" = "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current first-auth false "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init true
expect_failure pg_mixed_initializer_phase fixture kaname:previous first-init false
lock_rows=$(jq -c '.[0].client="192.0.2.11"' <<< "$waiting")
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init false

legacy_auth=$(jq -c '.[0] as $waiter | .[0].granted=true |
  . + [$waiter | .pid=102 | .key="AUTH"]' <<< "$waiting")
lock_rows=$legacy_auth
test "$(pg_mixed_initializer_phase fixture kaname:current first-auth false "$first")" = "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init false
lock_rows=$(jq -c '.[1].client="192.0.2.11"' <<< "$legacy_auth")
expect_failure pg_mixed_initializer_phase fixture kaname:current first-auth false "$first"

managed_init=$(jq -c '. + [.[0] | .key="MIGR" | .granted=true]' <<< "$waiting")
lock_rows=$managed_init
test "$(pg_mixed_initializer_phase fixture kaname:current first-init true)" = "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current first-auth true "$first"
for mutation in '.[0].advisory_wait=false' '.[0].user="kaname_role_writer"' '.[1].pid=102'; do
  lock_rows=$(jq -c "$mutation" <<< "$managed_init")
  expect_failure pg_mixed_initializer_phase fixture kaname:current first-init true
done

managed_auth=$(jq -c '.[0] as $waiter | .[0] |= (.mode="ShareLock" | .granted=true) |
  . + [$waiter | .key="AUTH"]' <<< "$managed_init")
lock_rows=$managed_auth
test "$(pg_mixed_initializer_phase fixture kaname:current first-auth true "$first")" = "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init true
for mutation in '.[0].mode="ExclusiveLock"' '.[1].pid=102' '.[2].pid=102' '.[2].granted=true' \
  '.[].pid=102'; do
  lock_rows=$(jq -c "$mutation" <<< "$managed_auth")
  expect_failure pg_mixed_initializer_phase fixture kaname:current first-auth true "$first"
done

current_pods=$(jq -c '.items |= [
  (.[0] | .status.initContainerStatuses[1].state={terminated:{exitCode:0}}),
  (.[0] | .metadata.uid="second" | .status.podIP="192.0.2.11")
]' <<< "$initializer")
legacy_next=$(jq -c '.[0] |= (.pid=103 | .client="192.0.2.11")' <<< "$waiting")
second='{"uid":"second","client":"192.0.2.11","pid":103}'
lock_rows=$legacy_next
test "$(pg_mixed_initializer_phase fixture kaname:current second-init false "$first")" = "$second"
expect_failure pg_mixed_initializer_phase fixture kaname:current second-init true "$first"
managed_next=$(jq -c '.[0].key="MIGR"' <<< "$legacy_next")
lock_rows=$managed_next
test "$(pg_mixed_initializer_phase fixture kaname:current second-init true "$first")" = "$second"
expect_failure pg_mixed_initializer_phase fixture kaname:current second-init false "$first"
expect_failure pg_mixed_initializer_phase fixture kaname:current second-init true "$second"
for mutation in '.[0].pid=101' '.[0].granted=true' '.[0].advisory_wait=false' \
  '. + [.[0] | .key="INIT" | .granted=true]'; do
  lock_rows=$(jq -c "$mutation" <<< "$managed_next")
  expect_failure pg_mixed_initializer_phase fixture kaname:current second-init true "$first"
done

db_checked=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.message=
  ({user:"kaname_runtime",hasSchema:true} | tojson)' <<< "$initializer")
pg_mixed_assert_pods kaname:current 1 "$db_checked" image-id revision
expect_failure pg_mixed_assert_pods kaname:current 1 "$initializer" image-id revision
wrong_role=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.message=
  ({user:"kaname_migrator",hasSchema:true} | tojson)' <<< "$initializer")
expect_failure pg_mixed_assert_pods kaname:current 1 "$wrong_role" image-id revision
lock_rows=$waiting
current_pods=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.exitCode=1' <<< "$initializer")
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init false
current_pods=$(jq -c '.items[0].metadata.deletionTimestamp="2026-12-26T00:00:00Z"' <<< "$initializer")
expect_failure pg_mixed_initializer_phase fixture kaname:current first-init false

generation=12345678-1234-1234-1234-123456789abc
installation='{"status":{"deliveryReceipt":"saved","conditions":[
  {"type":"DeliveryReady","status":"True","reason":"LeasedDelivery"}]}}'
deployment=$(jq -nc --arg generation "$generation" '
  {spec:{template:{spec:{containers:[{name:"kaname"}],initContainers:[
    {name:"db-check"}, {name:"initialize-db",env:[
      {name:"KANAME_DELIVERY_GENERATION",value:$generation},
      {name:"KANAME_DELIVERY_DATABASE",value:("a" * 64)}]}]}}}}')
pg_mixed_delivery_leased "$generation" true
expect_failure pg_mixed_delivery_leased "$generation" false
installation=$(jq -c --arg generation "$generation" '.status.deliveryGeneration=$generation' <<< "$installation")
expect_failure pg_mixed_delivery_leased "$generation" true
installation=$(jq -c 'del(.status.deliveryGeneration, .status.deliveryReceipt)' <<< "$installation")
expect_failure pg_mixed_delivery_leased "$generation" false
deployment=$(jq -c 'del(.spec.template.spec.initContainers[1].env)' <<< "$deployment")
pg_mixed_delivery_leased "$generation" false

(
  active='{"rowVersion":"291","samePrimary":true,"protocol":{
    "singleton":true,"generation":"12345678-1234-1234-1234-123456789abc","leased":true,"pending":false,
    "response_review_pending":false,"operation_instance":"12345678-1234-1234-1234-123456789abd",
    "operation_timeline":"00000001","operation_epoch":"12345678-1234-1234-1234-123456789abe",
    "operation_approved_epoch":"12345678-1234-1234-1234-123456789abe","operation_seal":null,
    "operation_attachment":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
  cr='{"kind":"KanameInstallation","metadata":{"name":"kaname"},"status":{}}'
  deploy='{"kind":"Deployment","metadata":{"name":"kaname-api"},"spec":{"template":{"spec":{
    "initContainers":[{"name":"initialize-db"}],"containers":[{"name":"kaname",
    "env":[{"name":"KANAME_DELIVERY_POD_UID"}]}]}}}}'
  fixture_protocol=$active
  installation=$cr deployment=$deploy
  pg_admin() {
    [[ $1 == 'SELECT jsonb_build_object('*'p.xmin::text'*'FROM ONLY kaname.delivery_protocol p WHERE p.singleton;' ]] || return 1
    printf '%s\n' "$fixture_protocol"
  }
  kn() {
    [[ $* == 'get kanameinstallation/kaname deploy/kaname-api -o json' ]] || return 1
    jq -cn --argjson cr "$installation" --argjson deploy "$deployment" '{items:[$cr,$deploy]}'
  }

  snapshot=$(pg_mixed_active_delivery)
  test "$snapshot" = "$(jq -cS . <<< "$active")"
  pg_mixed_active_delivery "$snapshot"
  for mutation in '.protocol.leased=false' '.protocol.pending=true' '.protocol.response_review_pending=true' \
    '.protocol.operation_approved_epoch=null' '.protocol.operation_seal="seal"' \
    '.protocol.operation_attachment=null' '.samePrimary=false' 'del(.rowVersion)'; do
    fixture_protocol=$(jq -c "$mutation" <<< "$active")
    expect_failure pg_mixed_active_delivery
  done
  for mutation in '.rowVersion="292"' '.protocol.generation="12345678-1234-1234-1234-123456789ab0"' \
    '.protocol.operation_epoch="12345678-1234-1234-1234-123456789ab0" |
     .protocol.operation_approved_epoch=.protocol.operation_epoch'; do
    fixture_protocol=$(jq -c "$mutation" <<< "$active")
    pg_mixed_active_delivery >/dev/null
    expect_failure pg_mixed_active_delivery "$snapshot"
  done
  fixture_protocol=$active
  for mutation in '.metadata.annotations["install.kaname.cloud/previous-processes-isolated"]="approved"' \
    '.status.deliveryGeneration="new"' '.status.deliveryDatabase="new"' '.status.deliveryReceipt="consumed"' \
    '.status.deliveryHandoff={}' '.status.deliveryActivation={}' '.status.previousProcessesChallenge="new"'; do
    installation=$(jq -c "$mutation" <<< "$cr")
    expect_failure pg_mixed_active_delivery "$snapshot"
  done
  installation=$cr
  for mutation in '.spec.template.metadata.annotations["install.kaname.cloud/delivery-base-revision"]="handoff"' \
    '.spec.template.spec.volumes=[{name:"delivery-api"}]' \
    '.spec.template.spec.initContainers[0].env=[{name:"KANAME_DELIVERY_BINDING"}]' \
    '.spec.template.spec.containers[0].env += [{name:"KANAME_DELIVERY_GENERATION"}]'; do
    deployment=$(jq -c "$mutation" <<< "$deploy")
    expect_failure pg_mixed_active_delivery "$snapshot"
  done
)

pg_mixed_review_pair 11111111-1111-1111-1111-111111111111 22222222-2222-2222-2222-222222222222
expect_failure pg_mixed_review_pair "$generation" "$generation"
admin_result=f
expect_failure pg_mixed_review_pair 11111111-1111-1111-1111-111111111111 22222222-2222-2222-2222-222222222222

(
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  printf '%s\n' '{"values":[{"key":"loginLaneEmail","value":"kind-0123456789abcdef@kaname.example.test"}]}' > "$work/edge-environment.json"
  run=0123456789ab
  first=acc00000000000000001
  second=acc00000000000000002
  durable='{"previous":{"keys":["user","acc00000000000000001","project-one","binding-one","home"],"generation":"102"},
    "current":{"keys":["user","acc00000000000000002","project-two","binding-two","home"],"generation":"103"}}'
  endpoints='{"items":[{"endpoints":[{"targetRef":{"name":"previous"},"conditions":{"ready":true}},
    {"targetRef":{"name":"current"},"conditions":{"ready":true}}]}]}'
  schema=20261228044323
  schema_result='100:100:'
  account_result=$durable
  next_native=true
  target_catalog=true
  pg_invitation_target_project_catalog() { [[ $* == '20261229001342 pg_admin' && $target_catalog == true ]]; }
  pg_admin() {
    case "$1" in
      *'version_id=20261228044317'*'count(*)=213 AND max(version_id)=20261229001342'*'version_id=20261228044320'*'version_id=20261228044323'*'bool_or(version_id=20261228044338)'*'publication_v2'*'publication_v3'*'publication_v4'*'publication_v5'*)
        printf '%s\n' "$schema_result" ;;
      *'version_id=20261228044317'*'count(*)=212 AND max(version_id)=20261228044338'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*'publication_v5'*)
        printf '%s\n' "$schema_result" ;;
      *'publication_v5'*) return 1 ;;
      *'version_id=20261228044317'*'count(*)=207 AND max(version_id)=20261228044323'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*|\
      *'version_id=20261228044317'*'count(*)=208 AND max(version_id)=20261228044326'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*|\
      *'version_id=20261228044317'*'count(*)=209 AND max(version_id)=20261228044329'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*|\
      *'version_id=20261228044317'*'count(*)=210 AND max(version_id)=20261228044332'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*|\
      *'version_id=20261228044317'*'count(*)=211 AND max(version_id)=20261228044335'*'version_id=20261228044320'*'version_id=20261228044323'*'publication_v2'*'publication_v3'*'publication_v4'*)
        printf '%s\n' "$schema_result" ;;
      *"a.name=f.name"*"u.email='kind-0123456789abcdef@kaname.example.test'"*"b.role_id='rol72122ce96bfec66e2'"*'HAVING count(*)=2'*)
        printf '%s\n' "$account_result" ;;
      *) return 1 ;;
    esac
  }
  pg_recovery_account_create_rpc() {
    [[ $2 == "$work/pki" && $3 == 0123456789ab ]] || return 1
    case "$1:$4" in
      previous:source) printf '%s\n' "$first" ;;
      current:restored) printf '%s\n' "$second" ;;
      *) return 1 ;;
    esac
  }
  pg_recovery_account_create_evidence() {
    local lane native=true
    [[ $2 == '100:100:' && $3 == pg_admin ]] || return 1
    case "$1" in
      "$first") lane=previous ;;
      "$second") lane=current; native=$next_native ;;
      *) return 1 ;;
    esac
    jq -c --arg lane "$lane" --argjson native "$native" '
      .[$lane] | {delta:{keys,event_xid:.generation},native:$native,inInterval:true,createdTogether:true}
    ' <<< "$durable"
  }
  receipt=$(pg_mixed_account_create_pair previous current "$run" "$schema")
  pg_mixed_account_create_preserved "$receipt"
  expect_failure pg_mixed_account_create_pair previous previous "$run" "$schema"
  expect_failure pg_mixed_account_create_pair current previous "$run" "$schema"
  expect_failure pg_mixed_account_create_boundary 20261228044320
  for supported in 20261228044326 20261228044329 20261228044332 20261228044335 20261228044338 20261229001342; do
    test "$(pg_mixed_account_create_boundary "$supported")" = "$schema_result"
  done
  expect_failure pg_mixed_account_create_boundary 20261228044336
  target_catalog=false expect_failure pg_mixed_account_create_boundary 20261229001342
  schema_result=''
  expect_failure pg_mixed_account_create_pair previous current "$run" "$schema"
  schema_result='100:100:'
  next_native=false
  expect_failure pg_mixed_account_create_pair previous current "$run" "$schema"
  next_native=true
  account_result=$(jq -c 'del(.previous)' <<< "$durable")
  expect_failure pg_mixed_account_create_preserved "$receipt"
  account_result=$(jq -c '.previous.generation="104"' <<< "$durable")
  expect_failure pg_mixed_account_create_preserved "$receipt"
  expect_failure pg_mixed_account_create_pair previous current "$run" "$schema"
  account_result=$(jq -c '.current.keys[3]="other-binding"' <<< "$durable")
  expect_failure pg_mixed_account_create_preserved "$receipt"
)

# Exercise the artifact verifier with the real embedded migration manifest.
# A manifest with the same filenames and maximum still fails on changed bytes.
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export RUNNER_TEMP=$temp
export GITHUB_SHA
GITHUB_SHA=$(git rev-parse HEAD)
export TEST_PREVIOUS_SHA=1212121212121212121212121212121212121212
export TEST_IMAGE_ID=sha256:8181818181818181818181818181818181818181818181818181818181818181
export TEST_DOCKER_LOAD="$temp/loaded"
artifact="$temp/kaname-previous-product"
mkdir "$artifact"
bash "$fixtures/previous-image.sh" manifest . "$GITHUB_SHA" > "$artifact/migrations.txt"
cp "$artifact/migrations.txt" "$artifact/previous-migrations.txt"
: > "$artifact/image.tar.gz"
if [[ $GITHUB_SHA == "$TEST_PREVIOUS_SHA" ]]; then
  TEST_PREVIOUS_SHA=1313131313131313131313131313131313131313
fi
printf '%s\n' "$GITHUB_SHA" "$TEST_PREVIOUS_SHA" "$TEST_IMAGE_ID" > "$artifact/pair.txt"
# Run the complete compatible-image step with an isolated build and Go stream.
# Use the real checkout for the SQL manifest, and a distinct prior Go tree.
(
  export KANAME_PREVIOUS_PRODUCT_SHA=$TEST_PREVIOUS_SHA
  export RUNNER_TEMP="$temp/reader"
  export test_reader_schema=212
  export test_reader_fixtures=$fixtures
  export test_reader_manifest="$artifact/migrations.txt"
  mkdir -p "$RUNNER_TEMP"
  git() {
    case "$*" in
      'rev-parse HEAD') printf '%s\n' "$GITHUB_SHA" ;;
      '-C .kind-previous-product rev-parse HEAD') printf '%s\n' "$KANAME_PREVIOUS_PRODUCT_SHA" ;;
      '-C .kind-previous-product status --porcelain') return 0 ;;
      "-C .kind-previous-product ls-tree $KANAME_PREVIOUS_PRODUCT_SHA:internal/migrations"|\
      "-C . ls-tree $GITHUB_SHA:internal/migrations")
        case "$test_reader_schema" in
          211) head -n 211 "$test_reader_manifest" ;;
          212) head -n 212 "$test_reader_manifest" ;;
          213)
            head -n 212 "$test_reader_manifest"
            printf '100644 blob e8e3503c5fe428708f589242ece58962325306fb\t20261229001342_binding_target_project.sql\n' ;;
          *) return 1 ;;
        esac ;;
      "-C .kind-previous-product ls-tree -r $KANAME_PREVIOUS_PRODUCT_SHA -- cmd/kaname internal")
        printf '100644 blob %s\tcmd/kaname/previous.go\n' "$KANAME_PREVIOUS_PRODUCT_SHA" ;;
      *) command git "$@" ;;
    esac
  }
  go() {
    local pattern='BindingDeltaCapabilityBudget|BindingInviteConfirmationMigrationErrors'
    [[ $# -ge 10 && $1 == -C && $2 == .kind-previous-product && $3 == test &&
       $4 == -mod=readonly && $5 == -count=1 && $6 == -timeout=6m && $7 == -json &&
       $KANAME_REQUIRE_INTEGRATION == 1 && $GOWORK == off ]] || return 72
    shift 7
    if [[ $test_reader_schema == 212 ]]; then
      [[ $# == 5 && $1 == -overlay && -f $2 && $KANAME_C08_PROJECT_FIXTURES == "$test_reader_fixtures" ]] || return 72
      jq -e --arg target "$PWD/.kind-previous-product/internal/repo/kaname/pg/binding_project_v3_kind_ack_overlay_test.go" \
        --arg source "$test_reader_fixtures/testdata/pg-project-v3-kind-ack_test.go" \
        '. == {Replace:{($target):$source}}' "$2" >/dev/null || return 72
      [[ -r $test_reader_fixtures/testdata/pg-project-v3-kind-ack_test.go ]] || return 72
      shift 2
      pattern+='|BindingProjectV3KindAck'
    else
      [[ -z $KANAME_C08_PROJECT_FIXTURES ]] || return 72
      if [[ $test_reader_schema == 213 ]]; then
        pattern+='|BindingProjectionCaptureAndReplay|BindingTargetProjectFullClaim'
      fi
    fi
    [[ $# == 3 && $1 == -run && $2 == "^Test($pattern)$" && $3 == ./internal/repo/kaname/pg ]] || return 72
    printf '%s' "$test_reader_stream"
    return "$test_go_exit"
  }
  docker() {
    case "$1 $2" in
      'build --platform') printf 'built\n' >> "$RUNNER_TEMP/builds" ;;
      'image inspect') printf '%s\n' "$TEST_IMAGE_ID" ;;
      'image save') printf 'image\n' ;;
      *) return 73 ;;
    esac
  }
  export -f go git docker
  reader_result=$(printf '%s\n' TestBindingDeltaCapabilityBudget{,/project{,/exact,/one_row_short},/account{,/exact,/one_row_short}} \
    TestBindingInviteConfirmationMigrationErrors{,/missing-internal-function,/execute-revoked} \
    TestBindingProjectV3KindAck{,/selector,/p8} '' |
    jq -Rc '{Package:"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg",Action:"pass"} + if length>0 then {Test:.} else {} end')
  check_reader() {
    local want=$1 reason=$2 status=0
    export test_reader_stream=$3 test_go_exit=${4:-0}
    : > "$RUNNER_TEMP/builds"
    bash "$fixtures/previous-image.sh" build > "$RUNNER_TEMP/log" 2>&1 || status=$?
    if [[ $status != "$want" || $(<"$RUNNER_TEMP/log") != "C08 previous reader exit=$test_go_exit result=$reason" ]]; then
      printf 'C08 reader control failed schema=%s expected=%s exit=%d expected_exit=%d\n' \
        "$test_reader_schema" "$reason" "$status" "$want" >&2
      exit 1
    fi
    if [[ $want == 0 ]]; then
      [[ $(<"$RUNNER_TEMP/builds") == built ]]
    else
      [[ ! -s $RUNNER_TEMP/builds ]]
    fi
    ! compgen -G "$RUNNER_TEMP/kaname-previous-reader.*" >/dev/null
  }
  check_reader 0 pass "$reader_result"
  check_reader 1 empty ''
  check_reader 1 missing/TestBindingDeltaCapabilityBudget "$(tail -n +2 <<< "$reader_result")"
  check_reader 1 missing/TestBindingInviteConfirmationMigrationErrors/execute-revoked "$(sed '/execute-revoked/d' <<< "$reader_result")"
  check_reader 1 skip/TestBindingDeltaCapabilityBudget "$(sed '1s/"pass"/"skip"/' <<< "$reader_result")"
  check_reader 1 fail/TestBindingDeltaCapabilityBudget "$(sed '1s/"pass"/"fail"/' <<< "$reader_result")" 1
  check_reader 1 extra "$reader_result"$'\n'"$reader_result"
  check_reader 1 package "${reader_result/kaname\/pg/kaname\/other}"
  check_reader 1 package_result "$(sed '$d' <<< "$reader_result")"
  check_reader 1 pass "$reader_result" 17
  check_reader 1 missing/TestBindingProjectV3KindAck/selector "$(sed '/KindAck\/selector/d' <<< "$reader_result")"
  check_reader 1 missing/TestBindingProjectV3KindAck/p8 "$(sed '/KindAck\/p8/d' <<< "$reader_result")"
  check_reader 1 skip/TestBindingProjectV3KindAck/p8 "$(sed '/KindAck\/p8/s/"pass"/"skip"/' <<< "$reader_result")"
  test_reader_schema=211
  check_reader 0 pass "$(sed '/TestBindingProjectV3KindAck/d' <<< "$reader_result")"
  check_reader 1 extra "$reader_result"
  test_reader_schema=213
  previous_v5=$(printf '%s\n' \
    TestBindingDeltaCapabilityBudget/empty-account{,/exact,/one_row_short,/one_read_short} \
    TestBindingDeltaCapabilityBudget/{project,account}/one_read_short \
    TestBindingProjectionCaptureAndReplay{,/previous,/narrow_project,/attested_project,/account,/inconsistent_attestation} \
    TestBindingTargetProjectFullClaim{,/first,/steady} |
    jq -Rc '{Package:"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg",Action:"pass",Test:.}')
  previous_v5="$(sed '/TestBindingProjectV3KindAck/d' <<< "$reader_result")"$'\n'"$previous_v5"
  check_reader 0 pass "$previous_v5"
  for budget in empty-account empty-account/{exact,one_row_short,one_read_short} {project,account}/one_read_short; do
    name="TestBindingDeltaCapabilityBudget/$budget"
    check_reader 1 "missing/$name" "$(jq -c --arg name "$name" 'select(.Test!=$name)' <<< "$previous_v5")"
  done
  check_reader 1 extra "$previous_v5"$'\n'"$(grep -F 'empty-account/exact' <<< "$previous_v5")"
  check_reader 1 skip/TestBindingDeltaCapabilityBudget/empty-account/one_read_short \
    "$(sed '/empty-account\/one_read_short/s/"pass"/"skip"/' <<< "$previous_v5")"
  check_reader 1 missing/TestBindingTargetProjectFullClaim/steady "$(sed '/FullClaim\/steady/d' <<< "$previous_v5")"
  check_reader 1 skip/TestBindingProjectionCaptureAndReplay/attested_project \
    "$(sed '/Replay\/attested_project/s/"pass"/"skip"/' <<< "$previous_v5")"
)

docker() {
  if [[ $* == "image load --input $RUNNER_TEMP/kaname-previous-product/image.tar.gz" ]]; then
    touch "$TEST_DOCKER_LOAD"
  elif [[ $* == *'{{.Id}}'* && ${!#} == "kaname:$TEST_PREVIOUS_SHA" ]]; then
    printf '%s\n' "$TEST_IMAGE_ID"
  elif [[ $* == *'org.opencontainers.image.revision'* && ${!#} == "kaname:$TEST_PREVIOUS_SHA" ]]; then
    printf '%s\n' "$TEST_PREVIOUS_SHA"
  else
    return 1
  fi
}
export -f docker
bash "$fixtures/previous-image.sh" load
test -f "$TEST_DOCKER_LOAD"
rm -- "$TEST_DOCKER_LOAD"
sed -E '1s/[a-f0-9]{40}/6262626262626262626262626262626262626262/' \
  "$artifact/migrations.txt" > "$artifact/previous-migrations.txt"
expect_failure bash "$fixtures/previous-image.sh" load
test ! -e "$TEST_DOCKER_LOAD"
printf 'Mixed-version readiness, initialization, Account.Create and migration provenance controls passed\n'

(
  # Each receipt is attributed to a specific image's ready worker. No
  # success is possible with only one revision or an unrelated receipt.
  mixed='{"previous":"v2","current":"v3"}'
  addresses='["aa-0123456789ab-queue@kaname.example.test","aa-0123456789ab-expiry@kaname.example.test",
    "aa-0123456789ac-queue@kaname.example.test","aa-0123456789ac-expiry@kaname.example.test"]'
  restored='["aa-0123456789ab-queue@kaname.example.test"]'
  current='{"worker":"current","verifier":"v3","source":"selector","status":"converged"}'
  previous='{"worker":"previous","verifier":"v2","source":"selector","status":"converged"}'
  accepted="[$current,$previous,$current,$previous]"
  single_request='{"a":{"generation":"1","pass_id":null,"ordinal":1}}'
  mixed_request='{"d":{"generation":"1","pass_id":null,"ordinal":1},"b":{"generation":"2","pass_id":null,"ordinal":2},
    "c":{"generation":"3","pass_id":"12345678-1234-1234-1234-123456789abc","ordinal":3},
    "a":{"generation":"4","pass_id":null,"ordinal":4}}'
  requests=$mixed_request
  census_xmin=100
  ack_xmin=100
  project_ack_response() {
    jq -c 'if type=="array" then to_entries | map(
      {ordinal:(.key+1),generation:(.key+1|tostring)} + .value) else . end' <<< "$1"
  }
  pg_admin() {
    case "$1" in
      *'INSERT INTO kaname.binding_reconcile_work'*'RETURNING binding_id,requested,pass_id'*'aa-0123456789ab-queue@kaname.example.test'*)
        printf '%s\n' "$requests" ;;
      *'c.xmin=o.xmin'*'project_verifier'*'p.xmin=c.xmin'*'p.result=c.outcome'*)
        if [[ $census_xmin == "$ack_xmin" ]]; then
          project_ack_response "$report"
        else
          project_ack_response "${report/converged/invalid_origin}"
        fi ;;
      *) return 1 ;;
    esac
  }
  pg_restore_sql() {
    [[ $1 == restored ]] || return 1
    pg_admin "$2"
  }
  sleep() { :; }
  report=$accepted
  pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  for report in '"invalid"' '[]' "${accepted//selector/p8}" "${accepted/selector/unknown}" "[$current]" "[$current,$current,$current,$current]" \
    "${accepted/previous/other}" "${accepted/v2/v3}" "${accepted/v3/v2}" "${accepted/v3/null}"; do
    expect_failure pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  done
  report=$accepted
  expect_failure pg_project_readers pg_admin '' "$mixed" "${addresses/0123456789ac/0123456789ab}" mixed
  expect_failure pg_project_readers pg_admin '' "$mixed" "${addresses/queue/unexpected}" mixed
  expect_failure pg_project_readers pg_admin '' '{"previous":"v3","current":"v3"}' "$addresses" mixed
  requests=$single_request
  expect_failure pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  report="[$current]"
  pg_project_readers pg_restore_sql restored '{"current":"v3"}' "$restored" restore_c07
  report="[$previous]"
  expect_failure pg_project_readers pg_restore_sql restored '{"current":"v3"}' "$restored" restore_c07

  # The same manifest does not establish which verifier either process chose.
  # Preserve the earlier v2/v3 controls above and prove the new pair exactly.
  mixed='{"previous":"v3","current":"v4"}'
  v3_previous='{"worker":"previous","verifier":"v3","source":"selector","status":"converged"}'
  v4_current='{"worker":"current","verifier":"v4","source":"selector","status":"converged"}'
  accepted_v34="[$v4_current,$v3_previous,$v4_current,$v3_previous]"
  requests=$mixed_request
  report=$accepted_v34
  pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  p8_current=${v4_current/selector/p8}
  report="[$p8_current,$v3_previous,$v4_current,$v3_previous]"
  result=$(pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2>&1)
  tickets_logged=$(sed -nE 's/^Project ACK ticket (.*) elapsed_ns=[0-9]+$/\1/p' <<< "$result")
  test "$tickets_logged" = 'scenario=mixed group=1 ordinal=1 generation=1 source=p8 verifier=v4 result=converged
scenario=mixed group=1 ordinal=2 generation=2 source=selector verifier=v3 result=converged
scenario=mixed group=1 ordinal=3 generation=3 source=selector verifier=v4 result=converged
scenario=mixed group=1 ordinal=4 generation=4 source=selector verifier=v3 result=converged'
  census_xmin=101
  expect_failure pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  census_xmin=$ack_xmin
  pending='{"worker":null,"verifier":null,"source":"unresolved","status":"pending"}'
  report="[${p8_current/converged/invalid_receipt},$v3_previous,${v4_current/current/private-worker},$pending]"
  if result=$(pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2>&1); then exit 1; fi
  [[ $result != *private-worker* && $result != *kaname.example.test* && $result != *12345678-1234* ]]
  [[ $result == *'ordinal=1 generation=1 source=p8 verifier=v4 result=invalid_receipt'* ]]
  [[ $result == *'ordinal=2 generation=2 source=selector verifier=v3 result=converged'* ]]
  [[ $result == *'ordinal=3 generation=3 source=selector verifier=v4 result=unexpected_worker'* ]]
  [[ $result == *'ordinal=4 generation=4 source=unresolved verifier=unresolved result=pending'* ]]
  [[ $result == *'scenario=mixed result=invalid_receipts' ]]
  for mutation in '.[3].ordinal=3' '.[3].generation="5"'; do
    report=$(project_ack_response "$accepted_v34" | jq -c "$mutation")
    if result=$(pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2>&1); then exit 1; fi
    [[ $result == *'ordinal=4 generation=4 source=unresolved verifier=unresolved result=invalid_response'* ]]
  done
  for report in "$accepted" "${accepted_v34/v4/v3}" "${accepted_v34/v3/v4}" "${accepted_v34/v4/v5}" \
    "${accepted_v34/previous/retired}" "${accepted_v34//selector/p8}"; do
    expect_failure pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
  done
  report=$accepted_v34
  expect_failure pg_project_readers pg_admin '' '{"previous":"v2","current":"v4"}' "$addresses" mixed
  expect_failure pg_project_readers pg_admin '' '{"previous":"v4","current":"v3"}' "$addresses" mixed
  expect_failure pg_project_readers pg_admin '' '{"previous":"v4","current":"v4"}' "$addresses" mixed

  requests=$single_request
  report="[$v4_current]"
  pg_project_readers pg_restore_sql restored '{"current":"v4"}' "$restored" restore_c07
  expect_failure pg_project_readers pg_restore_sql restored '{"current":"v3"}' "$restored" restore_c07
  for report in "[$current]" "[$v3_previous]" "[${v4_current/selector/p8}]"; do
    expect_failure pg_project_readers pg_restore_sql restored '{"current":"v4"}' "$restored" restore_c07
  done
  report="[$v4_current]"
  for requests in '{"a":{"generation":"1","ordinal":1}}' '{"a":{"generation":"1","pass_id":"unknown","ordinal":1}}' \
    '{"a":{"generation":"0","pass_id":null,"ordinal":1}}' '{"a":{"generation":"1","pass_id":null,"ordinal":2}}'; do
    expect_failure pg_project_readers pg_restore_sql restored '{"current":"v4"}' "$restored" restore_c07
  done
  requests=$single_request
  v5_current=${v4_current/v4/v5}
  (
    mixed_v35='{"previous":"v3","current":"v5"}'
    accepted_v35="[$v5_current,$v3_previous,$v5_current,$v3_previous]"
    requests=$mixed_request
    report=$accepted_v35
    pg_project_readers pg_admin '' "$mixed_v35" "$addresses" mixed
    expect_failure pg_project_readers pg_admin '' "$mixed" "$addresses" mixed
    expect_failure pg_project_readers pg_admin '' '{"previous":"v4","current":"v5"}' "$addresses" mixed
    expect_failure pg_project_readers pg_admin '' '{"previous":"v2","current":"v5"}' "$addresses" mixed
    swapped="[${v5_current/current/previous},${v3_previous/previous/current},$v5_current,$v3_previous]"
    for report in "$accepted_v34" "$swapped" "${accepted_v35/v3/v5}" "${accepted_v35//selector/p8}"; do
      expect_failure pg_project_readers pg_admin '' "$mixed_v35" "$addresses" mixed
    done

    mixed_v55='{"previous":"v5","current":"v5"}'
    v5_previous=${v3_previous/v3/v5}
    report="[$v5_current,$v5_previous,$v5_current,$v5_previous]"
    pg_project_readers pg_admin '' "$mixed_v55" "$addresses" mixed_213
    expect_failure pg_project_readers pg_admin '' "$mixed_v55" "$addresses" mixed
    expect_failure pg_project_readers pg_admin '' "$mixed_v35" "$addresses" mixed_213
    report="[$v5_current,$v5_current,$v5_current,$v5_current]"
    expect_failure pg_project_readers pg_admin '' "$mixed_v55" "$addresses" mixed_213

    requests=$single_request
    report="[$v5_current]"
    for restore_phase in restore_c07 restore_i06; do
      pg_project_readers pg_restore_sql restored '{"current":"v5"}' "$restored" "$restore_phase"
      expect_failure pg_project_readers pg_restore_sql restored '{"current":"v4"}' "$restored" "$restore_phase"
    done
    report="[$v4_current]"
    expect_failure pg_project_readers pg_restore_sql restored '{"current":"v5"}' "$restored" restore_i06
    report="[${v5_current/selector/p8}]"
    expect_failure pg_project_readers pg_restore_sql restored '{"current":"v5"}' "$restored" restore_i06
  )

  (
    # Exercise the deadline without sleeping. Both responses are valid and
    # only their measured time changes between the positive and late cases.
    clock=$(mktemp -d)
    trap 'rm -rf -- "$clock"' EXIT
    pg_project_clock_ns() {
      cat "$clock/now"
      if [[ -f $clock/after_read ]]; then mv -- "$clock/after_read" "$clock/now"; fi
    }
    pg_admin() {
      case "$1" in
        *'INSERT INTO kaname.binding_reconcile_work'*)
          printf '%s\n' "$submit_at" > "$clock/now"
          rm -f -- "$clock/ack"
          printf '%s\n' "$requests" ;;
        *'c.xmin=o.xmin'*)
          if [[ -n $first_report && ! -e $clock/ack ]]; then
            touch "$clock/ack"
            printf '%s\n' "$first_ack_at" > "$clock/now"
            project_ack_response "$first_report"
          else
            touch "$clock/ack"
            printf '%s\n' "$ack_at" > "$clock/now"
            if [[ -n $confirm_at ]]; then printf '%s\n' "$confirm_at" > "$clock/after_read"; fi
            [[ $report != receipt_error ]] || return 1
            project_ack_response "$report"
          fi ;;
        *) return 1 ;;
      esac
    }
    first_report=''
    confirm_at=''
    submit_at=74000000000
    ack_at=75000000000
    printf '0\n' > "$clock/now"
    pg_project_readers pg_admin '' '{"current":"v4"}' "$restored" restore_c07 2> "$clock/result"
    expected_ticket='Project ACK ticket scenario=restore_c07 group=1 ordinal=1 generation=1'
    test "$(sed -n '1p' "$clock/result")" = "$expected_ticket source=selector verifier=v4 result=converged elapsed_ns=1000000000"
    test "$(sed -n '2p' "$clock/result")" = \
      'Project ACK group=1 submitted_elapsed_ns=74000000000 confirmed_elapsed_ns=75000000000 scenario=restore_c07'
    ack_at=75000000001
    printf '0\n' > "$clock/now"
    if pg_project_readers pg_admin '' '{"current":"v4"}' "$restored" restore_c07 2> "$clock/result"; then exit 1; fi
    test "$(sed -n '1p' "$clock/result")" = "$expected_ticket source=selector verifier=v4 result=late_receipt elapsed_ns=1000000001"
    submit_at=75000000001
    printf '0\n' > "$clock/now"
    if pg_project_readers pg_admin '' '{"current":"v4"}' "$restored" restore_c07 2> "$clock/result"; then exit 1; fi
    test "$(sed -n '1p' "$clock/result")" = "$expected_ticket source=unresolved verifier=unresolved result=late_submission elapsed_ns=0"
    test ! -e "$clock/ack"

    submit_at=73000000000
    first_ack_at=74000000000
    requests=$mixed_request
    first_report="[$p8_current,$v3_previous,$pending,$pending]"
    report="[$p8_current,$v3_previous,$v4_current,$v3_previous]"
    ack_at=75000000000
    printf '0\n' > "$clock/now"
    pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2> "$clock/result"
    test "$(cat "$clock/result")" = 'Project ACK ticket scenario=mixed group=1 ordinal=1 generation=1 source=p8 verifier=v4 result=converged elapsed_ns=2000000000
Project ACK ticket scenario=mixed group=1 ordinal=2 generation=2 source=selector verifier=v3 result=converged elapsed_ns=2000000000
Project ACK ticket scenario=mixed group=1 ordinal=3 generation=3 source=selector verifier=v4 result=converged elapsed_ns=2000000000
Project ACK ticket scenario=mixed group=1 ordinal=4 generation=4 source=selector verifier=v3 result=converged elapsed_ns=2000000000
Project ACK group=1 submitted_elapsed_ns=73000000000 confirmed_elapsed_ns=75000000000 scenario=mixed'

    # The later response can report a different origin, pending, a valid
    # receipt, and a typed failure in the same vector. Run both deadline paths.
    report="[$v4_current,$pending,$v4_current,${v3_previous/previous/private-worker}]"
    timely_tickets='Project ACK ticket scenario=mixed group=1 ordinal=1 generation=1 source=p8 verifier=v4 result=converged elapsed_ns=1000000000
Project ACK ticket scenario=mixed group=1 ordinal=2 generation=2 source=selector verifier=v3 result=converged elapsed_ns=1000000000'
    for deadline_path in read confirmation; do
      if [[ $deadline_path == read ]]; then
        ack_at=75000000001
      else
        ack_at=75000000000
        confirm_at=75000000001
      fi
      printf '0\n' > "$clock/now"
      if pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2> "$clock/result"; then exit 1; fi
      test "$(cat "$clock/result")" = "$timely_tickets"'
Project ACK ticket scenario=mixed group=1 ordinal=3 generation=3 source=selector verifier=v4 result=late_receipt elapsed_ns=2000000001
Project ACK ticket scenario=mixed group=1 ordinal=4 generation=4 source=selector verifier=v3 result=unexpected_worker elapsed_ns=2000000001
Project ACK group=1 submitted_elapsed_ns=73000000000 observed_elapsed_ns=75000000001 scenario=mixed result=late_receipt'
    done
    confirm_at=''

    # A malformed vector or a transport error cannot erase prior evidence.
    for result in invalid_response receipt_error receipt_timeout; do
      case $result in
        invalid_response) report='[]' ;;
        receipt_error) report=receipt_error ;;
        receipt_timeout) report="[$pending,$pending,$pending,$pending]" ;;
      esac
      printf '0\n' > "$clock/now"
      if pg_project_readers pg_admin '' "$mixed" "$addresses" mixed 2> "$clock/result"; then exit 1; fi
      test "$(head -n 2 "$clock/result")" = "$timely_tickets"
      test "$(tail -n 3 "$clock/result")" = "Project ACK ticket scenario=mixed group=1 ordinal=3 generation=3 source=unresolved verifier=unresolved result=$result elapsed_ns=2000000000
Project ACK ticket scenario=mixed group=1 ordinal=4 generation=4 source=unresolved verifier=unresolved result=$result elapsed_ns=2000000000
Project ACK group=1 submitted_elapsed_ns=73000000000 observed_elapsed_ns=75000000000 scenario=mixed result=$result"
    done
  )

  pods=$(jq -c --argjson db "$db_checked" '
    .items[1] as $pod | .items=([$pod,$pod] | .[1].metadata.name="peer" |
      map(.status.initContainerStatuses=$db.items[0].status.initContainerStatuses))
  ' <<< "$ready_pair")
  endpoints='{"items":[{"endpoints":[{"targetRef":{"name":"current"},"conditions":{"ready":true}},
    {"targetRef":{"name":"peer"},"conditions":{"ready":true}}]}]}'
  report="[${v4_current/current/peer}]"
  pg_mixed_single_revision_reader fixture kaname:current revision image-id v4 0123456789ab upgrade
  test "$scenario" = cnpg
  expect_failure pg_mixed_single_revision_reader fixture kaname:current revision image-id v3 0123456789ab upgrade
  expect_failure pg_mixed_single_revision_reader fixture kaname:current revision image-id v5 0123456789ab upgrade
  report="[${v5_current/current/peer}]"
  pg_mixed_single_revision_reader fixture kaname:current revision image-id v5 0123456789ab upgrade
  pg_mixed_single_revision_reader fixture kaname:current revision image-id v5 0123456789ab restored
  expect_failure pg_mixed_single_revision_reader fixture kaname:current revision image-id v4 0123456789ab restored
  report="[${v4_current/current/retired}]"
  expect_failure pg_mixed_single_revision_reader fixture kaname:current revision image-id v4 0123456789ab upgrade
  endpoints=$(jq -c '.items[0].endpoints[1].conditions.ready=false' <<< "$endpoints")
  report="[$v4_current]"
  expect_failure pg_mixed_single_revision_reader fixture kaname:current revision image-id v4 0123456789ab upgrade
)
printf 'Project queue ACK controls passed for v2/v3, v3/v4, v3/v5, v5/v5, rollout and restore\n'

(
  run=0123456789ab
  binding=acb0123456789abcdef0
  grant_state='{"binding":"acb0123456789abcdef0","account":"account","owner":"owner",
    "emitted":[{"relation":"owner"}],"members":[{"verification_status":"ACTIVE"}]}'
  pods=$(jq -c --argjson db "$db_checked" '
    .items[1] as $pod | .items=([$pod,$pod] | .[0].metadata.uid="first" |
      .[1].metadata={name:"peer",uid:"second"} |
      map(.status.initContainerStatuses=$db.items[0].status.initContainerStatuses))
  ' <<< "$ready_pair")
  endpoints='{"items":[{"endpoints":[{"targetRef":{"name":"current"},"conditions":{"ready":true}},
    {"targetRef":{"name":"peer"},"conditions":{"ready":true}}]}]}'

  clock=$(mktemp -d)
  trap 'rm -rf -- "$clock"' EXIT
  pg_project_clock_ns() { cat "$clock/now"; }
  sleep() { return 1; }
  request_ticket=12
  observed_at=1000000
  seen_xmin=47
  ack_xmin=47
  read_result='{"status":"converged","requested":"12","first_generation":"12","generation":"13","worker":"current",
    "claimed_at":"2026-12-26T10:10:10Z","completed_at":"2026-12-26T10:10:11Z","elapsed_ns":1,
    "epoch_guard_ns":0,"receipt_ns":1,"commit_ns":0,"empty_account":"fast"}'
  pg_admin() {
    case "$1" in
      *"b.role_id='rol72122ce96bfec66e2'"*"u.email='aa-$run-queue@kaname.example.test'"*'kaname.relation_fact'*)
        printf '%s\n' "$grant_state" ;;
      *'UPDATE ONLY kaname.binding_reconcile_work'*"w.binding_id='$binding'"*'RETURNING requested'*)
        printf '%s\n' "$request_ticket" ;;
      *'c.xmin=o.xmin'*'NOT o.recovered'*"a->>'path'='accounts'"*"a->'empty_account'='true'::jsonb"*'o.attempts->-1'*"c.binding_id='$binding'"*'BETWEEN c.first_generation AND c.generation'*)
        printf '%s\n' "$observed_at" > "$clock/now"
        if [[ $seen_xmin == "$ack_xmin" ]]; then
          printf '%s\n' "$read_result"
        else
          printf '%s\n' '{"status":"invalid"}'
        fi ;;
      *) return 1 ;;
    esac
  }
  printf '0\n' > "$clock/now"
  grants=$(pg_mixed_account_binding_grants "$run")
  account_ack=$(pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 upgrade 2> "$clock/log")
  test "$(cat "$clock/log")" = 'Account binding ACK phase=upgrade requested=12 generation=13 path=fast submitted_elapsed_ns=0 confirmed_elapsed_ns=1000000'
  pg_mixed_account_binding_preserved "$run" "$grants" "$account_ack"
  original_read=$read_result
  original_grants=$grant_state
  for mutation in '.worker="private-worker"' '.first_generation="13"' '.generation="11"' '.requested="14"' \
    '.generation="013"' '.empty_account="legacy"' '.empty_account="invalid"' \
    'del(.receipt_ns)' '.commit_ns=null' '.epoch_guard_ns=-1' '.elapsed_ns="0"'; do
    read_result=$(jq -c "$mutation" <<< "$original_read")
    expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 upgrade
  done
  read_result=$original_read
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 12 upgrade
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 rollback
  read_result=$(jq -c '.empty_account="legacy"' <<< "$original_read")
  pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 rollback >/dev/null 2>&1
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 restored
  read_result=$original_read

  seen_xmin=48
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 upgrade
  seen_xmin=$ack_xmin
  printf '0\n' > "$clock/now"
  observed_at=75000000000
  pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 restored >/dev/null 2>&1
  printf '0\n' > "$clock/now"
  observed_at=75000000001
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 restored
  observed_at=1000000

  read_result=$(jq -c '.commit_ns=2' <<< "$original_read")
  expect_failure pg_mixed_account_binding_preserved "$run" "$grants" "$account_ack"
  read_result=$original_read
  grant_state=$(jq -c '.emitted[0].relation="unexpected"' <<< "$original_grants")
  expect_failure pg_mixed_account_binding_preserved "$run" "$grants" "$account_ack"
  grant_state=$original_grants

  pods=$(jq -c '.items[1].metadata.uid="first"' <<< "$pods")
  expect_failure pg_mixed_account_binding_read fixture kaname:current revision image-id "$binding" 11 upgrade
)
printf 'Account binding ACK identity, timing and preservation controls passed\n'

(
  project='{"account":"acc00000000000000001","binding":"acb00000000000000001",
    "member":"usr00000000000000001","project":"prj00000000000000001","role":"rol00000000000000001"}'
  test "$(pg_mixed_target_project_binding "$project")" = acb00000000000000001
  expect_failure pg_mixed_target_project_binding "$(jq -c '.member="acc00000000000000001"' <<< "$project")"
  expect_failure pg_mixed_target_project_binding "$(jq -c '.binding="wrong"' <<< "$project")"
  workers='{"worker-full":"first-uid","worker-point":"second-uid"}'
  full='[{"worker":"worker-full","source":"selector","census":"scoped_v1","coordinates":31,
    "pass":null,"planned_generation":null,"generation":"9","first_generation":"8","xid":"100",
    "claimed_at":"time-before","completed_at":"time-after","commit_ns":21,"receipt_ns":1}]'
  point=$(jq -c '.[0] |= (.worker="worker-point" | .census="target_v1" | .coordinates=2 |
    .source="p8" | .pass="01234567-89ab-cdef-0123-456789abcdef" | .planned_generation="9")' <<< "$full")
  pg_mixed_target_project_receipt "$workers" selector scoped_v1 "$full" >/dev/null
  pg_mixed_target_project_receipt "$workers" p8 target_v1 "$point" >/dev/null
  expect_failure pg_mixed_target_project_receipt "$workers" selector scoped_v1 "$point"
  expect_failure pg_mixed_target_project_receipt "$workers" p8 scoped_v1 "$point"
  for mutate in '.[0].coordinates=31' '.[0].coordinates=2.1' '.[0].worker="foreign-worker"' '.[0].commit_ns=null' \
      '.[0].receipt_ns=-1' '.[0].planned_generation=null' '. + .' 'del(.[0].xid)'; do
    expect_failure pg_mixed_target_project_receipt "$workers" p8 target_v1 "$(jq -c "$mutate" <<< "$point")"
  done
)
printf 'Target project receipt controls passed for the full and point reader paths\n'
