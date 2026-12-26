#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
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
pg_lock_snapshot() { printf '%s\n' "$lock_rows"; }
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

initializer='{"items":[{"status":{"podIP":"192.0.2.10","initContainerStatuses":[
  {"name":"db-check","state":{"terminated":{"exitCode":0}}},
  {"name":"initialize-db","state":{"running":{}}}
]}}]}'
waiting='[{"client":"192.0.2.10","user":"kaname_migrator","mode":"ExclusiveLock","granted":false}]'
current_pods=$initializer
lock_rows=$waiting
pg_mixed_waiting_initializer fixture false
expect_failure pg_mixed_waiting_initializer fixture true
lock_rows=$(jq -c '.[0].granted=true' <<< "$waiting")
pg_mixed_waiting_initializer fixture true
lock_rows=$(jq -c '.[0].client="192.0.2.11"' <<< "$waiting")
expect_failure pg_mixed_waiting_initializer fixture false

db_checked=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.message=
  ({user:"kaname_runtime",hasSchema:true} | tojson)' <<< "$initializer")
pg_mixed_assert_pods kaname:current 1 "$db_checked" image-id revision
expect_failure pg_mixed_assert_pods kaname:current 1 "$initializer" image-id revision
wrong_role=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.message=
  ({user:"kaname_migrator",hasSchema:true} | tojson)' <<< "$initializer")
expect_failure pg_mixed_assert_pods kaname:current 1 "$wrong_role" image-id revision
lock_rows=$waiting
current_pods=$(jq -c '.items[0].status.initContainerStatuses[0].state.terminated.exitCode=1' <<< "$initializer")
expect_failure pg_mixed_waiting_initializer fixture false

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
pg_mixed_review_pair 11111111-1111-1111-1111-111111111111 22222222-2222-2222-2222-222222222222
expect_failure pg_mixed_review_pair "$generation" "$generation"
admin_result=f
expect_failure pg_mixed_review_pair 11111111-1111-1111-1111-111111111111 22222222-2222-2222-2222-222222222222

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
printf 'Mixed-version readiness, initialization and migration provenance controls passed\n'
