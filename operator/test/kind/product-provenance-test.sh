#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077

fixtures=$(cd -- "$(dirname -- "$0")" && pwd)
fixture_dir=$(mktemp -d)
trap 'rm -rf -- "$fixture_dir"' EXIT
stdout="$fixture_dir/stdout"
stderr="$fixture_dir/stderr"

# Load the provenance checks without invoking the Kind dispatcher.
# shellcheck source=/dev/null
source <(sed -n '/^assert_no_installation_jobs() {$/,/^}$/p; /^assert_provenance() {$/,/^}$/p' "$fixtures/product.sh")
declare -F assert_no_installation_jobs assert_provenance >/dev/null

readonly profile=external product_image=kaname:fixture api_replicas=2
readonly installation_uid=00000000-0000-4000-8000-000000000013
readonly image_id=fixture-image-id
readonly fixture_message=arbitrary-fixture-message
readonly fixture_annotation=arbitrary-fixture-annotation
readonly source_failure_status=37
readonly fixture_cnpg_crd=customresourcedefinition.apiextensions.k8s.io/clusters.postgresql.cnpg.io
readonly stamp_marker=provenance-fixture-completed

installation_json=$(jq -cn --arg uid "$installation_uid" --arg image "$image_id" \
  --arg message "$fixture_message" --arg annotation "$fixture_annotation" '
    {kind:"KanameInstallation",metadata:{name:"kaname",namespace:"kaname",uid:$uid,generation:13,
      annotations:{"fixture.example.test/detail":$annotation}},
      status:{observedGeneration:13,readyReplicas:2,image:$image,
        inventory:[{kind:"Deployment",name:"kaname-api"}],
        conditions:(["DatabaseReady","MigrationsReady","Ready"] | map(
          {type:.,status:"True",observedGeneration:13,reason:"FixtureReady",message:$message,
            lastTransitionTime:"2026-01-01T00:00:00Z"}))}}')
jobs_json='{"items":[]}'
deployment_json='{"kind":"Deployment","metadata":{"name":"kaname-api"}}'
pods_json='{"items":[{"metadata":{"name":"kaname-api-fixture-1"}},{"metadata":{"name":"kaname-api-fixture-2"}}]}'
cnpg_crd_name=''
failed_step=''

fail() { printf '%s\n' "$1" >&2; exit 1; }

fixture_response() {
  local step=$1 response=$2
  printf '%s\n' "$response"
  # A failed read may still produce valid output. Its exit status must win.
  if [[ $failed_step == "$step" ]]; then
    printf '%s\n' 'Synthetic provenance source failed' >&2
    return "$source_failure_status"
  fi
}

kn() {
  case "$*" in
    'get kanameinstallation/kaname -o json') fixture_response installation-read "$installation_json" ;;
    'get deploy/kaname-api -o json') fixture_response deployment-read "$deployment_json" ;;
    'get jobs -o json') fixture_response jobs-read "$jobs_json" ;;
    *) fail 'Unexpected namespaced Kubernetes call in the fixture' ;;
  esac
}

k() {
  [[ $* == 'get crd/clusters.postgresql.cnpg.io --ignore-not-found -o name' ]] ||
    fail 'Unexpected cluster-scoped Kubernetes call in the fixture'
  fixture_response cnpg-crd-read "$cnpg_crd_name"
}

assert_api_deployment() {
  [[ $1 == "$product_image" && $2 == "$api_replicas" && $3 == "$deployment_json" ]] ||
    fail 'Unexpected Deployment verification input in the fixture'
  fixture_response deployment ''
}

api_pods_for_current_revision() {
  [[ $1 == "$installation_uid" && $2 == "$deployment_json" ]] ||
    fail 'Unexpected Pod lookup input in the fixture'
  fixture_response pods-read "$pods_json"
}

assert_api_pods() {
  [[ $1 == "$product_image" && $2 == "$api_replicas" &&
    $3 == "$pods_json" && $4 == "$image_id" ]] ||
    fail 'Unexpected Pod verification input in the fixture'
  fixture_response pods ''
}

stamp() { printf '%s\n' "$stamp_marker"; }

check_sanitized_output() {
  if grep -Fq -e "$fixture_message" -e "$fixture_annotation" "$stdout" "$stderr"; then
    fail "$1 exposed arbitrary fixture text"
  fi
}

expect_success() {
  local case_name=$1
  if ! assert_provenance > "$stdout" 2> "$stderr"; then
    fail "$case_name unexpectedly failed"
  fi
  check_sanitized_output "$case_name"
  [[ ! -s $stderr ]] || fail "$case_name emitted an unexpected diagnostic"
  grep -Fxq "$stamp_marker" "$stdout" || fail "$case_name did not stamp completion"
}

expect_failure() {
  local case_name=$1 code=$2 expected_status=${3:-} status
  local marker="provenance: $code([[:space:]:]|$)"
  # The conditional disables errexit inside the production function.
  if assert_provenance > "$stdout" 2> "$stderr"; then
    fail "$case_name unexpectedly passed"
  else
    status=$?
  fi
  [[ -z $expected_status || $status == "$expected_status" ]] ||
    fail "$case_name returned $status instead of $expected_status"
  check_sanitized_output "$case_name"
  [[ $(<"$stderr") =~ $marker ]] || fail "$case_name did not report provenance: $code on stderr"
  if grep -Fxq "$stamp_marker" "$stdout"; then
    fail "$case_name stamped completion after a failure"
  fi
}

expect_installation_failure() (
  local case_name=$1 code=$2
  shift 2
  installation_json=$(jq -ce "$@" <<< "$installation_json")
  expect_failure "$case_name" "$code"
)

expect_job_failure() (
  local case_name=$1
  shift
  jobs_json=$(jq -ce "$@" <<< "$jobs_json")
  expect_failure "$case_name" installation-job
)

expect_success 'Current installation at generation 13'
expect_installation_failure 'Missing installation UID' installation-uid 'del(.metadata.uid)'
expect_installation_failure 'Empty installation UID' installation-uid '.metadata.uid = ""'
expect_installation_failure 'Advanced installation generation' installation-generation '.metadata.generation = 14'
expect_installation_failure 'Stale observed installation generation' installation-generation '.status.observedGeneration = 12'
expect_installation_failure 'Missing installation generation' installation-generation 'del(.metadata.generation)'
expect_installation_failure 'Missing observed installation generation' installation-generation 'del(.status.observedGeneration)'

for condition in DatabaseReady MigrationsReady Ready; do
  expect_installation_failure "$condition is false" "$condition" --arg type "$condition" \
    '(.status.conditions[] | select(.type == $type) | .status) = "False"'
  expect_installation_failure "$condition is stale" "$condition" --arg type "$condition" \
    '(.status.conditions[] | select(.type == $type) | .observedGeneration) = 12'
  expect_installation_failure "$condition is absent" "$condition" --arg type "$condition" \
    'del(.status.conditions[] | select(.type == $type))'
  expect_installation_failure "$condition is duplicated" "$condition" --arg type "$condition" \
    '.status.conditions += [.status.conditions[] | select(.type == $type)]'
done

expect_installation_failure 'Job in installation inventory' inventory-job \
  '.status.inventory += [{kind:"Job",name:"fixture-inventory-job"}]'
expect_installation_failure 'Missing installation image ID' installation-image 'del(.status.image)'
expect_installation_failure 'Empty installation image ID' installation-image '.status.image = ""'

(
  jobs_json='{"items":[{"kind":"Job","metadata":{"name":"fixture-unrelated-job",
    "labels":{"install.kaname.cloud/instance":"fixture-other-uid"},
    "ownerReferences":[{"kind":"KanameInstallation","uid":"fixture-other-uid"}]}}]}'
  expect_success 'Unrelated Job'
  expect_job_failure 'Job with installation service name' '.items[0].metadata.name = "kaname-db-check"'
  expect_job_failure 'Job with installation label' --arg uid "$installation_uid" \
    '.items[0].metadata.labels["install.kaname.cloud/instance"] = $uid'
  expect_job_failure 'Job with installation owner' --arg uid "$installation_uid" \
    '.items[0].metadata.ownerReferences[0].uid = $uid'
)

(
  cnpg_crd_name=$fixture_cnpg_crd
  expect_failure 'CNPG CRD in the external profile' cnpg-crd
  failed_step=cnpg-crd-read
  expect_failure 'Failure in cnpg-crd-read' cnpg-crd-read "$source_failure_status"
)

for failed_step in installation-read deployment-read deployment pods-read pods jobs-read; do
  expect_failure "Failure in $failed_step" "$failed_step" "$source_failure_status"
done

printf '%s\n' "Product provenance checks passed for the $profile profile"
