#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2030,SC2031 # Each negative test mutates its own copy of the fixture.
set -euo pipefail
umask 077

fixtures=$(cd -- "$(dirname -- "$0")" && pwd)
fixture_dir=$(mktemp -d)
trap 'rm -rf -- "$fixture_dir"' EXIT
stdout="$fixture_dir/stdout"
stderr="$fixture_dir/stderr"

# Load the provenance checks without invoking the Kind dispatcher.
# shellcheck source=/dev/null
source <(sed -n '/^assert_no_installation_jobs() {$/,/^}$/p; /^provenance_condition_snapshot() {$/,/^}$/p; /^assert_provenance() {$/,/^}$/p' "$fixtures/product.sh")
declare -F assert_no_installation_jobs assert_provenance >/dev/null

profile=external product_image=kaname:fixture
readonly api_replicas=2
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
  if ! assert_provenance "" "" "" > "$stdout" 2> "$stderr"; then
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
  if assert_provenance "" "" "" > "$stdout" 2> "$stderr"; then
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
(
  installation_json=$(jq -c '(.status.conditions[] | select(.type=="Ready")) |=
    (.status="False" | .reason="RolloutPending")' <<< "$installation_json")
  expect_failure 'Status diagnosis comes from the rejected GET' Ready
  grep -Fq '"type":"Ready","status":"False","reason":"RolloutPending","observedGeneration":13' "$stderr"
  installation_json=$(jq -c --arg text "$fixture_message" '(.status.conditions[] | select(.type=="Ready") | .reason)=$text' <<< "$installation_json")
  expect_failure 'Reject arbitrary status reasons without displaying them' Ready
  grep -Fq '"type":"Ready","status":"False","reason":"unrecognized","observedGeneration":13' "$stderr"
  for mode in version_conflict different_images deleting timeout already_exists unknown; do
    case "$mode" in
      version_conflict) message="$fixture_message the object has been modified" ;;
      different_images) message='ready replicas are running different image digests' ;;
      deleting) message='resource is being deleted' ;;
      timeout) message="context deadline exceeded $fixture_message" ;;
      already_exists) message="$fixture_message already exists" ;;
      unknown) message="$fixture_message" ;;
    esac
    installation_json=$(jq -c --arg msg "$message" '(.status.conditions[] | select(.type=="Ready")) |=
      (.reason="RolloutFailed" | .message=$msg)' <<< "$installation_json")
    expect_failure "Rollout failure $mode is terminal and sanitized" Ready
    grep -Fq "\"rollout_failure\":\"$mode\"" "$stderr"
  done
)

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

# shellcheck disable=SC2329 # Stubs used by the sourced renewal waiter.
(
  # shellcheck source=/dev/null
  source <(sed -n '/^renewal_installation_state() {$/,/^}$/p; /^renewal_deployment_state() {$/,/^}$/p; /^wait_renewal_provenance() {$/,/^}$/p' "$fixtures/tls-checks.sh")
  reads="$fixture_dir/renewal-reads"
  events="$fixture_dir/renewal-events"
  ready=$(jq -c '
    .metadata.resourceVersion="i-ready" | .spec.tls.certificates["login-lane"].renewBefore="8h" |
    .status.conditions += [{type:"DeliveryReady",status:"True",observedGeneration:13,reason:"LeasedDelivery"}]' <<< "$installation_json")
  rolling=$(jq -c '
    .metadata.resourceVersion="i-rolling" |
    (.status.conditions[] | select(.type=="Ready")) |= (.status="False" | .reason="RolloutPending")' <<< "$ready")
  ready_final=$(jq -c '.metadata.resourceVersion="i-stable"' <<< "$ready")
  failed=$(jq -c '
    (.status.conditions[] | select(.type=="Ready" or .type=="MigrationsReady")) |= (.status="False" | .reason="InitializationFailed")
    ' <<< "$rolling")
  deployment=$(jq -cn --arg uid "$installation_uid" --arg image "$product_image" '
    {metadata:{uid:"deployment-uid",resourceVersion:"d-first",generation:4,ownerReferences:[
      {kind:"KanameInstallation",uid:$uid,controller:true}]},
      spec:{replicas:2,template:{metadata:{annotations:{"install.kaname.cloud/revision":"candidate"}},
        spec:{containers:[{name:"kaname",image:$image}],volumes:[{name:"login-lane",secret:{secretName:"login"}}]}}},
      status:{observedGeneration:4,replicas:2,updatedReplicas:2,readyReplicas:2,availableReplicas:2}}')
  deployment_final=$(jq -c '.metadata.resourceVersion="d-stable" |
    .spec.template.metadata.annotations["install.kaname.cloud/revision"]="final"' <<< "$deployment")
  pods_final='{"items":[{"metadata":{"name":"current-1","uid":"current-uid-1"}},{"metadata":{"name":"current-2","uid":"current-uid-2"}}]}'

  renewal_read() {
    local index
    index=$(wc -l < "$reads")
    [[ $index -lt ${#timeline[@]} ]] || fail 'Renewal waiter read past the end of the fixture'
    [[ ${timeline[index]} == "$2:"* ]] || fail 'Unexpected resource read in the renewal fixture'
    printf '%s\n' "$2" >> "$reads"
    printf '%s\n' "${timeline[index]#*:}"
  }
  assert_no_installation_jobs() { [[ $1 == "$installation_uid" && $2 =~ ^[0-9]+s$ ]]; }
  api_pods_for_current_revision() {
    [[ $1 == "$installation_uid" && $3 =~ ^[0-9]+s$ ]] || fail 'Unexpected Pod selection in the renewal fixture'
    if [[ $2 == "$deployment_final" ]]; then printf '%s\n' "$pods_final"; else printf '%s\n' "$pods_json"; fi
  }
  assert_provenance() {
    [[ $1 == "$ready_final" && $2 == "$deployment_final" && $3 == "$pods_final" ]] ||
      fail 'Provenance verification did not receive the coherent final snapshots'
    printf '%s\n' provenance >> "$events"
    return "${provenance_rc:-0}"
  }
  tls_probe() {
    [[ $1 == secret && $2 == "$pods_final" && $3 == serial=NEW && $4 == login ]] ||
      fail 'TLS did not receive the pinned Pod cohort and renewed serial'
    printf '%s\n' tls >> "$events"
  }
  sleep() {
    printf '%s\n' waited >> "$events"
    if [[ ${expire_fixture:-} == yes ]]; then SECONDS=$((SECONDS + 360)); fi
  }
  invoke_renewal() {
    : > "$reads"
    : > "$events"
    wait_renewal_provenance "$installation_uid" 13 deployment-uid old login serial=NEW > "$stdout" 2> "$stderr"
  }

  timeline=("kanameinstallation/kaname:$ready" "deploy/kaname-api:$deployment" "deploy/kaname-api:$deployment_final"
    "kanameinstallation/kaname:$rolling" "kanameinstallation/kaname:$ready_final" "deploy/kaname-api:$deployment_final"
    "deploy/kaname-api:$deployment_final" "kanameinstallation/kaname:$ready_final")
  invoke_renewal
  [[ $(cat "$events") == $'waited\nprovenance\ntls' && $(wc -l < "$reads") == 8 ]] ||
    fail 'Renewal accepted a mixed rollout or verified the final cohort twice'

  timeline[3]="kanameinstallation/kaname:$failed"
  if invoke_renewal; then fail 'Renewal retried or accepted a confirmed initialization failure'; fi
  [[ $(wc -l < "$reads") == 4 && ! -s $events ]] || fail 'A true error was retried'
  grep -Fq '"type":"Ready","status":"False","reason":"InitializationFailed","observedGeneration":13' "$stderr"
  check_sanitized_output 'TLS renewal failure'

  different_generation=$(jq -c '.metadata.generation+=1' <<< "$ready")
  different_uid=$(jq -c '.metadata.uid="another-installation"' <<< "$ready")
  for wrong in "$different_generation" "$different_uid"; do
    timeline[0]="kanameinstallation/kaname:$wrong"
    if invoke_renewal; then fail 'Renewal accepted the wrong installation identity'; fi
    [[ $(wc -l < "$reads") == 1 && ! -s $events ]] || fail 'Renewal retried an identity violation'
  done

  timeline=("kanameinstallation/kaname:$ready_final" "deploy/kaname-api:$deployment_final"
    "deploy/kaname-api:$deployment_final" "kanameinstallation/kaname:$ready_final")
  if provenance_rc=38 invoke_renewal; then fail 'Renewal retried a final provenance error'; else [[ $? == 38 ]]; fi
  [[ $(wc -l < "$reads") == 4 && $(cat "$events") == provenance ]] ||
    fail 'Renewal continued past a final provenance error'

  timeline=("kanameinstallation/kaname:$rolling" "deploy/kaname-api:$deployment")
  if expire_fixture=yes invoke_renewal; then fail 'Renewal accepted after the original deadline'; fi
  [[ $(wc -l < "$reads") == 2 && $(cat "$events") == waited ]] || fail 'Renewal read past its original deadline'
  printf '%s\n' 'TLS renewal fenced concurrent rollouts and rejected real failures within the original wait'
)

(
  repo=$(cd -- "$fixtures/../../.." && pwd)
  revision=$(git -C "$repo" rev-parse HEAD)
  export GITHUB_SHA=$revision KANAME_KIND_CLUSTER=kaname-offline-profile
  export KANAME_PRODUCT_IMAGE="kaname:$revision" KANAME_OPERATOR_IMAGE="kaname-installation-operator:$revision"
  export KUBECONFIG="$fixture_dir/kubeconfig" KANAME_KIND_WORKDIR="$fixture_dir"
  export KANAME_KIND_PROFILE=own KANAME_BINDING_LOAD=true
  unset KANAME_BINDING_AUTHORITY_MODE
  printf '%064d\n' 0 > "$fixture_dir/bootstrap-public.sha256"
  legacy=$(bash "$fixtures/product.sh" manifest)
  jq -e '.spec | (has("authorityProtocol") or has("diagnostics")) | not' <<< "$legacy" >/dev/null
  for mode in Gen1 FULL; do
    fresh=$(KANAME_BINDING_AUTHORITY_MODE="$mode" bash "$fixtures/product.sh" manifest)
    jq -e --arg mode "$mode" '
      .spec.authorityProtocol.mode==$mode and .spec.diagnostics=={"bindingTiming":true} and
      .spec.replicas==1 and .spec.maxReplicas==5 and
      .spec.postgres.cloudNativePG.cluster.instances==1 and
      .spec.postgres.cloudNativePG.cluster.postgresql.maxConnections==128 and
      .spec.postgres.tls.sslMode=="verify-full"' <<< "$fresh" >/dev/null
    jq -e --argjson legacy "$legacy" 'del(.spec.authorityProtocol,.spec.diagnostics)==$legacy' <<< "$fresh" >/dev/null
  done
  for mode in '' full gen1 invalid; do
    if KANAME_BINDING_AUTHORITY_MODE="$mode" bash "$fixtures/product.sh" manifest > "$stdout" 2> "$stderr"; then
      fail 'Unexpected acceptance of an invalid authority mode'
    fi
    [[ ! -s $stdout && $(cat "$stderr") == *'requires Gen1 or FULL'* ]]
  done
  if KANAME_BINDING_AUTHORITY_MODE=Gen1 KANAME_KIND_PROFILE=external bash "$fixtures/product.sh" manifest > "$stdout" 2> "$stderr" ||
     KANAME_BINDING_AUTHORITY_MODE=FULL KANAME_BINDING_LOAD=false bash "$fixtures/product.sh" manifest > "$stdout" 2> "$stderr"; then
    fail 'A clean authority profile was accepted outside own binding load'
  fi

  # Match product.sh's readonly globals. A local variable with either
  # name fails in Bash even before reaching kubectl or psql.
  readonly config="$KUBECONFIG" cluster="$KANAME_KIND_CLUSTER"
  readonly fixture_uid=00000000-0000-4000-8000-000000000001
  readonly fixture_origin=00000000-0000-4000-8000-000000000002
  # shellcheck source=/dev/null
  source <(sed -n '/^pg_binding_primary_process() {$/,/^}$/p; /^pg_verify_binding_authority() {$/,/^}$/p' "$fixtures/pg-checks.sh")
  # shellcheck source=/dev/null
  source <(sed -n '/^binding_profile_pods() {$/,/^}$/p; /^assert_binding_authority_profile() {$/,/^}$/p' "$fixtures/product.sh")
  operator_image=$KANAME_OPERATOR_IMAGE
  fixture_writer=$(printf '%064d' 1)
  for binding_authority_mode in Gen1 FULL; do
    init_env='[]'
    serving_config=$'authority-protocol:\n  participation: participant\nauthn: {}'
    if [[ $binding_authority_mode == FULL ]]; then
      init_env='[{"name":"KANAME_INITIALIZER_AUTHORITY_MODE","value":"FULL"}]'
      serving_config=$'authority-protocol:\n  full-semantics: true\n  participation: participant\nauthn: {}'
    fi
    serving_config+=$'\nlogger:\n  binding-timing: true\n  level: INFO'
    launcher_log="Preparing Kaname $binding_authority_mode authority"$'\nPostgreSQL initialization complete'
    deployment=$(jq -cn --arg operator "$operator_image" --arg writer "$fixture_writer" --argjson init "$init_env" '
      {spec:{template:{spec:{enableServiceLinks:false,
        initContainers:[
          {name:"install-launcher",image:$operator,command:["/kaname-launch","install","/run/kaname/tools/kaname-launch"]},
          {name:"db-check"},
          {name:"initialize-db",command:["/run/kaname/tools/kaname-launch","initialize"],
           env:($init+[{name:"KANAME_OPERATION_WRITER_BINDING",value:$writer}])}],
        containers:[{name:"kaname",command:["/run/kaname/tools/kaname-launch","serve","/usr/local/bin/kaname","serve"],
          env:[{name:"KANAME_OPERATION_WRITER_BINDING",value:$writer},
            {name:"KANAME_CONFIG_PATH",value:"/etc/kaname/config.yaml"}]}]}}}}')
    pods=$(jq -c '{items:[{metadata:{uid:"fixture-pod",name:"kaname-api-test"},spec:.spec.template.spec,
      status:{initContainerStatuses:[
        {name:"install-launcher",imageID:"fixture-operator",state:{terminated:{exitCode:0}}},
        {name:"initialize-db",state:{terminated:{message:({deliveryState:"leased",responseReviewPending:false}|tojson)}}}]}}]}' <<< "$deployment")
    installation=$(KANAME_BINDING_AUTHORITY_MODE="$binding_authority_mode" bash "$fixtures/product.sh" manifest |
      jq -c '.metadata.generation=1 | .status={databaseEndpoint:"kaname-pg-rw.kaname.svc:5432",
        conditions:[{type:"DeliveryReady",status:"True",observedGeneration:1}]}')
    # shellcheck disable=SC2329 # Called by the sourced provenance assertions.
    kn() {
      case "$*" in
        '--request-timeout=10s get pods -l app.kubernetes.io/name=kaname-installation-operator -o json')
          jq -cn --arg image "$operator_image" '{items:[{spec:{containers:[{name:"operator",image:$image}]},
            status:{containerStatuses:[{name:"operator",ready:true,imageID:"fixture-operator"}]}}]}' ;;
        '--request-timeout=15s exec kaname-api-test -c kaname -- cat /etc/kaname/config.yaml') printf '%s\n' "$serving_config" ;;
        '--request-timeout=15s logs kaname-api-test -c initialize-db') printf '%s\n' "$launcher_log" ;;
        '--request-timeout=10s get pod/kaname-pg-1 -o json')
          pod_uid=initial
          if [[ -n ${replace_primary-} && -e $fixture_dir/primary-seen ]]; then pod_uid=replacement; fi
          touch "$fixture_dir/primary-seen"
          jq -cn --arg uid "$pod_uid" --arg owner "$fixture_uid" '
            {metadata:{uid:$uid,ownerReferences:[{uid:$owner,kind:"Cluster",controller:true}]},
             status:{containerStatuses:[{name:"postgres",ready:true,containerID:"container-1",
               state:{running:{startedAt:"start"}},restartCount:0}]}}' ;;
        '--request-timeout=10s get clusters.postgresql.cnpg.io/kaname-pg -o json')
          jq -cn --arg uid "$fixture_uid" --arg origin "$fixture_origin" '
            {metadata:{uid:$uid,annotations:{"install.kaname.cloud/postgres-creation":($uid+"/"+$origin)}},
             status:{currentPrimary:"kaname-pg-1"}}' ;;
        '--request-timeout=10s get clusters.postgresql.cnpg.io/kaname-pg -o jsonpath={.status.currentPrimary}')
          printf '%s\n' "${fixture_primary:-kaname-pg-1}" ;;
        *) fail 'Unexpected command in authority provenance fixture' ;;
      esac
    }
    # shellcheck disable=SC2329 # Called by the sourced provenance assertions.
    pg_admin() {
      local required=1
      if [[ $binding_authority_mode == FULL ]]; then required=2; fi
      [[ $config == "$KUBECONFIG" && $cluster == "$KANAME_KIND_CLUSTER" && $2 == kaname-pg-1 &&
        $1 == *"c.installation_uid='$fixture_uid'"* && $1 == *"d.operation_attachment='$fixture_writer'"* &&
        $1 == *"c.provisioning_id='$fixture_origin'"* &&
        $1 == *"c.required_contract=$required AND c.staged_contract=$required"* ]] || return 1
      printf '%s\n' t
    }
    assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" >/dev/null
    (
      fixture_dir=$(mktemp -d "$fixture_dir/rotation.XXXXXXXX")
      if replace_primary=yes assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" > "$stdout" 2> "$stderr"; then
        fail 'Accepted a replacement primary under an unchanged name'
      fi
    )
    if fixture_primary=kaname-pg-2 assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" > "$stdout" 2> "$stderr"; then
      fail 'A changed primary qualified as the original authority installation'
    fi
    (
      serving_config=${serving_config/binding-timing: true/binding-timing: false}
      if assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" > "$stdout" 2> "$stderr"; then
        fail 'Accepted a serving configuration without the declared timing diagnostics'
      fi
      [[ $(cat "$stderr") == 'provenance: binding timing of serving container' ]]
    )
    changed=$(jq -c '.items[0].status.initContainerStatuses[0].imageID="another-operator-image"' <<< "$pods")
    if assert_binding_authority_profile "$installation" "$deployment" "$changed" "$fixture_uid" > "$stdout" 2> "$stderr"; then
      fail 'Accepted a launcher image different from the ready operator'
    fi
    [[ $(cat "$stderr") == 'provenance: launcher image differs from the ready operator' ]]
    changed=$(jq -c '.items[0].spec.containers[0].env[0].value="another-writer"' <<< "$pods")
    if binding_profile_pods "$deployment" "$changed" >/dev/null 2>&1; then fail 'Accepted conflicting serve writer'; fi
    changed=$(jq -c '.items[0].spec.initContainers[2].env += [{name:"KANAME_INITIALIZER_AUTHORITY_MODE",value:"FULL"}]' <<< "$pods")
    if binding_profile_pods "$deployment" "$changed" >/dev/null 2>&1; then fail 'Accepted missing or duplicate mode contract'; fi
    changed=$(jq -c '.items[0].spec.containers[0].env += [{name:"KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS",value:"true"}]' <<< "$pods")
    if binding_profile_pods "$deployment" "$changed" >/dev/null 2>&1; then fail 'Accepted a serve mode override'; fi
    for override in KANAME_LOGGER__LEVEL KANAME_LOGGER__BINDING_TIMING; do
      changed=$(jq -c --arg name "$override" '.items[0].spec.containers[0].env += [{name:$name,value:"false"}]' <<< "$pods")
      if binding_profile_pods "$deployment" "$changed" >/dev/null 2>&1; then fail 'Accepted a serve logger override'; fi
    done
    (
      launcher_log='PostgreSQL initialization complete'
      if assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" > "$stdout" 2> "$stderr"; then
        fail 'Accepted missing launcher preparation evidence'
      fi
      [[ $(cat "$stderr") == 'provenance: confirmed authority preparation in launcher' ]]
    )
    (
      serving_config=$'authority-protocol:\n  participation: follower'
      if assert_binding_authority_profile "$installation" "$deployment" "$pods" "$fixture_uid" > "$stdout" 2> "$stderr"; then
        fail 'Accepted differing serve profile'
      fi
      [[ $(cat "$stderr") == 'provenance: authority protocol of serving container' ]]
    )
  done
  printf '%s\n' 'Clean own manifests and authority provenance checks passed for Gen1 and FULL'
)

# shellcheck disable=SC2329 # Stubs invoked by the dynamically sourced dispatcher.
(
  # Run the deployment dispatcher against local functions, with no tools
  # capable of contacting a Kubernetes cluster.
  # shellcheck source=/dev/null
  source <(sed -n '/^deploy() {$/,/^}$/p' "$fixtures/product.sh")
  # shellcheck disable=SC2034 # Used by deploy.
  scenario=own profile=cnpg product_image=fixture-product operator_image=fixture-operator cluster=fixture repo=fixture
  trace="$fixture_dir/deploy-trace"
  load_count=0 fail_load=0
  # shellcheck disable=SC2329 # Called by the sourced deployment dispatcher.
  assert_kind_context() { :; }
  # shellcheck disable=SC2329
  kind() {
    case "$*" in
      'load docker-image --name fixture fixture-product fixture-operator') record load-both ;;
      'load docker-image --name fixture fixture-product') record load-product ;;
      'load docker-image --name fixture fixture-operator') record load-operator ;;
      *) fail 'Unexpected Kind image arguments in the deployment fixture' ;;
    esac
    load_count=$((load_count + 1))
    (( load_count != fail_load ))
  }
  # shellcheck disable=SC2329
  k() {
    [[ $* == 'apply -f fixture/operator/config/namespace.yaml' ]] || fail 'Unexpected namespace apply'
    record namespace
  }
  # shellcheck disable=SC2329
  kn() {
    case "$*" in
      'create -f -') cat >/dev/null; printf '%s\n' create >> "$trace" ;;
      'apply --server-side -f -') cat >/dev/null; printf '%s\n' apply >> "$trace" ;;
      'wait --for=condition=Ready kanameinstallation/kaname --timeout=12m') printf '%s\n' ready >> "$trace" ;;
      'rollout status deploy/kaname-api --timeout=2m') printf '%s\n' rollout >> "$trace" ;;
      "apply -f $fixtures/public-edge.yaml") printf '%s\n' edge >> "$trace" ;;
      'rollout status deploy/kaname-ci-edge --timeout=3m') printf '%s\n' edge-ready >> "$trace" ;;
      *) fail 'Unexpected Kubernetes call in the deployment fixture' ;;
    esac
  }
  record() { printf '%s\n' "$1" >> "$trace"; }
  install_support() { record install_support; }
  install_operator() { record install_operator; }
  prepare_clean_own_keys() { record prepare_clean_own_keys; }
  prepare_own_identities() { record prepare_own_identities; }
  assert_provenance() { record assert_provenance; }
  pg_verify_admission() { record pg_verify_admission; }
  pg_verify_database() { record pg_verify_database; }
  verify_initial_tls() { record verify_initial_tls; }
  verify_binding_authority_edge() { record verify_binding_authority_edge; }
  stamp() { :; }
  installation() { printf '%s\n' '{}'; }
  for binding_authority_mode in '' Gen1 FULL; do
    : > "$trace"
    load_count=0 fail_load=0
    deploy
    if [[ -z $binding_authority_mode ]]; then
      expected=$'load-both\nnamespace\ninstall_support\ninstall_operator\napply\nprepare_own_identities\n'
    else
      expected=$'load-product\nload-operator\nnamespace\ninstall_support\ninstall_operator\nprepare_clean_own_keys\ncreate\n'
    fi
    expected+=$'ready\nrollout\nassert_provenance\npg_verify_admission\npg_verify_database\nverify_initial_tls\nedge\nedge-ready'
    if [[ -n $binding_authority_mode ]]; then expected+=$'\nverify_binding_authority_edge'; fi
    [[ $(cat "$trace") == "$expected" ]] || fail 'Wrong order in the clean or legacy own deployment fixture'
  done
  assert_load_failure() {
    local expected_loads=$1
    : > "$trace"
    load_count=0
    if deploy; then
      fail 'Deployment continued after a Kind image load failure'
    else
      [[ $? == 75 ]] || fail 'Deployment lost the infrastructure failure status'
    fi
    [[ $(cat "$trace") == "$expected_loads" ]] || fail 'Unexpected work after a Kind image load failure'
  }
  for binding_authority_mode in Gen1 FULL; do
    fail_load=1 assert_load_failure load-product
    fail_load=2 assert_load_failure $'load-product\nload-operator'
  done
  binding_authority_mode=''
  for scenario in own cnpg cnpg-ha external external-csi; do
    profile=$scenario
    if [[ $scenario == own ]]; then profile=cnpg; fi
    fail_load=1 assert_load_failure load-both
  done
  printf '%s\n' 'Clean own deployment used fresh keys, the normal checks and no fixture import'
)
