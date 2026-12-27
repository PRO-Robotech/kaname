#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh for the own keys registration workload.
# shellcheck disable=SC2154

binding_worker_count=12
binding_duration=900
binding_interval=2
binding_start=
binding_client_name=
declare -a binding_pids=()

binding_prepare_invitations() {
  local fixture_plan=$1 run_id output
  [[ $scenario = own && ${KANAME_BINDING_LOAD:-} = true ]] || return 1
  run_id=$(openssl rand -hex 6) || return 1
  [[ $run_id =~ ^[0-9a-f]{12}$ ]] || return 1
  output=$(mktemp "$work/binding-identities.XXXXXXXX") || return 1
  # Dedicated invite owners keep pending memberships out of the accounts used
  # by Newman. The existing legacy importer provisions their normal grants.
  jq -c --arg run "$run_id" '
    .people += [range(6) as $i | {
      prefix:("bindingInviter" + ($i|tostring)),
      user_id:("usr" + $run + "v000" + ($i|tostring)),
      account_id:("acc" + $run + "v000" + ($i|tostring)),
      email:("binding-inviter-" + $run + "-" + ($i|tostring) + "@kaname.example.test"),
      verified:true
    }]' "$fixture_plan" > "$output" || return 1
  mv -- "$output" "$fixture_plan" || return 1
  jq -cn --arg run "$run_id" --argjson slots "$((binding_duration / binding_interval))" '
    reduce range($slots) as $slot ({};
      if $slot % 15 == 0 then .
      else .[($slot|tostring)] = ("usr" + $run + (("00000" + ($slot|tostring))[-5:])) end
    )' > "$work/binding-invitations.json" || return 1
  printf '%s\n' "$run_id" > "$work/binding-run-id"
}

binding_invitation_sql() {
  local run_id invitations
  read -r run_id < "$work/binding-run-id" || return 1
  invitations=$(cat "$work/binding-invitations.json") || return 1
  [[ $run_id =~ ^[0-9a-f]{12}$ && $invitations != *\'* ]] || return 1
  printf "%s '%s'\n" '\set binding_run' "$run_id" '\set binding_invitations' "$invitations"
  cat "$fixtures/binding-invitations.sql"
}

binding_client_pods() {
  jq -n --arg name "$binding_client_name" --argjson workers "$binding_worker_count" '
    {apiVersion:"v1", kind:"List", items:[range($workers) as $index | {
      apiVersion:"v1", kind:"Pod",
      metadata:{name:($name + "-" + ($index|tostring)), labels:{"app.kubernetes.io/name":$name}},
      spec:{automountServiceAccountToken:false, restartPolicy:"Never", activeDeadlineSeconds:1500,
        dnsConfig:{options:[{name:"ndots",value:"4"}]},
        securityContext:{runAsNonRoot:true,runAsUser:65532,runAsGroup:65532,seccompProfile:{type:"RuntimeDefault"}},
        containers:[{name:"registrations", image:"mirror.gcr.io/library/python:3.12-alpine",
          command:["sleep","1500"],
          securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}},
          resources:{requests:{cpu:"10m",memory:"20Mi"},limits:{cpu:"200m",memory:"64Mi"}},
          volumeMounts:[{name:"workload",mountPath:"/app",readOnly:true},
                        {name:"public-ca",mountPath:"/trust",readOnly:true}]}],
        volumes:[{name:"workload",configMap:{name:$name}},
                 {name:"public-ca",secret:{secretName:"kaname-trust-bundle",items:[{key:"ca.crt",path:"ca.crt"}]}}]
      }
    }]}'
}

binding_clients_prepare() {
  local run_id index
  local -a pods=()
  [[ $scenario = own && ${KANAME_BINDING_LOAD:-} = true && -z $binding_client_name ]] || return 1
  assert_kind_context || return 1
  read -r run_id < "$work/binding-run-id" || return 1
  [[ $run_id =~ ^[0-9a-f]{12}$ && -s $work/binding-invitations.json ]] || return 1
  binding_client_name="kaname-binding-$run_id"
  kn --request-timeout=15s create configmap "$binding_client_name" \
    --from-file="$fixtures/binding-registrations.py" --from-file="$work/binding-invitations.json" > /dev/null || return 1
  binding_client_pods | kn --request-timeout=20s create -f - > /dev/null || return 1
  for ((index=0; index<binding_worker_count; index++)); do
    pods+=("pod/$binding_client_name-$index")
  done
  kn --request-timeout=200s wait --for=condition=Ready --timeout=180s "${pods[@]}" > /dev/null
}

binding_clients_start() {
  local run_id index
  [[ -n $binding_client_name && ${#binding_pids[@]} = 0 ]] || return 1
  read -r run_id < "$work/binding-run-id" || return 1
  [[ $run_id =~ ^[0-9a-f]{12}$ ]] || return 1
  binding_start=$(date +%s) || return 1
  binding_start=$((binding_start + 30))
  for ((index=0; index<binding_worker_count; index++)); do
    timeout --kill-after=5s "$((binding_duration + 70))s" kubectl --context "kind-$cluster" \
      --kubeconfig "$config" -n kaname exec "pod/$binding_client_name-$index" -c registrations -- \
      python3 -B /app/binding-registrations.py worker --base-url https://kaname.example.test \
      --connect-host kaname-ci-edge.kaname.svc.cluster.local --ca /trust/ca.crt \
      --run-id "$run_id" --start-at "$binding_start" --duration "$binding_duration" \
      --interval "$binding_interval" --workers "$binding_worker_count" --worker-index "$index" \
      --invitations /app/binding-invitations.json > "$work/binding-worker-$index.json" \
      2> "$work/binding-worker-$index.log" &
    binding_pids+=("$!")
  done
  stamp "Scheduled $binding_worker_count HTTPS registration clients for $binding_duration seconds"
}

binding_clients_wait() {
  local index failed=0
  ((${#binding_pids[@]} == binding_worker_count)) || return 1
  for index in "${!binding_pids[@]}"; do
    if ! wait "${binding_pids[index]}"; then
      printf 'Registration worker %s failed. Its diagnostics remain private.\n' "$index" >&2
      failed=1
    fi
  done
  binding_pids=()
  ((failed == 0))
}

binding_clients_merge() {
  local index
  local -a reports=()
  for ((index=0; index<binding_worker_count; index++)); do
    reports+=("$work/binding-worker-$index.json")
  done
  python3 -B "$fixtures/binding-registrations.py" merge --input "${reports[@]}" \
    --clock "$work/binding-commit-clock.json" --receipts "$work/binding-registration-commits.json" \
    --report "$work/binding-load.json"
}

binding_clients_stop() {
  local pid status=0
  for pid in "${binding_pids[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  if [[ -n $binding_client_name ]]; then
    # Drain the test clients before removing the observers. An outstanding
    # HTTPS request can still hold a write lock after kubectl exec stops.
    kn --request-timeout=55s delete pods -l "app.kubernetes.io/name=$binding_client_name" \
      --ignore-not-found --wait=true --timeout=50s > /dev/null || status=1
    kn --request-timeout=20s delete "configmap/$binding_client_name" \
      --ignore-not-found --wait=false > /dev/null || status=1
    if ((status == 0)); then binding_client_name=; fi
  fi
  for pid in "${binding_pids[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  binding_pids=()
  return "$status"
}
