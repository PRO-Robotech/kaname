#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077

fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$fixtures/../../.." && pwd)
readonly fixtures repo
readonly work=${KANAME_KIND_WORKDIR:?} cluster=${KANAME_KIND_CLUSTER:?} config=${KUBECONFIG:?}
readonly profile=${KANAME_KIND_PROFILE:?} revision=${GITHUB_SHA:?}
readonly product_image=${KANAME_PRODUCT_IMAGE:?} operator_image=${KANAME_OPERATOR_IMAGE:?}
readonly pg_host=postgres.kaname-external-db.svc.cluster.local
declare -a forwards=()

[[ $revision =~ ^[a-f0-9]{40}$ && $(git -C "$repo" rev-parse HEAD) = "$revision" ]] || exit 2
[[ $product_image = "kaname:$revision" && $operator_image = "kaname-installation-operator:$revision" ]] || exit 2
[[ $config = /* && $config != *:* && ! -L $config && -d $work && ! -L $work ]] || exit 2
[[ $cluster =~ ^kaname-[a-z0-9]+(-[a-z0-9]+)*$ && ${#cluster} -le 40 ]] || exit 2
case "$profile" in
  cnpg|cnpg-ha|external|external-csi) ;;
  *) echo 'Unrecognized Kind product profile' >&2; exit 2 ;;
esac

k() {
  kubectl --context "kind-$cluster" --kubeconfig "$config" "$@"
}

kn() {
  k -n kaname "$@"
}

assert_kind_context() {
  local expected server
  expected=$(kind get kubeconfig --name "$cluster" | kubectl --kubeconfig /dev/stdin config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  server=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  [[ -n $server && $server = "$expected" ]]
}

stamp() {
  printf '%s [%s %s] %s\n' "$(date -u '+%FT%TZ')" "$profile" "$revision" "$*"
}

install_operator() {
  local overlay="$work/operator"
  mkdir -p "$overlay"
  cp -R "$repo/operator/config" "$overlay/base"
  cat > "$overlay/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [base]
patches:
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: kaname-installation-operator
        namespace: kaname
      spec:
        template:
          spec:
            containers:
              - name: operator
                image: $operator_image
                env:
                  - {name: OPERATOR_IMAGE, value: $operator_image}
                  - {name: KANAME_RELEASE_IMAGE, value: $product_image}
                  - {name: KANAME_RELEASE_VERSION, value: ci-$revision}
EOF
  k apply --server-side -k "$overlay"
  k wait --for=condition=Established crd/kanameinstallations.install.kaname.cloud --timeout=2m
  kn rollout status deploy/kaname-installation-operator --timeout=3m
  stamp 'Kaname Operator available'
}

install_support() {
  k label namespace kaname kaname.cloud/kind-trust=enabled --overwrite
  kn wait --for=create configmap/kaname-kind-ca --timeout=2m
  kn get configmap kaname-kind-ca -o 'jsonpath={.data.ca\.crt}' > "$work/ca.crt"
  openssl x509 -noout -in "$work/ca.crt"
  kn create secret generic kaname-kind-ca --from-file=ca.crt="$work/ca.crt"
  kn create configmap kaname-ci-mailbox --from-file="$repo/.github/scripts/stand-mailbox.py"
  k apply -f "$fixtures/product-support.yaml"
  kn wait --for=condition=Ready certificate/kaname-ci-mail certificate/kaname-ci-edge-client certificate/kaname-ci-edge-server --timeout=3m
  kn rollout status deploy/kaname-ci-mail --timeout=3m
}

install_external_postgres() (
  local inputs role
  inputs=$(mktemp -d "$work/postgres.XXXXXXXX")
  trap 'rm -rf -- "$inputs"' EXIT
  for role in admin runtime migrator role-writer; do
    openssl rand -hex 32 | tr -d '\n' > "$inputs/$role"
  done
  k create namespace kaname-external-db
  k -n kaname-external-db create secret generic postgres-passwords \
    --from-file="admin=$inputs/admin" --from-file="runtime=$inputs/runtime" \
    --from-file="migrator=$inputs/migrator" --from-file="role-writer=$inputs/role-writer"
  if [[ $profile = external-csi ]]; then
    install_product_csi "$inputs"
  else
    kn create secret generic kaname-runtime --from-literal=username=kaname_runtime --from-file="password=$inputs/runtime"
    kn create secret generic kaname-migrator --from-literal=username=kaname_migrator --from-file="password=$inputs/migrator"
  fi
  kn create secret generic kaname-role-writer --from-literal=username=kaname_role_writer --from-file="password=$inputs/role-writer"
  rm -f -- "$inputs/admin" "$inputs/runtime" "$inputs/migrator" "$inputs/role-writer"
  k apply -f "$fixtures/external-postgres.yaml"
  k -n kaname-external-db wait --for=condition=Ready certificate/external-postgres --timeout=3m
  k -n kaname-external-db rollout status deploy/postgres --timeout=4m
  stamp 'External PostgreSQL listener available'
)

install_product_csi() {
  local inputs=$1 jwks second_factor
  jwks=$(openssl rand -hex 32)
  second_factor=$(openssl rand -hex 32)
  {
    k -n openbao-ci create token kaname-bao-fixture --audience=openbao-kaname-seed --duration=10m -o 'jsonpath={.status.token}{"\n"}'
    printf '{"jwks":"%s","second_factor":"%s"}\n' "$jwks" "$second_factor"
    jq -cn --rawfile password "$inputs/runtime" '{username:"kaname_runtime",password:$password}'
    jq -cn --rawfile password "$inputs/migrator" '{username:"kaname_migrator",password:$password}'
  } | k -n openbao-ci exec -i kaname-bao-0 -c openbao -- sh -ec '
    IFS= read -r jwt
    export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/etc/bao/tls/ca.crt BAO_TLS_SERVER_NAME=openbao-cluster-kaname-bao.local
    BAO_TOKEN="$(printf "%s" "$jwt" | bao write -field=token auth/jwt-operator/login role=kaname-app-seed jwt=-)"
    export BAO_TOKEN
    for item in authn db-runtime db-migrator; do
      IFS= read -r document
      printf "%s\n" "$document" | bao write "kaname-fixture/$item" - >/dev/null
    done
    bao token revoke -self >/dev/null
  '
  k apply -f "$fixtures/product-csi.yaml"
}

installation() {
  local instances=1 issuer_mode=Secret postgres db_source=secret key_source='{"generated":{}}'
  case "$profile" in
    cnpg-ha) instances=3 ;;
    external-csi) issuer_mode=CSI; db_source=secretsStoreCSI; key_source='{"secretsStoreCSI":{"name":"kaname-app-authn"}}' ;;
  esac
  if [[ $profile = external* ]]; then
    postgres=$(jq -cn --arg host "$pg_host" --arg source "$db_source" '{provider:"External", endpoint:{host:$host}, credentials:{
      runtime:{source:{($source):{name:"kaname-runtime"}}},migrator:{source:{($source):{name:"kaname-migrator"}}},
      roleWriter:{source:{secret:{name:"kaname-role-writer"}}}}}')
  else
    postgres=$(jq -cn --argjson instances "$instances" '{provider:"CloudNativePG",reclaimPolicy:"Retain",
      roles:{runtime:"kaname_runtime",migrator:"kaname_migrator",roleWriter:"kaname_role_writer"},
      cloudNativePG:{cluster:{instances:$instances,storage:{size:"2Gi"}}}}')
  fi
  jq -n --arg delivery "$issuer_mode" --argjson source "$key_source" --argjson postgres "$postgres" '
    def cert($mode): {duration:"24h",source:{certManager:{delivery:$mode,issuerRef:{name:"kaname-kind-ca",kind:"ClusterIssuer"}}}};
    {apiVersion:"install.kaname.cloud/v1alpha1",kind:"KanameInstallation",metadata:{name:"kaname",namespace:"kaname"},
      spec:{replicas:2, exposure:{type:"ClusterIP"},
        access:{domain:"kaname.example.test",trustDomain:"kaname.example.test",serviceNameForm:"kaname-{service}",
          registryToken:{issuer:"https://kaname.example.test/iam/token",service:"registry.example.test"},
          trustedForwarderSANs:["spiffe://kaname.example.test/ns/kaname/sa/kaname-api-gateway"],encryptionKeys:{source:$source}},
        mail:{relay:"kaname-ci-mail.kaname.svc.cluster.local:465",from:"kaname@example.test",tlsMode:"implicit"},
        postgres:($postgres + {database:"kaname",tls:{sslMode:"verify-full"}}),
        tls:{trustBundles:{enabled:true,secretRefs:[{name:"kaname-kind-ca",key:"ca.crt"}],target:{kind:"Secret",key:"ca.crt"}},
          certificates:(["public-rest","public-grpc","internal-grpc","internal-rest","login-lane","registry-token","jwks","metrics","rest-upstream-client"]
                        | map({key:.,value:cert($delivery)}) | from_entries | .["login-lane"].dnsNames=["localhost"]
                        | if $postgres.provider == "CloudNativePG" then . + {"postgres-server":cert("Secret"),"postgres-replication":cert("Secret")} else . end)}}}'
}

assert_provenance() {
  local installation uid deployment pod_revision pods pod jobs
  installation=$(kn get kanameinstallation/kaname -o json)
  uid=$(jq -er '.metadata.uid' <<< "$installation")
  jq -e '
    .metadata.generation as $generation | .status.observedGeneration == $generation and
    any(.status.conditions[]; .type == "Ready" and .status == "True" and .observedGeneration == $generation)' <<< "$installation" >/dev/null
  deployment=$(kn get deploy/kaname-api -o json)
  jq -e --arg uid "$uid" '
    any(.metadata.ownerReferences[]; .kind == "KanameInstallation" and .uid == $uid and .controller)' <<< "$deployment" >/dev/null
  pod_revision=$(jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"]' <<< "$deployment")
  pods=$(kn get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -c --arg revision "$pod_revision" '
      .items |= map(select(.metadata.deletionTimestamp == null and
        .metadata.annotations["install.kaname.cloud/revision"] == $revision))')
  jq -e --arg image "$product_image" '
    def read_only_mount($name): any(.volumeMounts[]?; .name == $name and .readOnly == true);
    def no_migration_mount: all(.volumeMounts[]?; .name != "migration-database");
    .items | length == 2 and ([.[].spec.nodeName] | unique | length) == 2 and all(.[];
      .spec.serviceAccountName == "kaname-api" and .spec.automountServiceAccountToken == false and
      any(.spec.initContainers[]?; .name == "initialize-db" and .image == $image and read_only_mount("migration-database")) and
      all(.spec.initContainers[]?; .name == "initialize-db" or no_migration_mount) and
      any(.status.initContainerStatuses[]?; .name == "initialize-db" and
        .state.terminated.exitCode == 0 and (.imageID | length > 0)) and
      all(.spec.containers[]; no_migration_mount) and
      any(.spec.containers[]; .name == "kaname" and .image == $image and
        read_only_mount("database") and read_only_mount("role-writer")) and
      any(.status.containerStatuses[]; .name == "kaname" and .ready and (.imageID | length > 0)))' <<< "$pods" >/dev/null
  for pod in $(jq -r '.items[].metadata.name' <<< "$pods"); do
    test "$(kn exec "$pod" -c kaname -- cat /etc/kacho/image-revision)" = "$revision"
  done
  jobs=$(kn get jobs -l "install.kaname.cloud/instance=$uid" -o json)
  jq -e --arg image "$product_image" '
    (.items | length == 1) and .items[0].metadata.name == "kaname-db-check" and
    all(.items[] | .spec.template.spec;
      all((.containers[], .initContainers[]?); .name != "initialize-db" and .name != "migrate" and .name != "bootstrap-authority")) and
    any(.items[];
      any(.status.conditions[]?; .type == "Complete" and .status == "True") and
      any(.spec.template.spec.containers[]; .name == "check-runtime" and .image == $image))' <<< "$jobs" >/dev/null
  if [[ $profile = cnpg* ]]; then
    local replicas=1
    if [[ $profile = cnpg-ha ]]; then replicas=3; fi
    kn get cluster.postgresql.cnpg.io/kaname-pg -o json | jq -e --argjson replicas "$replicas" '
      .spec.instances == $replicas and .status.readyInstances == $replicas and .status.currentPrimary != ""' >/dev/null
    kn get pod -l cnpg.io/cluster=kaname-pg -o json | jq -e --argjson replicas "$replicas" '
      ([.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .spec.nodeName] | unique | length) == $replicas' >/dev/null
  else
    test -z "$(k get crd/clusters.postgresql.cnpg.io --ignore-not-found -o name)"
  fi
  if [[ $profile = external-csi ]]; then
    local fallback
    jq -e '
      def uses_csi($volume; $class): any(.volumes[];
        .name == $volume and .csi.driver == "secrets-store.csi.k8s.io" and
        .csi.volumeAttributes.secretProviderClass == $class and .csi.readOnly == true);
      all(.items[]; .spec | uses_csi("authn"; "kaname-app-authn") and
        uses_csi("database"; "kaname-runtime") and uses_csi("migration-database"; "kaname-migrator") and
        ([.volumes[] | select(.csi.driver == "csi.cert-manager.io")] | length) == 9)' <<< "$pods" >/dev/null
    jq -e '
      any(.items[];
        any(.status.conditions[]?; .type == "Complete" and .status == "True") and
        any(.spec.template.spec.containers[]; .name == "check-runtime") and
        .spec.template.spec.serviceAccountName == "kaname-api" and
        any(.spec.template.spec.volumes[]; .name == "database" and .csi.driver == "secrets-store.csi.k8s.io" and
            .csi.volumeAttributes.secretProviderClass == "kaname-runtime" and .csi.readOnly) and
        all(.spec.template.spec.volumes[]; .name != "migration-database"))' <<< "$jobs" >/dev/null
    fallback=$(kn get secrets kaname-runtime kaname-migrator --ignore-not-found -o name)
    test -z "$fallback"
  fi
  jq -c '{generation:.metadata.generation,readyReplicas:.status.readyReplicas,image:.status.image,
    phases:[.status.conditions[] | {type,reason,status,lastTransitionTime}]}' <<< "$installation"
  stamp 'Verified both product pods completed database initialization and the runtime connectivity check passed'
}

install() {
  local topology=standard
  local -a deps=()
  case "$profile" in
    cnpg-ha) topology=ha ;;
    external) deps=(without-cnpg) ;;
    external-csi) deps=(without-cnpg with-csi) ;;
  esac
  "$fixtures/platform.sh" create "$cluster" "$config" "$topology"
  stamp 'Starting prerequisite installation'
  "$fixtures/platform.sh" install "$cluster" "$config" "${deps[@]}"
  deploy
}

deploy() {
  assert_kind_context
  kind load docker-image --name "$cluster" "$product_image" "$operator_image"
  k apply -f "$repo/operator/config/namespace.yaml"
  install_support
  if [[ $profile = external* ]]; then install_external_postgres; fi
  stamp 'Applying native operator manifests'
  install_operator
  stamp 'Applying KanameInstallation'
  installation | kn apply -f -
  kn wait --for=condition=Ready kanameinstallation/kaname --timeout=12m
  kn rollout status deploy/kaname-api --timeout=2m
  assert_provenance
  kn apply -f "$fixtures/public-edge.yaml"
  kn rollout status deploy/kaname-ci-edge --timeout=3m
}

wait_current_installation() {
  local uid=$1 generation current attempt
  generation=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.generation}')
  for ((attempt=0; attempt<120; attempt++)); do
    kn get jobs -l "install.kaname.cloud/instance=$uid" -o json | jq -e '(.items | length) <= 1' >/dev/null
    current=$(kn get kanameinstallation/kaname -o json)
    if jq -e --argjson generation "$generation" '
      .status.observedGeneration == $generation and
      any(.status.conditions[]; .type == "Ready" and .status == "True" and .observedGeneration == $generation)
    ' <<< "$current" >/dev/null; then
      return 0
    fi
    sleep 3
  done
  echo "KanameInstallation did not become ready at generation $generation" >&2
  return 1
}

verify_lifecycle() {
  [[ $profile = cnpg ]] || exit 2
  assert_kind_context
  assert_provenance
  local uid database keys custom_image probe_uid metrics_source override_pod
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  database=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.metadata.uid}')
  keys=$(kn get secret/kaname-authn -o 'jsonpath={.metadata.uid}')
  probe_uid=$(kn get job/kaname-db-check -o 'jsonpath={.metadata.uid}')
  kn get kanameinstallation/kaname -o json | jq -e '
    (.status.inventory | length) > 0 and all(.status.inventory[]; .name | startswith("kaname-"))
  ' >/dev/null

  kn get pdb/kaname-api -o name
  kn patch svc/kaname-api --type=merge --patch '{"spec":{"selector":{"install.kaname.cloud/workload":"drifted"}}}'
  kn wait '--for=jsonpath={.spec.selector.install\.kaname\.cloud/workload}=api' svc/kaname-api --timeout=2m
  kn rollout restart deploy/kaname-installation-operator
  kn rollout status deploy/kaname-installation-operator --timeout=2m

  metrics_source=$(installation | jq -c '.spec.tls.certificates.metrics.source')
  kn get secret/kaname-metrics-tls -o json | jq -c '
    {apiVersion,kind,metadata:{name:"kaname-ci-metrics-tls",namespace:.metadata.namespace},type,data}
  ' | kn apply --server-side -f -
  custom_image="kaname:override-$revision"
  docker image tag "$product_image" "$custom_image"
  kind load docker-image --name "$cluster" "$custom_image"
  kn patch kanameinstallation/kaname --type=json --patch "$(jq -cn --arg image "$custom_image" '[
    {op:"replace", path:"/spec/replicas", value:1},
    {op:"add", path:"/spec/image", value:$image},
    {op:"replace", path:"/spec/tls/certificates/metrics/source", value:{existingSecret:{name:"kaname-ci-metrics-tls"}}}
  ]')"
  wait_current_installation "$uid"
  if [[ -n $(kn get pdb/kaname-api --ignore-not-found -o name) ]]; then
    echo 'Obsolete PodDisruptionBudget survived the rollout' >&2
    return 1
  fi
  kn wait --for=delete certificate/kaname-metrics secret/kaname-metrics-tls --timeout=2m
  if [[ $(kn get job/kaname-db-check -o 'jsonpath={.metadata.uid}') = "$probe_uid" ]]; then
    echo 'Runtime preflight was not replaced for the new image reference' >&2
    return 1
  fi
  kn get deploy/kaname-api -o json | jq -e --arg image "$custom_image" '
    .status.readyReplicas == 1 and any(.spec.template.spec.containers[]; .name == "kaname" and .image == $image)
  ' >/dev/null
  # Kind may assign a different repository digest when importing an alias of
  # the same image. Verify the loaded content and the actual running image ID.
  test "$(docker image inspect --format '{{.Id}}' "$custom_image")" = "$(docker image inspect --format '{{.Id}}' "$product_image")"
  override_pod=$(kn get pods -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -er --arg image "$custom_image" '
      [.items[] | select(.metadata.deletionTimestamp == null and any(.spec.containers[]; .name == "kaname" and .image == $image))
        | {name:.metadata.name,imageID:(.status.containerStatuses[] | select(.name == "kaname" and .ready).imageID)}]
      | select(length == 1) | .[0]')
  test "$(kn get kanameinstallation/kaname -o 'jsonpath={.status.image}')" = "$(jq -er '.imageID' <<< "$override_pod")"
  test "$(kn exec "$(jq -er '.name' <<< "$override_pod")" -c kaname -- cat /etc/kacho/image-revision)" = "$revision"

  kn patch kanameinstallation/kaname --type=json --patch "$(jq -cn --argjson source "$metrics_source" '[
    {op:"replace", path:"/spec/replicas", value:2},
    {op:"remove", path:"/spec/image"},
    {op:"replace", path:"/spec/tls/certificates/metrics/source", value:$source}
  ]')"
  wait_current_installation "$uid"
  assert_provenance
  kn get pdb/kaname-api -o name
  kn get secret/kaname-ci-metrics-tls -o name
  test "$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')" = "$uid"
  test "$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.metadata.uid}')" = "$database"
  test "$(kn get secret/kaname-authn -o 'jsonpath={.metadata.uid}')" = "$keys"
  stamp 'Restored drift and verified an image rollout, pruning, and unchanged PostgreSQL and key identities'
}

forward() {
  local service=$1 remote=$2 pid i logfile="$work/$1-forward.log"
  kn port-forward --address 127.0.0.1 "service/$service" ":$remote" > "$logfile" 2>&1 &
  pid=$!
  forwards+=("$pid")
  for ((i=0; i<50; i++)); do
    forward_port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) -> .*/\1/p' "$logfile")
    if [[ -n $forward_port ]]; then return 0; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  cat "$logfile" >&2
  return 1
}

cleanup_forwards() {
  if ((${#forwards[@]})); then
    kill "${forwards[@]}" 2>/dev/null || true
  fi
}

product_tests() {
  local mailbox edge edge_port login response
  trap cleanup_forwards EXIT
  assert_kind_context
  assert_provenance
  mkdir -p "$work/pki"
  cp "$work/ca.crt" "$work/pki/ca.crt"
  kn get secret kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$work/pki/edge.crt"
  kn get secret kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$work/pki/edge.key"
  forward kaname-ci-mail 8025; mailbox="http://127.0.0.1:$forward_port"
  forward kaname-ci-edge 443; edge_port=$forward_port; edge="https://localhost:$edge_port"
  forward kaname-internal 9100; login="https://localhost:$forward_port"
  local random_user
  random_user=$(openssl rand -hex 8)
  KANAME_STAND_LANE_EMAIL="kind-$random_user@kaname.example.test"
  KANAME_STAND_LANE_PASSWORD=$(openssl rand -hex 32)
  export KANAME_STAND_LANE_EMAIL KANAME_STAND_LANE_PASSWORD
  python3 "$repo/tests/authz-fixtures/seed_login_lane.py" \
    --base-url "$edge" --pki "$work/pki" --mailbox-url "$mailbox" --env-file "$work/edge-environment.json"
  PYTHONDONTWRITEBYTECODE=1 python3 "$fixtures/owner-session.py" --base-url "$edge" --ca "$work/pki/ca.crt"
  response=$(curl -sS --max-time 10 --cacert "$work/pki/ca.crt" -o /dev/null -w '%{http_code}' \
    --noproxy kaname.example.test --resolve "kaname.example.test:$edge_port:127.0.0.1" \
    "https://kaname.example.test:$edge_port/iam/v1/accounts/acc0000000000000000")
  [[ $response = 401 ]]
  response=$(curl -sS --max-time 10 --cacert "$work/pki/ca.crt" -o /dev/null -w '%{http_code}' "$edge/readyz")
  [[ $response = 404 ]]
  stamp 'User registered, verified email and signed in through the HTTPS edge; anonymous Account.Get and diagnostics denied'
  python3 "$repo/tests/authz-fixtures/seed_login_lane.py" --base-url "$login" --pki "$work/pki" --mailbox-url "$mailbox"
  PYTHONDONTWRITEBYTECODE=1 python3 "$fixtures/product-folders.py" "$work/pki" "$work"
}

diagnostics() {
  [[ -f $config ]] || return 0
  assert_kind_context
  kn get kanameinstallation -o 'custom-columns=NAME:.metadata.name,PHASE:.status.conditions[*].reason' || true
  kn get deploy,pod,job,certificate -o 'custom-columns=NAME:.metadata.name,PHASE:.status.phase,READY:.status.readyReplicas,REASONS:.status.conditions[*].reason' || true
}

case "${1:-}" in
  install) install ;;
  deploy) deploy ;;
  test) product_tests ;;
  lifecycle) verify_lifecycle ;;
  diagnostics) diagnostics ;;
  manifest) installation ;;
  *) echo "Usage: $0 install|deploy|test|lifecycle|diagnostics|manifest" >&2; exit 2 ;;
esac
