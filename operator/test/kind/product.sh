#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck source-path=SCRIPTDIR
set -euo pipefail
umask 077

fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$fixtures/../../.." && pwd)
readonly fixtures repo
readonly work=${KANAME_KIND_WORKDIR:?} cluster=${KANAME_KIND_CLUSTER:?} config=${KUBECONFIG:?}
readonly scenario=${KANAME_KIND_PROFILE:?} revision=${GITHUB_SHA:?}
readonly binding_authority_mode=${KANAME_BINDING_AUTHORITY_MODE-}
if [[ -v KANAME_BINDING_AUTHORITY_MODE ]]; then
  if [[ $scenario != own || ${KANAME_BINDING_LOAD:-} != true ||
    ( $binding_authority_mode != Gen1 && $binding_authority_mode != FULL ) ]]; then
    echo 'KANAME_BINDING_AUTHORITY_MODE requires Gen1 or FULL in the own binding load profile' >&2
    exit 2
  fi
fi
# The full own collections use managed CNPG and cert-manager, with a
# pre-existing set of identities and one API replica for process-local limits.
if [[ $scenario = own ]]; then
  readonly profile=cnpg api_replicas=1
else
  readonly profile=$scenario api_replicas=2
fi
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
  printf '%s [%s %s] %s\n' "$(date -u '+%FT%TZ')" "$scenario" "$revision" "$*"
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
  # A point-in-time list alone could miss a short-lived check Job.
  local allowed
  allowed=$(kn auth can-i create jobs.batch --as=system:serviceaccount:kaname:kaname-installation-operator) || [[ $allowed = no ]]
  test "$allowed" = no
  stamp 'Kaname Operator available without permission to create Jobs'
}

install_support() {
  if [[ $profile = cnpg* ]]; then
    install_standalone_support_tls
    if [[ $profile = cnpg ]]; then
      local issuers
      issuers=$(kn get issuer,clusterissuer -o name)
      test -z "$issuers"
      stamp 'No tenant Issuer or ClusterIssuer before installation'
    fi
  else
    k label namespace kaname kaname.cloud/kind-trust=enabled --overwrite
    kn wait --for=create configmap/kaname-kind-ca --timeout=2m
    kn get configmap kaname-kind-ca -o 'jsonpath={.data.ca\.crt}' > "$work/ca.crt"
    k apply -f "$fixtures/product-support-certificates.yaml"
    kn wait --for=condition=Ready certificate/kaname-ci-mail certificate/kaname-ci-edge-client certificate/kaname-ci-edge-server --timeout=3m
    if [[ $profile = external ]]; then
      k apply -f "$fixtures/tenant-issuer.yaml"
      kn wait --for=condition=Ready issuer/kaname-ci-issuer --timeout=3m
    fi
  fi
  openssl x509 -noout -in "$work/ca.crt"
  kn create secret generic kaname-kind-ca --from-file=ca.crt="$work/ca.crt"
  kn create configmap kaname-ci-mailbox --from-file="$repo/.github/scripts/stand-mailbox.py"
  k apply -f "$fixtures/product-support.yaml"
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
    kn create secret generic kaname-role-writer --from-literal=username=kaname_role_writer --from-file="password=$inputs/role-writer"
  fi
  rm -f -- "$inputs/admin" "$inputs/runtime" "$inputs/migrator" "$inputs/role-writer"
  k apply -f "$fixtures/external-postgres.yaml"
  if [[ $profile = external ]]; then
    k -n kaname-external-db patch service/postgres --type=json -p '[
      {"op":"replace","path":"/spec/ports/0/port","value":6432},
      {"op":"add","path":"/spec/ports/-","value":{"name":"restored","port":6433,"targetPort":55432}}]'
  fi
  k -n kaname-external-db wait --for=condition=Ready certificate/external-postgres --timeout=3m
  k -n kaname-external-db rollout status deploy/postgres --timeout=4m
  stamp 'External PostgreSQL listener available'
)

install_product_csi() {
  local inputs=$1 jwks second_factor
  jwks=$(openssl rand -hex 32)
  second_factor=$(openssl rand -hex 32)
  # The receiving shell in the OpenBao pod expands its own environment.
  # shellcheck disable=SC2016
  {
    k -n openbao-ci create token kaname-bao-fixture --audience=openbao-kaname-seed --duration=10m -o 'jsonpath={.status.token}{"\n"}'
    printf '{"jwks":"%s","second_factor":"%s"}\n' "$jwks" "$second_factor"
    jq -cn --rawfile password "$inputs/runtime" '{username:"kaname_runtime",password:$password}'
    jq -cn --rawfile password "$inputs/migrator" '{username:"kaname_migrator",password:$password}'
    jq -cn --rawfile password "$inputs/role-writer" '{username:"kaname_role_writer",password:$password}'
  } | k -n openbao-ci exec -i kaname-bao-0 -c openbao -- sh -ec '
    IFS= read -r jwt
    export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=/etc/bao/tls/ca.crt BAO_TLS_SERVER_NAME=openbao-cluster-kaname-bao.local
    BAO_TOKEN="$(printf "%s" "$jwt" | bao write -field=token auth/jwt-operator/login role=kaname-app-seed jwt=-)"
    export BAO_TOKEN
    for item in authn db-runtime db-migrator db-writer; do
      IFS= read -r document
      printf "%s\n" "$document" | bao write "kaname-fixture/$item" - >/dev/null
    done
    bao token revoke -self >/dev/null
  '
  # Leave one class absent until kubelet reports a mount failure.
  kn create --dry-run=client -f "$fixtures/product-csi.yaml" -o json |
    jq -s '{apiVersion:"v1",kind:"List",items:[.[] | (.items // [.])[] | select(.metadata.name != "kaname-runtime")]}' |
    kn apply -f -
}

installation() {
  local instances=1 postgres db_source=secret key_source='{"generated":{}}' capacity=null
  case "$profile" in
    cnpg-ha) instances=3 ;;
    external-csi) db_source=secretsStoreCSI; key_source='{"secretsStoreCSI":{"name":"kaname-app-authn"}}' ;;
  esac
  if [[ $profile = external* ]]; then
    postgres=$(jq -cn --arg host "$pg_host" --arg source "$db_source" '{provider:"External", endpoint:{host:$host}, credentials:{
      runtime:{source:{($source):{name:"kaname-runtime"}}},migrator:{source:{($source):{name:"kaname-migrator"}}},
      roleWriter:{source:{($source):{name:"kaname-role-writer"}}}}} |
      if $source == "secret" then .endpoint.port=6432 else . end')
  else
    postgres=$(jq -cn --argjson instances "$instances" '{provider:"CloudNativePG",reclaimPolicy:"Retain",
      roles:{runtime:"kaname_runtime",migrator:"kaname_migrator",roleWriter:"kaname_role_writer"},
      cloudNativePG:{cluster:{instances:$instances,storage:{size:"2Gi",storageClass:"standard"}}}} |
      if $instances == 3 then .cloudNativePG.cluster.postgresql.synchronous =
        {method:"any",number:1,dataDurability:"required"} else . end')
  fi
  local pin=
  if [[ $scenario = own ]]; then
    pin=$(cat "$work/bootstrap-public.sha256")
    [[ $pin =~ ^[0-9a-f]{64}$ ]] || return 2
    key_source='{"secret":{"name":"kaname-ci-authn"}}'
    if [[ ${KANAME_BINDING_LOAD:-} = true ]]; then
      # Five pods plus one surge require 114 ordinary connections. Provision
      # before initdb so the API scale test never restarts PostgreSQL.
      capacity=5
      postgres=$(jq -c '.cloudNativePG.cluster.postgresql.maxConnections = 128' <<< "$postgres")
    fi
  fi
  jq -n -L "$fixtures" --arg pin "$pin" --arg mode "$binding_authority_mode" --argjson replicas "$api_replicas" --argjson capacity "$capacity" --arg profile "$profile" --argjson source "$key_source" --argjson postgres "$postgres" '
    include "tls-profile";
    {apiVersion:"install.kaname.cloud/v1alpha1",kind:"KanameInstallation",metadata:{name:"kaname",namespace:"kaname"},
      spec:{replicas:$replicas, exposure:{type:"ClusterIP"},
        access:{domain:"kaname.example.test",trustDomain:"kaname.example.test",serviceNameForm:"kaname-{service}",
          registryToken:{issuer:"https://kaname.example.test/iam/token",service:"registry.example.test"},
          trustedForwarderSANs:["spiffe://kaname.example.test/ns/kaname/sa/kaname-api-gateway"],encryptionKeys:{source:$source}},
        mail:{relay:"kaname-ci-mail.kaname.svc.cluster.local:465",from:"kaname@example.test",tlsMode:"implicit"},
        postgres:($postgres + {database:"kaname",tls:{sslMode:"verify-full"}}),
        tls:installation_tls($profile)}} |
    if $capacity != null then .spec.maxReplicas = $capacity else . end |
    if $mode != "" then .spec.authorityProtocol = {mode:$mode} |
      .spec.diagnostics = {bindingTiming:true} else . end |
    if $pin != "" then
      .spec.access.clientTokenBodyCeiling = 16384 |
      .spec.access.bootstrapMint = {
        signingKeySecretRef:{name:"kaname-ci-bootstrap",key:"private-key-pem"},
        publicKeySHA256:$pin,allowedClientSANs:["spiffe://kaname.example.test/ns/kaname/sa/kaname-ci-bootstrap"]} |
      .spec.tls.certificates |= (reduce ["internal-grpc","public-rest","registry-token","metrics"][] as $role
        (.; .[$role].dnsNames = ["localhost"]))
    else . end'
}

api_pods_for_current_revision() {
  local uid=$1 deployment=${2:-} pod_revision
  local -a timeout_args=()
  if [[ -n ${3:-} ]]; then timeout_args=(--request-timeout="$3"); fi
  if [[ -z $deployment ]]; then
    deployment=$(kn get deploy/kaname-api -o json) || return
  fi
  jq -e --arg uid "$uid" '
    if any(.metadata.ownerReferences[]?; .kind == "KanameInstallation" and .uid == $uid and .controller)
    then true else error("The API Deployment is not owned by the current KanameInstallation") end' <<< "$deployment" >/dev/null || return
  pod_revision=$(jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"] //
    error("The API Pod template has no installation revision")' <<< "$deployment") || return
  kn "${timeout_args[@]}" get pod -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
    jq -c --arg revision "$pod_revision" '
      .items |= map(select(.metadata.deletionTimestamp == null and
        .metadata.annotations["install.kaname.cloud/revision"] == $revision))'
}

assert_api_deployment() {
  local image=$1 replicas=$2 deployment=$3
  jq -e --arg image "$image" --argjson replicas "$replicas" '
    .status as $status |
    if (.spec.replicas != $replicas or .metadata.generation != $status.observedGeneration or
      any($status.replicas, $status.updatedReplicas, $status.readyReplicas, $status.availableReplicas; . != $replicas)) then
      error("The current API Deployment did not complete its rollout to \($replicas) updated, ready and available replicas")
    elif any(.spec.template.spec.containers[]; .name == "kaname" and .image == $image) then true
    else error("The API Deployment template does not use the expected image reference") end' <<< "$deployment" >/dev/null
}

assert_api_pods() {
  local image=$1 replicas=$2 pods=$3 reported_image=$4 expected_revision=${5:-$revision} installation_name=${6:-kaname} pod
  jq -e --arg image "$image" --argjson replicas "$replicas" --arg profile "$scenario" --arg reported_image "$reported_image" --arg installation "$installation_name" '
    def require($check; $message): if $check then . else error($message) end;
    def read_only_mount($name): any(.volumeMounts[]?; .name == $name and .readOnly == true);
    def no_migration_mount: all(.volumeMounts[]?; .name != "migration-database");
    def has_authn_marker: .metadata.labels["install.kaname.cloud/instance"] as $uid |
      any(.spec.volumes[]?; .name == "authn-ready" and .secret.secretName == ($installation + "-authn") and
        .secret.items == [{key:("ready-" + $uid),path:"ready"}]);
    .items |
    require(length == $replicas; "Expected \($replicas) current API Pods, found \(length)") |
    ([.[].spec.nodeName | strings | select(length > 0)] | unique | length) as $nodes |
    require($nodes == $replicas; "Expected current API Pods on \($replicas) distinct nodes, found \($nodes)") |
    all(.[];
      . as $pod |
      ([.status.containerStatuses[]? | select(.name == "kaname" and .ready) | .imageID] | first) as $image_id |
      require(any(.status.conditions[]?; .type == "Ready" and .status == "True") and ($image_id | type == "string" and length > 0);
        "A current API Pod is not ready with a reported image ID") |
      require($image_id == $reported_image; "The KanameInstallation image ID differs from a ready API Pod") |
      require(all("db-check", "initialize-db"; . as $name |
        any($pod.status.initContainerStatuses[]?; .name == $name and .state.terminated.exitCode == 0));
        "A database init container did not exit successfully") |
      require(all("db-check", "initialize-db"; . as $name |
        any($pod.status.initContainerStatuses[]?; .name == $name and .imageID == $image_id));
        "A database init container reports a different image ID from Kaname") |
      require(.spec.serviceAccountName == ($installation + "-api") and .spec.automountServiceAccountToken == false and
        any(.spec.volumes[]?; .name == "db-check" and .emptyDir.medium == "Memory") and
        (if $profile == "external-csi" or $profile == "own" then all(.spec.volumes[]?; .name != "authn-ready") else has_authn_marker end);
        "A current API Pod has unexpected service account or database check volumes") |
      ([.spec.initContainers[]?.name] == ["install-launcher", "db-check", "initialize-db"]) and
      all(.spec.initContainers[]; .restartPolicy == null) and
      (.spec.initContainers[0] | no_migration_mount) and
      (.spec.initContainers[1] | .image == $image and
        .command == ["/run/kaname/tools/kaname-launch", "check-runtime"] and
        ([.volumeMounts[].name] | sort) == ["database", "db-check", "tools", "trust"] and
        all(.volumeMounts[];
          if .name == "db-check" then .mountPath == "/run/kaname/db-check" and .readOnly != true
          else .readOnly == true end)) and
      (.spec.initContainers[2] | .image == $image and
        any(.volumeMounts[]?; .name == "db-check" and .mountPath == "/run/kaname/db-check" and .readOnly == true) and
        read_only_mount("migration-database") and read_only_mount("role-writer") and
        all(.volumeMounts[]; .name != "database" and .name != "authn") and
        (if $profile == "external-csi" or $profile == "own" then all(.volumeMounts[]; .name != "authn-ready")
         else read_only_mount("authn-ready") end)) and
      all(.spec.containers[]; no_migration_mount) and
      any(.spec.containers[]; .name == "kaname" and .image == $image and
        read_only_mount("database") and read_only_mount("role-writer"))) |
    require(.; "A current API Pod has unexpected init order, image references, commands or mounts")' <<< "$pods" >/dev/null || return
  for pod in $(jq -r '.items[].metadata.name' <<< "$pods"); do
    if [[ $(kn exec "$pod" -c kaname -- cat /etc/kacho/image-revision) != "$expected_revision" ]]; then
      echo 'A current API container did not report the expected build revision' >&2
      return 1
    fi
  done
}

assert_no_installation_jobs() {
  local uid=$1 jobs rc
  local -a timeout_args=()
  if [[ -n ${2:-} ]]; then timeout_args=(--request-timeout="$2"); fi
  jobs=$(kn "${timeout_args[@]}" get jobs -o json) || { rc=$?; echo 'provenance: jobs-read' >&2; return "$rc"; }
  jq -e --arg uid "$uid" '
    (.items | type == "array") and all(.items[];
      .metadata.name != "kaname-db-check" and
      .metadata.labels["install.kaname.cloud/instance"] != $uid and
      all(.metadata.ownerReferences[]?; .uid != $uid))' <<< "$jobs" >/dev/null ||
    { rc=$?; echo 'provenance: installation-job' >&2; return "$rc"; }
}

binding_profile_pods() {
  local deployment=$1 pods=$2
  jq -er --arg mode "$binding_authority_mode" --arg operator "$operator_image" --argjson pods "$pods" '
    def env($name): [.env[]? | select(.name==$name)];
    def writer: env("KANAME_OPERATION_WRITER_BINDING") |
      if length==1 and .[0].valueFrom==null and (.[0].value | type=="string" and test("^[a-f0-9]{64}$"))
      then .[0].value else null end;
    def launch_contract($binding):
      .initContainers[0] as $install | .initContainers[2] as $init |
      (.containers | map(select(.name=="kaname"))) as $apps |
      $install.image==$operator and $install.command==["/kaname-launch","install","/run/kaname/tools/kaname-launch"] and
      $init.command==["/run/kaname/tools/kaname-launch","initialize"] and
      ($init | env("KANAME_INITIALIZER_AUTHORITY_MODE")) ==
        (if $mode=="FULL" then [{name:"KANAME_INITIALIZER_AUTHORITY_MODE",value:"FULL"}] else [] end) and
      ($init | writer)==$binding and
      ($apps | length)==1 and ($apps[0] | writer)==$binding and
      ($apps[0].command==["/run/kaname/tools/kaname-launch","serve","/usr/local/bin/kaname","serve"]) and
      ($apps[0] | env("KANAME_CONFIG_PATH"))==[{name:"KANAME_CONFIG_PATH",value:"/etc/kaname/config.yaml"}] and
      .enableServiceLinks==false and all((.containers[]?, .initContainers[]?); (.envFrom // [])==[] and
        all(.env[]?; (.name | startswith("KANAME_AUTHORITY_PROTOCOL") or startswith("KANAME_LOGGER")) | not) and
        (.name=="initialize-db" or (env("KANAME_INITIALIZER_AUTHORITY_MODE") | length)==0));
    .spec.template.spec as $template |
    ($template.initContainers[2] | writer) as $binding |
    select($binding!=null) |
    select($template | launch_contract($binding)) |
    select(($pods.items | length)>0 and
      ($pods.items | all(.[]; .metadata.uid | type=="string" and length>0)) and
      ($pods.items | map(.metadata.uid) | unique | length)==($pods.items | length) and
      all($pods.items[]; (.spec | launch_contract($binding)) and
        ([.status.initContainerStatuses[] | select(.name=="install-launcher" and .state.terminated.exitCode==0
           and (.imageID | strings | length>0))] | length)==1 and
        ([.status.initContainerStatuses[] | select(.name=="initialize-db") | .state.terminated.message | fromjson]
         | length==1 and .[0].deliveryState=="leased" and .[0].responseReviewPending==false))) |
    $binding' <<< "$deployment"
}

assert_binding_authority_profile() {
  local installation=$1 deployment=$2 pods=$3 uid=$4 binding pod expected served_block launcher operator_id
  jq -e --arg mode "$binding_authority_mode" '
    .spec.authorityProtocol.mode==$mode and .spec.diagnostics.bindingTiming==true and
    .spec.replicas==1 and .spec.maxReplicas==5 and
    .spec.postgres.provider=="CloudNativePG" and .spec.postgres.database=="kaname" and
    .spec.postgres.cloudNativePG.cluster.instances==1 and
    .spec.postgres.cloudNativePG.cluster.postgresql.maxConnections==128 and
    .spec.postgres.tls.sslMode=="verify-full" and
    .status.databaseEndpoint=="kaname-pg-rw.kaname.svc:5432" and
    .status.previousProcessesChallenge==null and
    .metadata.annotations["install.kaname.cloud/previous-processes-isolated"]==null and
    (.metadata.generation as $g |
      [.status.conditions[]? | select(.type=="DeliveryReady")]|length==1 and
      .[0].observedGeneration==$g and .[0].status=="True")' <<< "$installation" >/dev/null ||
    { echo 'provenance: clean authority installation' >&2; return 1; }
  binding=$(binding_profile_pods "$deployment" "$pods") ||
    { echo 'provenance: clean authority launcher and Pod specification' >&2; return 1; }
  [[ $binding =~ ^[0-9a-f]{64}$ ]] || return 1
  operator_id=$(kn --request-timeout=10s get pods -l app.kubernetes.io/name=kaname-installation-operator -o json |
    jq -er --arg image "$operator_image" '
      [.items[] | select(.metadata.deletionTimestamp==null and
        any(.spec.containers[]; .name=="operator" and .image==$image)) |
        .status.containerStatuses[]? | select(.name=="operator" and .ready) | .imageID] |
      select(length==1) | .[0] | strings | select(length>0)') || return
  jq -e --arg id "$operator_id" '
    all(.items[]; any(.status.initContainerStatuses[]; .name=="install-launcher" and .imageID==$id))' <<< "$pods" >/dev/null ||
    { echo 'provenance: launcher image differs from the ready operator' >&2; return 1; }
  expected='  participation: participant'
  if [[ $binding_authority_mode = FULL ]]; then
    expected=$'  full-semantics: true\n'"$expected"
  fi
  pod=$(jq -er '.items | select(length==1) | .[0].metadata.name | strings | select(length>0)' <<< "$pods") || return
  served_block=$(kn --request-timeout=15s exec "$pod" -c kaname -- cat /etc/kaname/config.yaml |
    awk '/^authority-protocol:$/ {blocks++; active=1; next}
      /^[^ ]/ {active=0} active {print} END {if (blocks != 1) exit 1}') || return
  [[ $served_block = "$expected" ]] || { echo 'provenance: authority protocol of serving container' >&2; return 1; }
  served_block=$(kn --request-timeout=15s exec "$pod" -c kaname -- cat /etc/kaname/config.yaml |
    awk '/^logger:$/ {blocks++; active=1; next}
      /^[^ ]/ {active=0} active {print} END {if (blocks != 1) exit 1}') || return
  [[ $served_block = $'  binding-timing: true\n  level: INFO' ]] ||
    { echo 'provenance: binding timing of serving container' >&2; return 1; }
  launcher=$(kn --request-timeout=15s logs "$pod" -c initialize-db |
    awk '/^Preparing Kaname .* authority$/ || /^PostgreSQL initialization complete$/') || return
  [[ $launcher = "Preparing Kaname $binding_authority_mode authority"$'\nPostgreSQL initialization complete' ]] ||
    { echo 'provenance: confirmed authority preparation in launcher' >&2; return 1; }
  pg_verify_binding_authority "$uid" "$binding" || return
  stamp "Verified $binding_authority_mode in the serving Pod, launcher and PostgreSQL"
}

provenance_condition_snapshot() {
  jq -c '
    def allowed_reason:
      if IN("Ready","RuntimeVerified","Migrated","TLSConfigured","CertificatesPending",
        "RolloutPending","ImagePending","DatabaseCheckPending","DatabaseCheckRequired",
        "InitializationPending","DeliveryEvidencePending","Pruning","DatabaseCheckFailed",
        "UnexpectedRuntimeIdentity","InitializationFailed","RestoreReviewRequired","KeyRecoveryRequired",
        "ResourceConflict","DependencyMissing","DatabaseObjectsPending","ClusterPending",
        "RolloutFailed","CertificatesFailed","PostgreSQLFailed","MigrationsFailed","DeliveryFailed",
        "PreviousProcessesUnconfirmed","PreviousMigrationPending","DeliveryPaused",
        "LeasedDelivery","LegacyDelivery","DeliveryDraining","DeliveryHandoff")
      then . else "unrecognized" end;
    def rollout_failure:
      if type != "string" then "unknown"
      elif . == "ready replicas are running different image digests" then "different_images"
      elif . == "resource is being deleted" then "deleting"
      elif contains("the object has been modified") then "version_conflict"
      elif contains("context deadline exceeded") then "timeout"
      elif contains("already exists") then "already_exists"
      else "unknown" end;
    def generation: if type=="number" then . else null end;
    {generation:(.metadata.generation | generation), conditions:[
      .status.conditions[]? | objects |
      select(.type | IN("Ready","DatabaseReady","MigrationsReady","DeliveryReady","CertificatesReady")) |
      {type, status:(.status | if IN("True","False","Unknown") then . else "invalid" end),
        reason:(.reason | allowed_reason), observedGeneration:(.observedGeneration | generation)}
      + (if .type == "Ready" and .reason == "RolloutFailed" then
           {rollout_failure:(.message | rollout_failure)}
         else {} end)]}' <<< "$1" >&2
}

assert_provenance() {
  local installation=${1:-} deployment=${2:-} pods=${3:-} uid reported_image rc
  if [[ -z $installation ]]; then
    installation=$(kn get kanameinstallation/kaname -o json) ||
      { rc=$?; echo 'provenance: installation-read' >&2; return "$rc"; }
  fi
  # Diagnose the exact read used for acceptance. A later GET can already
  # describe a different reconciliation. Never print the installation.
  uid=$(jq -er '.metadata.uid | strings | select(length > 0)' <<< "$installation") ||
    { rc=$?; echo 'provenance: installation-uid' >&2; return "$rc"; }
  reported_image=$(jq -er '
    .metadata.generation as $generation |
    if ($generation | type) != "number" or $generation < 1 or .status.observedGeneration != $generation then
      error("provenance: installation-generation")
    elif (.status.inventory | type) != "array" or any(.status.inventory[]; .kind == "Job") then
      error("provenance: inventory-job")
    else . end |
    reduce ("DatabaseReady", "MigrationsReady", "Ready") as $condition (.;
      [.status.conditions[]? | select(.type == $condition)] as $matches |
      if ($matches | length) != 1 or $matches[0].status != "True" or $matches[0].observedGeneration != $generation
      then error("provenance: \($condition) at generation \($generation)")
      else . end) |
    if (.status.image | type) == "string" and (.status.image | length) > 0 then .status.image
    else error("provenance: installation-image") end' <<< "$installation") ||
    { rc=$?; provenance_condition_snapshot "$installation"; return "$rc"; }
  if [[ -z $deployment ]]; then
    deployment=$(kn get deploy/kaname-api -o json) ||
      { rc=$?; echo 'provenance: deployment-read' >&2; return "$rc"; }
  fi
  assert_api_deployment "$product_image" "$api_replicas" "$deployment" ||
    { rc=$?; echo 'provenance: deployment' >&2; return "$rc"; }
  if [[ -z $pods ]]; then
    pods=$(api_pods_for_current_revision "$uid" "$deployment") ||
      { rc=$?; echo 'provenance: pods-read' >&2; return "$rc"; }
  fi
  assert_api_pods "$product_image" "$api_replicas" "$pods" "$reported_image" ||
    { rc=$?; echo 'provenance: pods' >&2; return "$rc"; }
  assert_no_installation_jobs "$uid" || return
  if [[ -n ${binding_authority_mode:-} ]]; then
    assert_binding_authority_profile "$installation" "$deployment" "$pods" "$uid" || return
  fi
  if [[ $profile = cnpg* ]]; then
    local replicas=1
    if [[ $profile = cnpg-ha ]]; then replicas=3; fi
    kn get cluster.postgresql.cnpg.io/kaname-pg -o json | jq -e --argjson replicas "$replicas" '
      .spec.instances == $replicas and .status.readyInstances == $replicas and
      (.status.currentPrimary | type == "string" and length > 0)' >/dev/null ||
        { rc=$?; echo 'provenance: cnpg-cluster' >&2; return "$rc"; }
    kn get pod -l cnpg.io/cluster=kaname-pg -o json | jq -e --argjson replicas "$replicas" '
      ([.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .spec.nodeName] | unique | length) == $replicas' >/dev/null ||
        { rc=$?; echo 'provenance: cnpg-nodes' >&2; return "$rc"; }
  else
    local cnpg_crd
    cnpg_crd=$(k get crd/clusters.postgresql.cnpg.io --ignore-not-found -o name) ||
      { rc=$?; echo 'provenance: cnpg-crd-read' >&2; return "$rc"; }
    if [[ -n $cnpg_crd ]]; then echo 'provenance: cnpg-crd' >&2; return 1; fi
  fi
  if [[ $profile = external-csi ]]; then
    local fallback
    jq -e --argjson credentials "$(jq -c '.spec.postgres.credentials' <<< "$installation")" '
      def mounted($volume; $source): any(.volumes[];
        .name == $volume and
        (if $source.secret then .secret.secretName == $source.secret.name
         else .csi.driver == "secrets-store.csi.k8s.io" and .csi.readOnly == true and
           .csi.volumeAttributes.secretProviderClass == $source.secretsStoreCSI.name end));
      all(.items[]; .spec | mounted("authn"; {secretsStoreCSI:{name:"kaname-app-authn"}}) and
        mounted("database"; $credentials.runtime.source) and mounted("migration-database"; $credentials.migrator.source) and
        mounted("role-writer"; $credentials.roleWriter.source) and
        ([.volumes[] | select(.csi.driver == "csi.cert-manager.io")] | length) == 9)' <<< "$pods" >/dev/null ||
      { rc=$?; echo 'provenance: csi-mounts' >&2; return "$rc"; }
    fallback=$(kn get secrets kaname-runtime kaname-migrator kaname-role-writer --ignore-not-found -o name) ||
      { rc=$?; echo 'provenance: csi-fallback-read' >&2; return "$rc"; }
    if [[ -n $fallback ]]; then echo 'provenance: csi-fallback' >&2; return 1; fi
  fi
  jq -c '{generation:.metadata.generation,readyReplicas:.status.readyReplicas,image:.status.image,
    phases:[.status.conditions[] | {type,reason,status,lastTransitionTime}]}' <<< "$installation" || return
  stamp 'Verified database init container order, completion, and image provenance in all current Pods, with no installation Jobs'
}

install() {
  local topology=standard
  local -a deps=()
  case "$scenario" in
    own) deps=(cnpg-pki) ;;
    cnpg) deps=(with-cert-csi) ;;
    cnpg-ha) topology=ha; deps=(cnpg-only) ;;
    external) deps=(without-cnpg) ;;
    external-csi) deps=(without-cnpg with-csi) ;;
  esac
  "$fixtures/platform.sh" create "$cluster" "$config" "$topology" || return 75
  stamp 'Starting prerequisite installation'
  "$fixtures/platform.sh" install "$cluster" "$config" "${deps[@]}" || return 75
  deploy
}

installation_failure() {
  local rc=$1
  if [[ $rc != 0 && $rc != 75 && -f $config ]] &&
     kn --request-timeout=10s get pods -o json | jq -e '
       any(.items[] | (.status.initContainerStatuses[]?, .status.containerStatuses[]?);
           .state.waiting.reason == "ImagePullBackOff" or .state.waiting.reason == "ErrImagePull")' >/dev/null; then
    echo 'Kind could not fetch a required container image' >&2
    exit 75
  fi
  exit "$rc"
}

deploy() {
  local external_database='' initial_installation uid generation
  assert_kind_context
  if [[ -n $binding_authority_mode ]]; then
    # Each P12 image must have its own OCI import index in the runtime.
    kind load docker-image --name "$cluster" "$product_image" || return 75
    kind load docker-image --name "$cluster" "$operator_image" || return 75
  else
    kind load docker-image --name "$cluster" "$product_image" "$operator_image" || return 75
  fi
  k apply -f "$repo/operator/config/namespace.yaml"
  install_support
  if [[ $profile = external* ]]; then
    install_external_postgres
    if [[ -f $repo/internal/migrations/20261228044326_operation_execution.sql ]]; then
      external_database=$(pg_wait 30 'the original empty external database' external_cold_database) || return
    fi
  fi
  stamp 'Applying native operator manifests'
  install_operator
  case "$scenario" in
    cnpg) pg_pause_controller ;;
    external) pg_verify_preflight ;;
    external-csi) pg_lock_start ;;
  esac
  stamp 'Applying KanameInstallation'
  if [[ -n $binding_authority_mode ]]; then
    prepare_clean_own_keys || return
    installation | kn create -f - || return
  elif [[ -n $external_database ]]; then
    initial_installation=$(installation | kn apply --server-side -f - -o json) || return
    uid=$(jq -er '.metadata.uid | strings | select(test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"))' <<< "$initial_installation") || return
    generation=$(jq -er '.metadata.generation | numbers | select(.>0)' <<< "$initial_installation") || return
  else
    installation | kn apply --server-side -f -
  fi
  case "$scenario" in
    own) if [[ -z $binding_authority_mode ]]; then prepare_own_identities; fi ;;
    cnpg) pg_resume_controller ;;
    external)
      if [[ -n $external_database ]]; then prepare_external_operation "$uid" "$generation" "$external_database"; fi ;;
    external-csi)
      pg_expect_missing_mount kaname kaname-runtime
      k apply -f "$fixtures/product-csi.yaml"
      pg_lock_verify "$external_database" "${uid:-}" "${generation:-}" ;;
  esac
  kn wait --for=condition=Ready kanameinstallation/kaname --timeout=12m
  kn rollout status deploy/kaname-api --timeout=2m
  if [[ $profile = external ]]; then
    test "$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')" = "$pg_preflight_uid"
    stamp 'Corrected the original installation in place and started both API replicas'
  fi
  assert_provenance
  pg_verify_admission
  pg_verify_database
  verify_initial_tls
  kn apply -f "$fixtures/public-edge.yaml"
  kn rollout status deploy/kaname-ci-edge --timeout=3m
  if [[ -n $binding_authority_mode ]]; then
    verify_binding_authority_edge
  fi
}

wait_current_installation() {
  local uid=$1 name=${2:-kaname} generation current attempt
  generation=$(kn get "kanameinstallation/$name" -o 'jsonpath={.metadata.generation}')
  for ((attempt=0; attempt<120; attempt++)); do
    assert_no_installation_jobs "$uid"
    current=$(kn get "kanameinstallation/$name" -o json)
    if jq -e --arg uid "$uid" --argjson generation "$generation" '
      .metadata.uid == $uid and .metadata.generation == $generation and .status.observedGeneration == $generation and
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
  local uid database keys custom_image metrics_source deployment override_pods reported_image release_id override_id
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  database=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.metadata.uid}')
  keys=$(kn get secret/kaname-authn -o 'jsonpath={.metadata.uid}')
  pg_admin "CREATE TABLE public.kaname_ci_upgrade (value text PRIMARY KEY);
    INSERT INTO public.kaname_ci_upgrade VALUES ('$revision');"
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
  stamp 'Starting the API image override at one replica'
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
  deployment=$(kn get deploy/kaname-api -o json)
  assert_api_deployment "$custom_image" 1 "$deployment"
  # Docker identifies the alias's image config. Kubernetes reports the running
  # image ID, which can use a repository digest after a Kind import.
  release_id=$(docker image inspect --format '{{.Id}}' "$product_image")
  override_id=$(docker image inspect --format '{{.Id}}' "$custom_image")
  if [[ -z $release_id || $override_id != "$release_id" ]]; then
    echo 'The override tag does not refer to the loaded release image in Docker' >&2
    return 1
  fi
  reported_image=$(kn get kanameinstallation/kaname -o 'jsonpath={.status.image}')
  override_pods=$(api_pods_for_current_revision "$uid" "$deployment")
  assert_api_pods "$custom_image" 1 "$override_pods" "$reported_image"
  assert_no_installation_jobs "$uid"

  stamp 'Restoring the release API image and two replicas'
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
  test "$(pg_admin "SELECT value FROM public.kaname_ci_upgrade")" = "$revision"
  stamp 'Restored drift and verified an image rollout, pruning, and unchanged PostgreSQL and key identities'
  pg_verify_migrations
  pg_verify_cluster_ref
  pg_verify_retention
}

source "$fixtures/port-forward.sh"

product_tests() (
  local mailbox edge edge_port login response
  local edge_env="$work/edge-environment.json" probe_dir
  forwards=()
  trap cleanup_forwards EXIT
  assert_kind_context
  assert_provenance
  # The restore and signing probes use the original creator. A later TLS
  # or credential check registers another user and owns only its own file.
  if [[ ${1:-} == edge-only ]]; then
    probe_dir=$(mktemp -d "$work/edge-only.XXXXXXXX") || return
    edge_env="$probe_dir/environment.json"
    trap 'cleanup_forwards; rm -f -- "$edge_env"; rmdir -- "$probe_dir"' EXIT
  fi
  mkdir -p "$work/pki"
  public_bundle > "$work/pki/ca.crt"
  kn get secret kaname-ci-edge-client -o 'jsonpath={.data.tls\.crt}' | base64 -d > "$work/pki/edge.crt"
  kn get secret kaname-ci-edge-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$work/pki/edge.key"
  forward kaname-ci-mail 8025; mailbox="http://127.0.0.1:$forward_port"
  forward kaname-ci-edge 443 8443; edge_port=$forward_port; edge="https://localhost:$edge_port"
  local random_user
  random_user=$(openssl rand -hex 8)
  KANAME_STAND_LANE_EMAIL="kind-$random_user@kaname.example.test"
  KANAME_STAND_LANE_PASSWORD=$(openssl rand -hex 32)
  export KANAME_STAND_LANE_EMAIL KANAME_STAND_LANE_PASSWORD
  python3 "$repo/tests/authz-fixtures/seed_login_lane.py" \
    --base-url "$edge" --pki "$work/pki" --mailbox-url "$mailbox" --env-file "$edge_env"
  PYTHONDONTWRITEBYTECODE=1 python3 "$fixtures/owner-session.py" --base-url "$edge" --ca "$work/pki/ca.crt"
  response=$(curl -sS --max-time 10 --cacert "$work/pki/ca.crt" -o /dev/null -w '%{http_code}' \
    --noproxy kaname.example.test --resolve "kaname.example.test:$edge_port:127.0.0.1" \
    "https://kaname.example.test:$edge_port/iam/v1/accounts/acc0000000000000000")
  [[ $response = 401 ]]
  response=$(curl -sS --max-time 10 --cacert "$work/pki/ca.crt" -o /dev/null -w '%{http_code}' "$edge/readyz")
  [[ $response = 404 ]]
  stamp 'User registered, verified email and signed in through the HTTPS edge; anonymous Account.Get and diagnostics denied'
  if [[ ${1:-} = edge-only ]]; then return 0; fi
  forward kaname-internal 9100; login="https://localhost:$forward_port"
  python3 "$repo/tests/authz-fixtures/seed_login_lane.py" --base-url "$login" --pki "$work/pki" --mailbox-url "$mailbox"
  PYTHONDONTWRITEBYTECODE=1 python3 "$fixtures/product-folders.py" "$work/pki" "$work"
)

diagnostics() {
  [[ -f $config ]] || return 0
  assert_kind_context
  kn get kanameinstallation -o json | jq -c '.items[] | {name:.metadata.name,generation:.metadata.generation,conditions:.status.conditions}' || true
  if [[ $profile != cnpg-ha ]]; then
    kn get certificate,issuer -o 'custom-columns=NAME:.metadata.name,READY:.status.conditions[*].status,REASON:.status.conditions[*].reason' || true
  fi
  kn get deploy,pod,job -o 'custom-columns=NAME:.metadata.name,PHASE:.status.phase,READY:.status.readyReplicas,REASONS:.status.conditions[*].reason' || true
  if [[ $profile = cnpg* ]]; then
    kn get clusters.postgresql.cnpg.io,databases.postgresql.cnpg.io,databaseroles.postgresql.cnpg.io,pvc || true
  else
    k -n kaname-external-db get deployment,pod,svc,pvc || true
  fi
  kn get pod -l install.kaname.cloud/workload=api -o json | jq -c '.items[] |
    {name:.metadata.name,init:[.status.initContainerStatuses[]? | {name,restartCount,
      reason:(.state.waiting.reason // .state.terminated.reason),code:(.state.terminated.exitCode // .lastState.terminated.exitCode)}]}' || true
}

source "$fixtures/stand-pki.sh"
source "$fixtures/binding-clients.sh"
source "$fixtures/binding-distribution.sh"
source "$fixtures/own-identities.sh"
source "$fixtures/tls-existing.sh"
source "$fixtures/tls-checks.sh"
source "$fixtures/pg-checks.sh"
source "$fixtures/pg-credentials.sh"
source "$fixtures/pg-preflight.sh"
source "$fixtures/pg-lock.sh"
source "$fixtures/pg-operation-owner.sh"
source "$fixtures/pg-operation-restore.sh"
source "$fixtures/pg-operation-ha.sh"
source "$fixtures/pg-ha.sh"
source "$fixtures/pg-mixed.sh"
# shellcheck source=operator/test/kind/pg-target-project-upgrade.sh
source "$fixtures/pg-target-project-upgrade.sh"
source "$fixtures/pg-legacy.sh"
source "$fixtures/pg-invitation.sh"
source "$fixtures/pg-operation-upgrade.sh"
source "$fixtures/pg-role-outputs.sh"
source "$fixtures/pg-ref.sh"
source "$fixtures/pg-restore.sh"
source "$fixtures/pg-rebind.sh"

case "${1:-}" in
  install)
    # Preserve the runner's third outcome for unavailable infrastructure.
    # A rejected CR, failed migration or application assertion is a product error.
    trap 'installation_failure "$?"' EXIT
    install
    trap - EXIT
    ;;
  deploy) deploy ;;
  binding-distribution|binding-throughput)
    [[ $scenario = own && ${KANAME_BINDING_LOAD:-} = true ]]
    assert_kind_context
    test "$(pg_admin "SELECT current_setting('max_connections')::int = 128
      AND current_setting('max_connections')::int - current_setting('superuser_reserved_connections')::int
       - current_setting('reserved_connections')::int >= 114;")" = t
    if [[ $1 = binding-throughput ]]; then
      binding_throughput "$repo/tests/newman/environments/local.postman_environment.json"
    else
      binding_distribution "$repo/tests/newman/environments/local.postman_environment.json"
    fi
    ;;
  assert) assert_kind_context; assert_provenance ;;
  bundle) assert_kind_context; public_bundle ;;
  test)
    product_tests
    if [[ $profile = external ]]; then
      pg_rotate_passwords
      pg_record_external
    fi
    stamp 'Starting TLS lifecycle checks on the tested installation'
    verify_tls_lifecycle test
    case "$profile" in
      cnpg-ha) pg_verify_ha ;;
      external) pg_verify_restore ;;
      external-csi) pg_verify_credential_switches ;;
    esac
    ;;
  lifecycle) verify_lifecycle ;;
  mixed-version) pg_verify_mixed_version ;;
  target-project-upgrade) pg_verify_target_project_upgrade ;;
  legacy-upgrade) pg_verify_legacy_upgrade ;;
  invitation-upgrade) pg_verify_invitation_upgrade ;;
  role-output-upgrade) pg_verify_role_output_upgrade ;;
  tls) verify_tls_lifecycle ;;
  diagnostics) diagnostics ;;
  manifest) installation ;;
  *) echo "Usage: $0 install|deploy|assert|bundle|test|binding-distribution|binding-throughput|lifecycle|mixed-version|target-project-upgrade|legacy-upgrade|invitation-upgrade|role-output-upgrade|tls|diagnostics|manifest" >&2; exit 2 ;;
esac
