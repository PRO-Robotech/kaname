#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh. Start and stop the Pod in the same fixture shell.
# shellcheck disable=SC2154

declare -A pg_operation_owner_pods

pg_operation_owner_name() {
  [[ $1 =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ && ${#1} -le 63 ]]
}

pg_operation_owner_context() {
  [[ (${profile:-} = external || ${profile:-} = cnpg-ha) &&
    ${revision:-} =~ ^[a-f0-9]{40}$ && ${product_image:-} = "kaname:$revision" ]] &&
    assert_kind_context
}

pg_operation_owner_manifest() {
  local installation=$1 name=$2 current=$3
  jq -ce --arg installation "$installation" --arg name "$name" --arg profile "$profile" \
    --arg image "$product_image" --arg revision "$revision" --arg external_host "$pg_host" --argjson current "$current" '
    def require($check; $why): if $check then . else error($why) end;
    def uid: strings | test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$");
    def volume($name): [.volumes[] | select(.name==$name)] | select(length==1) | .[0];
    def mount($name; $path): [.volumeMounts[] | select(.name==$name)] |
      select(length==1) | .[0] | select(.mountPath==$path and .readOnly==true and .subPath==null and .subPathExpr==null);
    $current.metadata.uid as $uid | $current.metadata.generation as $generation | $current.spec.postgres as $pg |
    require($current.metadata.name==$installation and $current.metadata.namespace=="kaname" and
      ($uid|uid) and $current.metadata.deletionTimestamp==null and ($generation|numbers|.>0) and
      $current.status.observedGeneration==$generation and $pg.tls.sslMode=="verify-full" and
      ($pg.database|strings|test("^[a-z_][a-z0-9_]{0,62}$")); "expected the current fixture installation and verify-full") |
    (if $profile=="external" then
       {host:$pg.endpoint.host,port:($pg.endpoint.port // 5432),secret:$pg.credentials.migrator.source.secret.name} |
       select($pg.provider=="External" and .host==$external_host and (.port==6432 or .port==6433) and
         .secret!=null and $pg.credentials.migrator.source.secretsStoreCSI==null)
     else
       {host:($installation+"-pg-rw.kaname.svc"),port:5432,secret:($installation+"-pg-app")} |
       select($pg.provider=="CloudNativePG" and $pg.cloudNativePG.cluster!=null and
         $pg.cloudNativePG.clusterRef==null and $pg.roles.migrator=="kaname_migrator")
     end) as $db |
    require($current.status.databaseEndpoint==($db.host+":"+($db.port|tostring)); "fixture writer endpoint changed") |
    require(.metadata.namespace=="kaname" and .metadata.name==($installation+"-api") and
      (.metadata.uid|uid) and .metadata.deletionTimestamp==null and
      any(.metadata.ownerReferences[]?; .controller==true and .apiVersion=="install.kaname.cloud/v1alpha1" and
        .kind=="KanameInstallation" and .name==$installation and .uid==$uid) and
      (.spec.template.metadata.annotations["install.kaname.cloud/revision"]|strings|length>0);
      "expected the owned fixture Deployment") |
    .metadata.uid as $deployment |
    .spec.template.spec as $spec |
    ([$spec.initContainers[] | select(.name=="initialize-db")] | select(length==1) | .[0]) as $init |
    [{name:"KANAME_PG_HOST",value:$db.host},{name:"KANAME_PG_PORT",value:($db.port|tostring)},
     {name:"KANAME_PG_DATABASE",value:$pg.database},{name:"KANAME_PG_ROOT_CA",value:"/run/kaname/trust/ca.crt"}] as $pg_env |
    require($spec.securityContext.runAsNonRoot==true and $init.securityContext.allowPrivilegeEscalation==false and
      ($init.securityContext.privileged // false)==false and $init.securityContext.readOnlyRootFilesystem==true and
      ($init.securityContext.capabilities.drop|index("ALL")!=null) and
      $init.image==$image and $init.command==["/run/kaname/tools/kaname-launch","initialize"] and
      ([$init.env[] | select(.name|startswith("KANAME_PG_"))] | sort_by(.name))==($pg_env | sort_by(.name)) and
      any($init.env[]; .name=="KANAME_INSTALLATION_UID" and .value==$uid);
      "expected the release initializer for this writer") |
    ($spec | volume("migration-database")) as $owner |
    ($spec | volume("trust")) as $trust |
    ($init | mount("migration-database"; "/run/kaname/postgres")) as $owner_mount |
    ($init | mount("trust"; "/run/kaname/trust")) as $trust_mount |
    require($owner.secret.secretName==$db.secret and ($owner.secret.optional // false)==false and
      ($owner.secret.items|sort_by(.path))==[{key:"password",path:"password"},{key:"username",path:"username"}] and
      ($trust.secret.secretName|strings|length>0) and ($trust.secret.optional // false)==false and
      ([$trust.secret.items[].path]==["ca.crt"]);
      "expected the owner and CA Secret projections") |
    {apiVersion:"v1",kind:"Pod",metadata:{name:$name,namespace:"kaname",
      labels:{"kaname.cloud/kind-fixture":"operation-owner"},
      annotations:{"kaname.cloud/kind-installation-uid":$uid,"kaname.cloud/kind-deployment-uid":$deployment,
        "kaname.cloud/kind-image-revision":$revision}},
     spec:{restartPolicy:"Never",activeDeadlineSeconds:900,terminationGracePeriodSeconds:5,
       automountServiceAccountToken:false,enableServiceLinks:false,securityContext:$spec.securityContext,
       volumes:[$owner,$trust],
       containers:[{name:"migrator",image:$image,imagePullPolicy:$init.imagePullPolicy,
         command:["sleep","900"],securityContext:$init.securityContext,resources:$init.resources,
         env:($pg_env+[{name:"KANAME_KIND_OPERATION_OWNER_UID",valueFrom:{fieldRef:{fieldPath:"metadata.uid"}}}]),
         volumeMounts:[$owner_mount,($trust_mount | .mountPath="/run/kaname/trust/ca.crt" | .subPath="ca.crt")]}]}}'
}

# The short-lived Pod has no controller owner reference. Its public CA is
# bind-mounted at startup, so it can retain the verified trust after the
# source CR and its trust-bundle Secret are removed.
pg_operation_owner_start() {
  local installation=${1:-} name=${2:-} current deployment manifest created record pod
  pg_operation_owner_name "$installation" && pg_operation_owner_name "$name" || return 2
  [[ ! ${pg_operation_owner_pods[$name]+tracked} ]] || return 1
  pg_operation_owner_context || return
  current=$(kn --request-timeout=10s get "kanameinstallation/$installation" -o json) || return
  deployment=$(kn --request-timeout=10s get "deploy/$installation-api" -o json) || return
  manifest=$(pg_operation_owner_manifest "$installation" "$name" "$current" <<< "$deployment") || return
  created=$(kn --request-timeout=15s create -f - -o json <<< "$manifest") || return
  record=$(jq -ce --argjson manifest "$manifest" --arg cluster "$cluster" '
    .metadata | select(.name==$manifest.metadata.name and .namespace=="kaname" and
      .labels["kaname.cloud/kind-fixture"]=="operation-owner" and
      (.uid|strings|test("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")) and
      (.annotations as $observed | all($manifest.metadata.annotations | to_entries[]; $observed[.key]==.value))) |
    {uid,cluster:$cluster,annotations:$manifest.metadata.annotations}' <<< "$created") || return
  pg_operation_owner_pods[$name]=$record
  kn wait --for=condition=Ready "pod/$name" --timeout=90s >/dev/null || return
  pod=$(kn --request-timeout=10s get "pod/$name" -o json) || return
  pg_operation_owner_ready "$name" "$record" <<< "$pod" || return
  [[ $(kn --request-timeout=10s exec "$name" -c migrator -- cat /etc/kacho/image-revision) = "$revision" ]]
}

pg_operation_owner_match() {
  local name=$1 record=$2
  jq -e --arg name "$name" --argjson record "$record" --arg cluster "$cluster" '
    .metadata | .name==$name and .namespace=="kaname" and .uid==$record.uid and $record.cluster==$cluster and
    .labels["kaname.cloud/kind-fixture"]=="operation-owner" and
    (.annotations as $observed | all($record.annotations | to_entries[]; $observed[.key]==.value))' >/dev/null
}

pg_operation_owner_ready() {
  local name=$1 record=$2 pod
  pod=$(cat) || return
  pg_operation_owner_match "$name" "$record" <<< "$pod" || return
  jq -e --arg image "$product_image" '
    .metadata.deletionTimestamp==null and any(.status.conditions[]?; .type=="Ready" and .status=="True") and
    .spec.automountServiceAccountToken==false and .spec.initContainers==null and
    (.spec.containers | length==1 and .[0].name=="migrator" and .[0].image==$image)' <<< "$pod" >/dev/null
}

# Match complete CLI errors from cmd/migrator. kubectl may add one exit line.
# Discard arbitrary SQL and transport details. Match only known fixed messages.
pg_operation_owner_reason() {
  LC_ALL=C awk '
    BEGIN {
      code["Error: cannot connect to the reviewed PostgreSQL endpoint"]="endpoint-connect"
      code["Error: cannot configure the reviewed PostgreSQL endpoint"]="endpoint-config"
      code["Error: live transfer endpoint pinning requires a Pod IP and a single verify-full PostgreSQL host"]="endpoint-pinning"
      code["Error: the PostgreSQL server address differs from the pinned Pod IP"]="endpoint-mismatch"
      code["Error: operation transfer requires the database owner on the expected durable PostgreSQL server without prepared transactions"]="owner"
      code["Error: operation transfer requires the exact applied migration set"]="migration-set"
      code["Error: initialization, authority or operation writes are busy"]="busy"
      code["Error: record source WAL flush boundary: ERROR: canceling statement due to lock timeout (SQLSTATE 55P03)"]="boundary-lock-timeout"
      code["Error: lock migration ledger and operation authority: ERROR: could not obtain lock on relation \"operations\" (SQLSTATE 55P03)"]="operations-busy"
      code["Error: lock migration ledger and operation authority: ERROR: could not obtain lock on relation \"delivery_protocol\" (SQLSTATE 55P03)"]="delivery-busy"
      code["Error: operation transfer does not match the current protocol and receipt"]="state"
      code["Error: operation transfer review is stale or differs from this writer; inspect this endpoint again"]="review"
      code["Error: live operation transfer requires a synchronous PostgreSQL configuration"]="synchronous"
      code["Error: resolve outstanding audit and invitation deliveries on the source before sealing"]="delivery-in-flight"
      code["Error: source seal commit was not confirmed; check status on the original primary with the same seal"]="seal-commit-unconfirmed"
      code["Error: source boundary commit was not confirmed; check status on the original primary with the same seal"]="boundary-commit-unconfirmed"
    }
    NR==1 { reason=code[$0] }
    END {
      if (reason != "" && (NR==1 ||
          (NR==2 && ($0=="command terminated with exit code 1" || $0=="command terminated with exit code 75"))))
        print reason
    }'
}

pg_operation_owner_run() {
  local name=${1:-} record pod uid arg result reason rc=0
  pg_operation_owner_name "$name" || return 2
  shift
  [[ ${1:-} = transfer || ${1:-} = restore ]] || return 2
  for arg in "$@"; do
    case "$arg" in --dsn|--dsn=*) return 2 ;; esac
  done
  record=${pg_operation_owner_pods[$name]:-}
  [[ -n $record ]] && pg_operation_owner_context 2>/dev/null || return 1
  pod=$(kn --request-timeout=10s get "pod/$name" -o json 2>/dev/null) || return
  pg_operation_owner_ready "$name" "$record" 2>/dev/null <<< "$pod" || return
  uid=$(jq -er '.uid' 2>/dev/null <<< "$record") || return
  # Build the libpq DSN only inside the Pod with the mounted owner credentials,
  # as in pg_invitation_migrate. Each exec checks the Pod and build identity
  # again before using them. FD 3 carries the reply separately from the
  # allowlisted reason. Discard the reply if exec did not succeed.
  result=$(
    {
      reason=$(
        # shellcheck disable=SC2016
        kn --request-timeout=60s exec "$name" -c migrator -- sh -ec '
          [ "$KANAME_KIND_OPERATION_OWNER_UID" = "$1" ]
          [ "$(cat /etc/kacho/image-revision)" = "$2" ]
          shift 2
          quote() { sed "s/[\\\\$delimiter]/\\\\&/g"; }
          delimiter=$(printf "\047")
          user=$(quote < /run/kaname/postgres/username)
          password=$(quote < /run/kaname/postgres/password)
          [ "$user" = kaname_migrator ]
          export MIGRATOR_DSN="host=$KANAME_PG_HOST port=$KANAME_PG_PORT dbname=$KANAME_PG_DATABASE user=$user password=${delimiter}${password}${delimiter} sslmode=verify-full sslrootcert=$KANAME_PG_ROOT_CA search_path=kaname,public connect_timeout=5 application_name=kaname-kind-operation-owner"
          exec timeout 45 /usr/local/bin/kaname-migrator operation-writer "$@"
        ' sh "$uid" "$revision" "$@" 2>&1 >&3 3>&- | pg_operation_owner_reason 2>/dev/null
        exit "${PIPESTATUS[0]}"
      ) || rc=$?
    } 3>&1
    if ((rc != 0)) && [[ $1 = transfer && ${2:-} = live && -n $reason ]]; then
      printf 'CNPG live owner reason=%s\n' "$reason" >&2
    fi
    exit "$rc"
  ) || return
  [[ -z $result ]] || printf '%s\n' "$result"
}

pg_operation_owner_gone() {
  local name=$1 uid=$2 pod
  pod=$(kn --request-timeout=10s get "pod/$name" --ignore-not-found -o json) || return
  [[ -z $pod ]] || jq -e --arg uid "$uid" '.metadata.uid != $uid' <<< "$pod" >/dev/null
}

pg_operation_owner_stop() {
  local name=${1:-} record pod uid delete_options
  pg_operation_owner_name "$name" || return 2
  record=${pg_operation_owner_pods[$name]:-}
  [[ -n $record ]] || return 0
  pg_operation_owner_context || return
  pod=$(kn --request-timeout=10s get "pod/$name" --ignore-not-found -o json) || return
  if [[ -n $pod ]]; then
    pg_operation_owner_match "$name" "$record" <<< "$pod" || return
    uid=$(jq -er '.uid' <<< "$record") || return
    delete_options=$(jq -cn --arg uid "$uid" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}') || return
    k --request-timeout=15s delete --raw "/api/v1/namespaces/kaname/pods/$name" -f - \
      <<< "$delete_options" >/dev/null || pg_operation_owner_gone "$name" "$uid" || return
    pg_wait 60 'the fixture owner Pod to exit' pg_operation_owner_gone "$name" "$uid" || return
  fi
  unset "pg_operation_owner_pods[$name]"
}
