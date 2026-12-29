#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154
# Sourced by product.sh. Only public certificate material is used for comparisons.
public_bundle() {
  kn get secret/kaname-trust-bundle -o json |
    jq -er '.data | select(keys == ["ca.crt"]) | .["ca.crt"]' | base64 -d
}

public_leaf() {
  kn get "secret/$1" -o 'jsonpath={.data.tls\.crt}' | base64 -d
}

login_secret() {
  kn get deploy/kaname-api -o json | jq -er '.spec.template.spec.volumes[] | select(.name=="login-lane") | .secret.secretName'
}

# Probe the actual login listener with the fixture gateway's client identity.
# Compare the served leaf as well, since a Secret update alone proves no reload.
tls_probe() (
  local uid pods pod pod_uid served expected probe_secret cohort=${2:-} serial=${3:-} secret=${4:-}
  trap cleanup_forwards EXIT
  public_bundle > "$work/probe-ca.crt" || return
  if [[ -z $cohort ]]; then
    uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}') || return
    cohort=$(api_pods_for_current_revision "$uid") || return
  fi
  pods=$(jq -er '.items | select(length == 2) | .[] | [.metadata.name,.metadata.uid] | @tsv' <<< "$cohort") || return
  while read -r pod pod_uid; do
    if [[ -n $serial ]]; then
      [[ -n $pod_uid && $(kn --request-timeout=15s get "pod/$pod" -o 'jsonpath={.metadata.uid}') == "$pod_uid" ]] || return 1
    fi
    forward "pod/$pod" 9100 || return
    curl --silent --show-error --fail --max-time 15 --cacert "$work/probe-ca.crt" \
      --cert "$work/pki/edge.crt" --key "$work/pki/edge.key" \
      "https://localhost:$forward_port/iam/v1/auth/csrf?form=login" |
      jq -e '.csrfToken | type == "string" and length > 0' >/dev/null || return
    expected=$(kn exec "$pod" -c kaname -- cat /run/kaname/tls/login-lane/tls.crt | openssl x509 -noout -serial) || return
    if [[ ${1:-} = secret ]]; then
      probe_secret=$secret
      if [[ -z $probe_secret ]]; then probe_secret=$(login_secret) || return; fi
      test "$expected" = "$(public_leaf "$probe_secret" | openssl x509 -noout -serial)" || return
      if [[ -n $serial && $expected != "$serial" ]]; then
        echo 'TLS renewal: the selected Pod does not mount the renewed leaf' >&2
        return 1
      fi
    fi
    served=$(timeout 15s openssl s_client -connect "127.0.0.1:$forward_port" -servername localhost \
      -verify_hostname localhost -verify_return_error -CAfile "$work/probe-ca.crt" \
      -cert "$work/pki/edge.crt" -key "$work/pki/edge.key" </dev/null | openssl x509 -noout -serial) || return
    test "$served" = "$expected" || return
    if [[ -n $serial ]]; then
      [[ $(kn --request-timeout=15s get "pod/$pod" -o 'jsonpath={.metadata.uid}') == "$pod_uid" ]] || return 1
    fi
  done <<< "$pods"
  forward kaname-ci-edge 443 8443 || return
  curl --silent --show-error --fail --max-time 15 --cacert "$work/probe-ca.crt" \
    "https://localhost:$forward_port/iam/v1/auth/csrf?form=login" |
    jq -e '.csrfToken | type == "string" and length > 0' >/dev/null || return
  stamp 'Both login listeners served their mounted leaves over mTLS and the HTTPS edge issued a CSRF token'
)

# Use the same routes and client leaf as the dedicated public OAuth seed.
# The probe performs only TLS and public endpoint checks.
verify_binding_authority_edge() (
  local pki edge response
  pki=$(mktemp -d "$work/clean-own-edge.XXXXXXXX") || return
  # shellcheck disable=SC2034 # Used by the shared forwarding helpers.
  forwards=()
  trap 'cleanup_forwards; rm -rf -- "$pki"' EXIT
  public_bundle > "$pki/ca.crt" || return
  public_leaf kaname-ci-bootstrap-client > "$pki/bootstrap.crt" || return
  kn get secret/kaname-ci-bootstrap-client -o 'jsonpath={.data.tls\.key}' | base64 -d > "$pki/bootstrap.key" || return
  openssl x509 -in "$pki/bootstrap.crt" -noout -ext subjectAltName |
    awk 'NR==2 {sub(/^[[:space:]]+/,""); match_leaf=($0=="URI:spiffe://kaname.example.test/ns/kaname/sa/kaname-ci-bootstrap")}
      END {exit !(NR==2 && match_leaf)}' || return
  forward kaname-internal 9091 || return
  timeout 15s openssl s_client -connect "127.0.0.1:$forward_port" -servername localhost -verify_hostname localhost \
    -verify_return_error -CAfile "$pki/ca.crt" -cert "$pki/bootstrap.crt" -key "$pki/bootstrap.key" \
    -alpn h2 -brief </dev/null >/dev/null 2>&1 || return
  forward kaname-ci-edge 443 8443 || return
  edge="https://localhost:$forward_port"
  curl --silent --show-error --fail --max-time 15 --cacert "$pki/ca.crt" "$edge/iam/v1/auth/csrf?form=login" |
    jq -e '.csrfToken | type=="string" and length>0' >/dev/null || return
  response=$(curl --silent --show-error --max-time 15 --cacert "$pki/ca.crt" -o /dev/null -w '%{http_code}' \
    --noproxy kaname.example.test --resolve "kaname.example.test:$forward_port:127.0.0.1" \
    "https://kaname.example.test:$forward_port/iam/v1/accounts/acc0000000000000000") || return
  [[ $response = 401 ]] || return
  stamp 'Verified HTTPS API and login lane, and the dedicated internal gRPC mTLS bootstrap route'
)

verify_initial_tls() {
  local uid expected_roots=2 signer role purpose issuer root
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  public_bundle > "$work/current-bundle.crt"
  case "$profile" in
    cnpg)
      kn wait --for=condition=Ready issuer/kaname-workload-selfsigned certificate/kaname-workload-ca issuer/kaname-workload --timeout=1m
      kn get issuer/kaname-workload-selfsigned certificate/kaname-workload-ca issuer/kaname-workload -o json |
        jq -e --arg uid "$uid" '
          all(.items[]; .metadata.labels["install.kaname.cloud/instance"] == $uid) and
          any(.items[]; .spec.selfSigned != null) and
          any(.items[]; .spec.isCA and .spec.issuerRef.name == "kaname-workload-selfsigned") and
          any(.items[]; .spec.ca.secretName == "kaname-workload-ca")' >/dev/null
      root=kaname-workload-ca ;;
    cnpg-ha)
      kn get secret/kaname-workload-ca -o json | jq -e --arg uid "$uid" '
        .immutable and .metadata.annotations["install.kaname.cloud/retained-by"] == $uid' >/dev/null
      root=kaname-workload-ca ;;
    external) root=kaname-ci-issuer-ca ;;
    external-csi) expected_roots=1 ;;
  esac
  test "$(grep -c 'BEGIN CERTIFICATE' "$work/current-bundle.crt")" = "$expected_roots"
  openssl verify -CAfile "$work/current-bundle.crt" "$work/ca.crt"
  if [[ -n ${root:-} ]]; then
    public_leaf "$root" > "$work/workload-ca.crt"
    openssl verify -CAfile "$work/current-bundle.crt" "$work/workload-ca.crt"
    if cmp -s "$work/ca.crt" "$work/workload-ca.crt"; then return 1; fi
  fi
  if [[ $profile = external-csi ]]; then
    verify_csi_leaves "$uid" kaname-kind-ca ClusterIssuer "$work/ca.crt"
    return
  fi
  local roles
  roles=$(installation | jq -er '.spec.tls.certificates | keys[]')
  while read -r role; do
    purpose=sslserver
    case "$role" in rest-upstream-client|postgres-replication) purpose=sslclient ;; esac
    signer="$work/workload-ca.crt"
    if [[ $profile != cnpg-ha ]]; then
      issuer=kaname-workload
      if [[ $profile = external ]]; then
        case "$role" in
          login-lane|public-grpc|metrics) issuer=kaname-ci-issuer ;;
          *) issuer=kaname-kind-ca; signer="$work/ca.crt" ;;
        esac
      fi
      kn get "certificate/kaname-$role" -o json |
        jq -e --arg issuer "$issuer" --arg role "$role" --arg uid "$uid" '
          .metadata.labels["install.kaname.cloud/instance"] == $uid and
          .spec.secretName == ("kaname-"+$role+"-tls") and .spec.issuerRef.name == $issuer and
          .spec.issuerRef.kind == (if $issuer == "kaname-kind-ca" then "ClusterIssuer" else "Issuer" end) and
          any(.status.conditions[]; .type == "Ready" and .status == "True")' >/dev/null
    fi
    public_leaf "kaname-$role-tls" > "$work/$role.crt"
    openssl verify -purpose "$purpose" -CAfile "$signer" "$work/$role.crt"
  done <<< "$roles"
  if [[ $profile = cnpg* ]]; then
    kn get cluster.postgresql.cnpg.io/kaname-pg -o json | jq -e '.spec.certificates |
      .serverCASecret == "kaname-trust-bundle" and .clientCASecret == "kaname-trust-bundle" and
      .serverTLSSecret == "kaname-postgres-server-tls" and .replicationTLSSecret == "kaname-postgres-replication-tls"' >/dev/null
  fi
  stamp "Verified all leaf issuers and EKUs against $expected_roots distinct trust roots"
}

# Examine mounted server and client certificates on both replicas, not just
# the Deployment's CSI declarations. No private key leaves either container.
verify_csi_leaves() {
  local uid=$1 issuer=$2 kind=$3 ca=$4 pods pod role purpose leaf managed
  local -a resources=()
  pods=$(api_pods_for_current_revision "$uid")
  jq -e -L "$fixtures" --arg issuer "$issuer" --arg kind "$kind" '
    include "tls-profile";
    .items | length == 2 and all(.[]; .spec as $pod |
      all(application_roles[]; . as $role |
        any($pod.volumes[]; .name == $role and .csi.driver == "csi.cert-manager.io" and .csi.readOnly and
          .csi.volumeAttributes["csi.cert-manager.io/issuer-kind"] == $kind and
          .csi.volumeAttributes["csi.cert-manager.io/issuer-name"] == $issuer)))' <<< "$pods" >/dev/null
  for role in "${tls_existing_roles[@]}"; do
    resources+=("certificate/kaname-$role" "secret/kaname-$role-tls")
  done
  managed=$(kn get "${resources[@]}" --ignore-not-found -o name)
  test -z "$managed"
  : > "$work/csi-serials"
  : > "$work/csi-keys"
  for pod in $(jq -r '.items[].metadata.name' <<< "$pods"); do
    for role in login-lane rest-upstream-client; do
      purpose=sslserver
      if [[ $role = rest-upstream-client ]]; then purpose=sslclient; fi
      leaf="$work/$pod-$role.crt"
      kn exec "$pod" -c kaname -- cat "/run/kaname/tls/$role/tls.crt" > "$leaf"
      openssl verify -CAfile "$ca" -purpose "$purpose" "$leaf"
      openssl x509 -in "$leaf" -noout -serial >> "$work/csi-serials"
      openssl x509 -in "$leaf" -noout -pubkey | sha256sum >> "$work/csi-keys"
    done
  done
  test "$(sort -u "$work/csi-serials" | wc -l)" -eq 4
  test "$(sort -u "$work/csi-keys" | wc -l)" -eq 4
  stamp "Verified nine CSI roles without fallback Secrets and distinct client and server keys on both replicas ($kind/$issuer)"
}

renewal_snapshot() {
  kn get secret/kaname-workload-ca "secret/$1" secret/kaname-metrics-tls -o json |
    jq -c --arg leaf "$1" '[.items[] | [.metadata.uid, if .metadata.name != $leaf then .data["tls.crt"] else null end]]'
}

renewal_installation_state() {
  local installation=$1 uid=$2 generation=$3 rc
  jq -er --arg uid "$uid" --argjson generation "$generation" --argjson replicas "$api_replicas" '
    def conditions($type): [.status.conditions[]? | select(.type==$type)];
    . as $installation |
    conditions("Ready") as $ready |
    if .metadata.uid!=$uid or .metadata.generation!=$generation or .metadata.deletionTimestamp!=null or
      (.metadata.resourceVersion | type!="string" or length==0) or
      .spec.tls.certificates["login-lane"].renewBefore!="8h" then error("TLS renewal: installation identity or target")
    elif any(.status.inventory[]?; .kind=="Job") then error("provenance: inventory-job")
    elif (.status.observedGeneration // 0)<$generation then "pending"
    elif .status.observedGeneration!=$generation or ($ready|length)!=1 or $ready[0].observedGeneration!=$generation then
      error("TLS renewal: invalid Ready condition generation")
    elif any(.status.conditions[]?; .observedGeneration==$generation and .status!="True" and
      ((.type=="DatabaseReady" and (.reason | IN("DatabaseCheckPending")|not)) or
       (.type=="MigrationsReady" and (.reason | IN("DatabaseCheckRequired","InitializationPending")|not)) or
       (.type=="DeliveryReady" and (.reason | IN("DeliveryEvidencePending")|not)))) then
      error("TLS renewal: failed initialization or delivery")
    elif $ready[0].status=="False" and ($ready[0].reason |
      IN("CertificatesPending","DatabaseCheckPending","InitializationPending","RolloutPending",
         "DeliveryEvidencePending","ImagePending","Pruning")) then "pending"
    elif $ready[0].status!="True" then error("TLS renewal: Ready failed")
    elif .status.readyReplicas==$replicas and all("DatabaseReady","MigrationsReady","DeliveryReady"; . as $type |
      ($installation | conditions($type)) as $matches |
      ($matches|length)==1 and $matches[0].status=="True" and $matches[0].observedGeneration==$generation) then "ready"
    else error("TLS renewal: incomplete readiness evidence") end' <<< "$installation" ||
    { rc=$?; provenance_condition_snapshot "$installation"; return "$rc"; }
}

renewal_deployment_state() {
  local deployment=$1 uid=$2 deployment_uid=$3 old_revision=$4 secret=$5
  jq -er --arg uid "$uid" --arg deployment_uid "$deployment_uid" --arg old "$old_revision" \
    --arg image "$product_image" --argjson replicas "$api_replicas" --arg secret "$secret" '
    .status as $status | .spec.template as $template |
    $template.metadata.annotations["install.kaname.cloud/revision"] as $revision |
    if .metadata.uid!=$deployment_uid or .metadata.deletionTimestamp!=null or
      (.metadata.resourceVersion | type!="string" or length==0) or
      (.metadata.generation | type!="number" or .<1) or
      any(.metadata.ownerReferences[]?; .kind=="KanameInstallation" and .uid==$uid and .controller)!=true then
      error("TLS renewal: Deployment identity")
    elif ($revision | type!="string" or length==0) or .spec.replicas!=$replicas or
      [$template.spec.containers[]? | select(.name=="kaname") | .image]!=[$image] or
      [$template.spec.volumes[]? | select(.name=="login-lane") | .secret.secretName]!=[$secret] then
      error("TLS renewal: Deployment image, revision, replicas or login Secret")
    elif any($status.conditions[]?;
      (.type=="ReplicaFailure" and .status=="True") or
      (.type=="Progressing" and .status=="False" and .reason=="ProgressDeadlineExceeded")) then
      error("TLS renewal: Deployment rollout failed")
    elif $revision==$old or .metadata.generation!=$status.observedGeneration or
      any($status.replicas,$status.updatedReplicas,$status.readyReplicas,$status.availableReplicas; .!=$replicas) then "pending"
    else $revision end' <<< "$deployment"
}

renewal_read() {
  local remaining=$(($1 - SECONDS))
  shift
  ((remaining > 0)) || return 1
  kn --request-timeout="${remaining}s" get "$1" -o json
}

# A certificate change can open a second rollout in the same installation
# generation. Use the original wait budget to select one coherent cohort.
# Resource versions are opaque and fence the Pod list, never order the reads.
wait_renewal_provenance() {
  local uid=$1 generation=$2 deployment_uid=$3 old_revision=$4 secret=$5 serial=$6
  local deadline=$((SECONDS + 360)) installation='' latest deployment current pods state template final_template remaining
  local installation_rv latest_rv deployment_rv current_rv
  while (( SECONDS < deadline )); do
    remaining=$((deadline - SECONDS))
    ((remaining > 0)) || break
    assert_no_installation_jobs "$uid" "${remaining}s" || return
    installation=$(renewal_read "$deadline" kanameinstallation/kaname) || return
    state=$(renewal_installation_state "$installation" "$uid" "$generation") || return
    deployment=$(renewal_read "$deadline" deploy/kaname-api) || return
    template=$(renewal_deployment_state "$deployment" "$uid" "$deployment_uid" "$old_revision" "$secret") || return
    if [[ $state == ready && $template != pending ]]; then
      remaining=$((deadline - SECONDS))
      ((remaining > 0)) || break
      pods=$(api_pods_for_current_revision "$uid" "$deployment" "${remaining}s") || return
      current=$(renewal_read "$deadline" deploy/kaname-api) || return
      final_template=$(renewal_deployment_state "$current" "$uid" "$deployment_uid" "$old_revision" "$secret") || return
      latest=$(renewal_read "$deadline" kanameinstallation/kaname) || return
      state=$(renewal_installation_state "$latest" "$uid" "$generation") || return
      installation_rv=$(jq -er '.metadata.resourceVersion' <<< "$installation") || return
      latest_rv=$(jq -er '.metadata.resourceVersion' <<< "$latest") || return
      deployment_rv=$(jq -er '.metadata.resourceVersion' <<< "$deployment") || return
      current_rv=$(jq -er '.metadata.resourceVersion' <<< "$current") || return
      if [[ $state == ready && $template == "$final_template" &&
          $installation_rv == "$latest_rv" && $deployment_rv == "$current_rv" ]]; then
        ((SECONDS < deadline)) || break
        assert_provenance "$latest" "$current" "$pods" || return
        tls_probe secret "$pods" "$serial" "$secret"
        return
      fi
      installation=$latest
    fi
    remaining=$((deadline - SECONDS))
    ((remaining > 0)) || break
    if ((remaining > 3)); then remaining=3; fi
    sleep "$remaining" || return
  done
  echo "TLS renewal: no stable ready cohort at generation $generation before the deadline" >&2
  if [[ -n $installation ]]; then provenance_condition_snapshot "$installation"; fi
  return 1
}

# Move the renewal window without changing duration, SAN, issuer or the Secret.
# Neither a forced reissue nor a manual restart would exercise this path.
verify_secret_renewal() {
  local uid=$1 secret_name expires threshold window old_serial old_revision new_serial before after old_deployment deployment_uid patched generation
  old_deployment=$(kn get deploy/kaname-api -o json) || return
  deployment_uid=$(jq -er '.metadata.uid | strings | select(length>0)' <<< "$old_deployment") || return
  secret_name=$(jq -er '.spec.template.spec.volumes[] | select(.name=="login-lane") | .secret.secretName' <<< "$old_deployment") || return
  old_revision=$(jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"] | strings | select(length>0)' <<< "$old_deployment") || return
  renewal_deployment_state "$old_deployment" "$uid" "$deployment_uid" "$old_revision" "$secret_name" >/dev/null || return
  public_leaf "$secret_name" > "$work/before-renewal.crt"
  old_serial=$(openssl x509 -in "$work/before-renewal.crt" -noout -serial)
  expires=$(openssl x509 -in "$work/before-renewal.crt" -noout -enddate)
  threshold=$(($(date +%s) + 45))
  window=$(($(date -d "${expires#notAfter=}" +%s) - threshold))
  test "$window" -gt 300 && test "$window" -lt 86400 || return 1
  before=$(renewal_snapshot "$secret_name")
  stamp "Waiting for automatic login certificate renewal in 45 seconds (renewBefore=${window}s)"
  kn patch kanameinstallation/kaname --type=merge -p \
    "{\"spec\":{\"tls\":{\"certificates\":{\"login-lane\":{\"renewBefore\":\"${window}s\"}}}}}"
  while :; do
    new_serial=$(public_leaf "$secret_name" | openssl x509 -noout -serial)
    if [[ $new_serial != "$old_serial" ]]; then break; fi
    if (( $(date +%s) > threshold + 150 )); then echo 'Renewal deadline exceeded' >&2; return 1; fi
    sleep 3
  done
  test "$(date +%s)" -ge "$threshold" || return
  patched=$(kn patch kanameinstallation/kaname --type=merge -p \
    '{"spec":{"tls":{"certificates":{"login-lane":{"renewBefore":"8h"}}}}}' -o json) || return
  generation=$(jq -er --arg uid "$uid" '
    select(.metadata.uid==$uid and .metadata.deletionTimestamp==null and
      .spec.tls.certificates["login-lane"].renewBefore=="8h") |
    .metadata.generation | numbers | select(.>0)' <<< "$patched") || return
  wait_renewal_provenance "$uid" "$generation" "$deployment_uid" "$old_revision" "$secret_name" "$new_serial" || return
  after=$(renewal_snapshot "$secret_name") || return
  test "$before" = "$after" || return
  stamp 'Verified scheduled renewal, unchanged CA and sibling leaf, and rollout of the new login certificate'
}

replace_tls() {
  local uid=$1 tls=$2
  jq -cn --argjson tls "$tls" '[{op:"replace",path:"/spec/tls",value:$tls}]' |
    kn patch kanameinstallation/kaname --type=json --patch-file=/dev/stdin
  wait_current_installation "$uid"
  assert_provenance
}

verify_source_switches() {
  local uid=$1 original old_secret local_secret database role
  local -a obsolete=()
  original=$(installation | jq -c '.spec.tls')
  old_secret=$(login_secret)
  database=$(kn get cluster.postgresql.cnpg.io/kaname-pg secret/kaname-postgres-server-tls secret/kaname-postgres-replication-tls \
    -o json | jq -c '[.items[].metadata.uid]')
  # The old Secret remains mounted until the new issuer's leaf is ready.
  replace_tls "$uid" "$(jq -c '
    .issuers.local = {mode:"InternalCA",duration:"72h"} |
    .trustBundles.secretRefs += [{nameSuffix:"local-ca",key:"tls.crt"}] |
    .certificates["login-lane"].source = {internalCA:{name:"local"}}' <<< "$original")"
  local_secret=$(login_secret)
  test "$local_secret" != "$old_secret"
  kn wait --for=delete certificate/kaname-login-lane "secret/$old_secret" --timeout=2m
  public_leaf "$local_secret" | openssl verify -CAfile <(public_leaf kaname-local-ca) -verify_hostname localhost /dev/stdin
  test "$(public_bundle | grep -c 'BEGIN CERTIFICATE')" -eq 3
  # The standalone nginx fixture reads upstream CAs once, at process startup.
  kn rollout restart deployment/kaname-ci-edge
  kn rollout status deployment/kaname-ci-edge --timeout=2m
  tls_probe secret

  replace_tls "$uid" "$original"
  kn wait --for=delete "secret/$local_secret" --timeout=2m
  kn wait --for=condition=Ready certificate/kaname-login-lane --timeout=1m
  public_leaf "$(login_secret)" | openssl verify -CAfile "$work/workload-ca.crt" -verify_hostname localhost /dev/stdin
  test "$(public_bundle | grep -c 'BEGIN CERTIFICATE')" -eq 2
  kn rollout restart deployment/kaname-ci-edge
  kn rollout status deployment/kaname-ci-edge --timeout=2m
  tls_probe secret
  stamp 'Verified cert-manager Secret to InternalCA and back, trust changes and pruning after rollout'

  for role in "${tls_existing_roles[@]}"; do
    obsolete+=("certificate/kaname-$role" "secret/$(kn get "certificate/kaname-$role" -o jsonpath='{.spec.secretName}')")
  done
  replace_tls "$uid" "$(jq -c '
    .certificates |= with_entries(if .key | startswith("postgres-") then . else .value.source.certManager.delivery="CSI" end)
  ' <<< "$original")"
  kn wait --for=delete "${obsolete[@]}" --timeout=2m
  verify_csi_leaves "$uid" kaname-workload Issuer "$work/workload-ca.crt"
  tls_probe
  product_tests edge-only
  test "$(kn get cluster.postgresql.cnpg.io/kaname-pg secret/kaname-postgres-server-tls secret/kaname-postgres-replication-tls \
    -o json | jq -c '[.items[].metadata.uid]')" = "$database"
  stamp 'Managed CSI rollout kept CloudNativePG and both PostgreSQL TLS Secrets'
  replace_tls "$uid" "$original"
  verify_initial_tls
  tls_probe secret
  stamp 'Restored cert-manager Secret delivery after CSI'
}

# The CSI driver rotates files in place. The launcher must reload them by
# restarting the application container, without replacing the Pod or running migrations.
verify_csi_renewal() {
  local uid=$1 before after pod deadline old_serial serial
  kn patch kanameinstallation/kaname --type=merge -p \
    '{"spec":{"tls":{"certificates":{"login-lane":{"duration":"1h","renewBefore":"57m"}}}}}'
  wait_current_installation "$uid"
  verify_csi_leaves "$uid" kaname-kind-ca ClusterIssuer "$work/ca.crt"
  before=$(api_pods_for_current_revision "$uid")
  deadline=$((SECONDS + 420))
  stamp 'Waiting for in-place CSI renewal and application reload on both replicas'
  while :; do
    after=$(api_pods_for_current_revision "$uid")
    if jq -e --argjson before "$before" '
      def app: .status.containerStatuses[] | select(.name == "kaname");
      .items as $now | ($now|length) == 2 and all($before.items[]; . as $old |
        any($now[]; .metadata.uid == $old.metadata.uid and (app | .ready and .restartCount > ($old|app|.restartCount)) and
          [.status.initContainerStatuses[].containerID] == [$old.status.initContainerStatuses[].containerID]))' <<< "$after" >/dev/null; then
      break
    fi
    if (( SECONDS >= deadline )); then echo 'CSI renewal/reload deadline exceeded' >&2; return 1; fi
    sleep 5
  done
  for pod in $(jq -r '.items[].metadata.name' <<< "$before"); do
    old_serial=$(openssl x509 -in "$work/$pod-login-lane.crt" -noout -serial)
    serial=$(kn exec "$pod" -c kaname -- cat /run/kaname/tls/login-lane/tls.crt | openssl x509 -noout -serial)
    test "$old_serial" != "$serial"
  done
  wait_current_installation "$uid"
  assert_provenance
  verify_csi_leaves "$uid" kaname-kind-ca ClusterIssuer "$work/ca.crt"
  tls_probe
  stamp 'Verified renewed CSI leaves on the same Pods without repeating database initialization'
}

verify_tls_lifecycle() {
  local uid
  assert_kind_context
  assert_provenance
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  case "$profile" in
    cnpg) verify_secret_renewal "$uid"; verify_source_switches "$uid" ;;
    cnpg-ha) verify_secret_renewal "$uid" ;;
    external) verify_existing_secrets; product_tests edge-only; verify_external_preservation "${1:-}" ;;
    external-csi) verify_csi_renewal "$uid" ;;
  esac
}
