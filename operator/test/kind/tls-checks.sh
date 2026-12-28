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

login_revision() {
  kn get deploy/kaname-api -o json | jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"]'
}

# Probe the actual login listener with the fixture gateway's client identity.
# Compare the served leaf as well, since a Secret update alone proves no reload.
tls_probe() (
  local uid pods pod served expected
  trap cleanup_forwards EXIT
  public_bundle > "$work/probe-ca.crt"
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  pods=$(api_pods_for_current_revision "$uid" | jq -er '.items | select(length == 2) | .[].metadata.name')
  while read -r pod; do
    forward "pod/$pod" 9100
    curl --silent --show-error --fail --max-time 15 --cacert "$work/probe-ca.crt" \
      --cert "$work/pki/edge.crt" --key "$work/pki/edge.key" \
      "https://localhost:$forward_port/iam/v1/auth/csrf?form=login" |
      jq -e '.csrfToken | type == "string" and length > 0' >/dev/null
    expected=$(kn exec "$pod" -c kaname -- cat /run/kaname/tls/login-lane/tls.crt | openssl x509 -noout -serial)
    if [[ ${1:-} = secret ]]; then
      test "$expected" = "$(public_leaf "$(login_secret)" | openssl x509 -noout -serial)"
    fi
    served=$(timeout 15s openssl s_client -connect "127.0.0.1:$forward_port" -servername localhost \
      -verify_hostname localhost -verify_return_error -CAfile "$work/probe-ca.crt" \
      -cert "$work/pki/edge.crt" -key "$work/pki/edge.key" </dev/null | openssl x509 -noout -serial)
    test "$served" = "$expected"
  done <<< "$pods"
  forward kaname-ci-edge 443 8443
  curl --silent --show-error --fail --max-time 15 --cacert "$work/probe-ca.crt" \
    "https://localhost:$forward_port/iam/v1/auth/csrf?form=login" |
    jq -e '.csrfToken | type == "string" and length > 0' >/dev/null
  stamp 'Both login listeners served their mounted leaves over mTLS and the HTTPS edge issued a CSRF token'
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

# Move the renewal window without changing duration, SAN, issuer or the Secret.
# Neither a forced reissue nor a manual restart would exercise this path.
verify_secret_renewal() {
  local uid=$1 secret_name expires threshold window old_serial old_revision new_serial before after
  secret_name=$(login_secret)
  old_revision=$(login_revision)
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
  test "$(date +%s)" -ge "$threshold"
  kn patch kanameinstallation/kaname --type=merge -p '{"spec":{"tls":{"certificates":{"login-lane":{"renewBefore":"8h"}}}}}'
  wait_current_installation "$uid"
  test "$(login_revision)" != "$old_revision"
  after=$(renewal_snapshot "$secret_name")
  test "$before" = "$after"
  assert_provenance
  tls_probe secret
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
