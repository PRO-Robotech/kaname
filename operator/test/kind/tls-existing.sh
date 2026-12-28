#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # Sourced by product.sh, which defines work and profile.

readonly -a tls_existing_roles=(
  public-rest public-grpc internal-grpc internal-rest login-lane
  registry-token jwks metrics rest-upstream-client
)

tls_external_snapshot() {
  local role
  local -a secrets=(secret/kaname-kind-ca secret/kaname-ci-issuer-ca)
  for role in "${tls_existing_roles[@]}"; do
    secrets+=("secret/kaname-ci-existing-$role")
  done
  kn get "${secrets[@]}" -o json | jq -ce '
    [.items[].metadata | {name,uid,resourceVersion,owners:(.ownerReferences // [])}] | sort_by(.name)
  '
  kn get issuer/kaname-ci-issuer -o 'jsonpath={.metadata.uid}{"\n"}'
  k get clusterissuer/kaname-kind-ca -o 'jsonpath={.metadata.uid}{"\n"}'
}

create_invalid_metrics_secrets() (
  local inputs
  inputs=$(mktemp -d "$work/tls-invalid.XXXXXXXX")
  trap 'rm -rf -- "$inputs"' EXIT
  cd "$inputs" || exit
  cat > openssl.cnf <<'CONFIG'
[ ca ]
default_ca = fixture
[ fixture ]
database = index
serial = serial
new_certs_dir = .
certificate = root.crt
private_key = root.key
default_md = sha256
policy = subject
x509_extensions = server
[ subject ]
commonName = supplied
[ server ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:kaname-internal.kaname.svc.cluster.local
CONFIG
  touch index
  printf '02\n' > serial
  openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=kaname-ci-untrusted -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout root.key -out root.crt
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=kaname-ci-metrics -keyout metrics.key -out metrics.csr
  openssl x509 -req -in metrics.csr -CA root.crt -CAkey root.key -set_serial 1 -days 1 \
    -extfile openssl.cnf -extensions server -out untrusted.crt
  openssl ca -batch -notext -config openssl.cnf -in metrics.csr \
    -startdate 20000101000000Z -enddate 20000102000000Z -out expired.crt
  kn create secret tls kaname-ci-invalid-untrusted --cert=untrusted.crt --key=metrics.key
  kn create secret tls kaname-ci-invalid-expired --cert=expired.crt --key=metrics.key

  kn get certificate/kaname-metrics -o json | jq -c '
    {apiVersion, kind, metadata:{name:"kaname-ci-invalid-eku",namespace:.metadata.namespace},
     spec:{secretName:"kaname-ci-invalid-eku",issuerRef:.spec.issuerRef,
       dnsNames:.spec.dnsNames,duration:"1h",usages:["digital signature","client auth"]}}
  ' | kn create -f -
  kn wait --for=condition=Ready certificate/kaname-ci-invalid-eku --timeout=2m
)

tls_existing_patch() {
  local metrics_secret=$1
  shift
  jq -cn --arg metrics "$metrics_secret" --args '
    $ARGS.positional | map(. as $role | {
      op:"replace", path:("/spec/tls/certificates/" + $role + "/source"),
      value:{existingSecret:{name:(if $role == "metrics" then $metrics else "kaname-ci-existing-" + $role end)}}
    })
  ' "$@" | kn patch kanameinstallation/kaname --type=json --patch-file=/dev/stdin \
    -o 'jsonpath={.metadata.generation}'
}

assert_tls_existing_rejected() {
  local uid=$1 generation=$2 message=$3 baseline=$4
  kn wait "--for=jsonpath={.status.observedGeneration}=$generation" kanameinstallation/kaname --timeout=2m
  kn get kanameinstallation/kaname -o json | jq -e --arg uid "$uid" --arg message "$message" \
    --argjson generation "$generation" '
      .metadata.uid == $uid and .metadata.generation == $generation and
      .status.phase == "Certificates" and .status.observedGeneration == $generation and
      (.status.conditions as $conditions | all(("CertificatesReady","Ready"); . as $name |
        any($conditions[]; .type == $name and .status == "False" and
          .reason == "CertificatesPending" and .observedGeneration == $generation and
          .message == $message)))
    ' >/dev/null
  # The controller keeps serving the previous valid workload while rejecting this generation.
  test "$(tls_existing_deployment_identity)" = "$baseline"
  stamp "Rejected invalid existingSecret at generation $generation ($message)"
}

tls_existing_deployment_identity() {
  kn get deploy/kaname-api -o json | jq -ce '
    [.metadata.uid, .metadata.generation, .spec.template.metadata.annotations["install.kaname.cloud/revision"]]
  '
}

verify_existing_secrets() {
  [[ $profile = external ]] || exit 2
  assert_kind_context
  local uid role baseline generation defect message
  local -a managed=() managed_secrets=()
  uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}')
  [[ -n $uid ]]
  baseline=$(tls_existing_deployment_identity)
  for role in "${tls_existing_roles[@]}"; do
    managed+=("certificate/kaname-$role" "secret/kaname-$role-tls")
    managed_secrets+=("secret/kaname-$role-tls")
  done
  kn get "${managed_secrets[@]}" -o json | jq -c '
    def secret($name; $type; $data):
      {apiVersion:"v1",kind:"Secret",metadata:{name:$name,namespace:"kaname"},type:$type,data:$data};
    .items
    | (map(select(.metadata.name == "kaname-metrics-tls")) | first | .data) as $metrics
    | (map(select(.metadata.name == "kaname-public-rest-tls")) | first | .data) as $rest
    | {apiVersion:"v1",kind:"List",items:(
      map(secret((.metadata.name | sub("^kaname-"; "kaname-ci-existing-") | sub("-tls$"; "")); .type; .data))
      + [secret("kaname-ci-invalid-missing-key"; "Opaque"; {"tls.crt":$metrics["tls.crt"]}),
         secret("kaname-ci-invalid-san"; "kubernetes.io/tls"; $rest),
         secret("kaname-ci-invalid-pair"; "kubernetes.io/tls"; ($metrics + {"tls.key":$rest["tls.key"]}))])}
  ' | kn create -f -
  tls_external_snapshot > "$work/tls-external-baseline"
  create_invalid_metrics_secrets

  generation=$(tls_existing_patch kaname-ci-invalid-missing-key "${tls_existing_roles[@]}")
  assert_tls_existing_rejected "$uid" "$generation" \
    'Certificate metrics Secret kaname-ci-invalid-missing-key has no matching certificate and private key' "$baseline"
  for defect in san eku pair untrusted expired; do
    case "$defect" in
      san) message='does not cover DNS name kaname-internal.kaname.svc.cluster.local' ;;
      eku) message='lacks the required TLS key usage' ;;
      pair) message='has no matching certificate and private key' ;;
      untrusted) message='Certificate metrics does not chain to a trusted CA' ;;
      expired) message='has no currently valid leaf certificate' ;;
    esac
    generation=$(tls_existing_patch "kaname-ci-invalid-$defect" metrics)
    if [[ $defect != untrusted ]]; then
      message="Certificate metrics Secret kaname-ci-invalid-$defect $message"
    fi
    assert_tls_existing_rejected "$uid" "$generation" "$message" "$baseline"
  done

  tls_existing_patch kaname-ci-existing-metrics metrics >/dev/null
  wait_current_installation "$uid"
  kn rollout status deploy/kaname-api --timeout=2m
  test "$(tls_existing_deployment_identity)" != "$baseline"
  assert_provenance
  api_pods_for_current_revision "$uid" | jq -e --argjson roles \
    "$(jq -cn --args '$ARGS.positional' "${tls_existing_roles[@]}")" '
      .items | length == 2 and all(.[]; .spec as $pod |
        all($roles[]; . as $role |
          any($pod.volumes[]; .name == $role and .secret.secretName == ("kaname-ci-existing-" + $role)) and
          any($pod.containers[] | select(.name == "kaname") | .volumeMounts[];
            .name == $role and .readOnly == true)))
    ' >/dev/null
  kn wait --for=delete "${managed[@]}" --timeout=2m
  kn get kanameinstallation/kaname -o json | jq -e '
    all(.status.inventory[];
      .kind != "Certificate" and .kind != "Issuer" and .kind != "ClusterIssuer" and
      (.name | startswith("kaname-ci-existing-") | not))
  ' >/dev/null
  tls_probe secret
  tls_external_snapshot | diff -u "$work/tls-external-baseline" -
  kn delete certificate/kaname-ci-invalid-eku --timeout=2m
  kn delete secret kaname-ci-invalid-{missing-key,san,eku,pair,untrusted,expired} --ignore-not-found --timeout=2m
  printf '%s\n' "$uid" > "$work/tls-external-installation-uid"
  stamp 'Verified all nine existingSecret mounts, mTLS, and pruning of obsolete managed TLS resources'
}

verify_external_preservation() {
  [[ $profile = external ]] || exit 2
  assert_kind_context
  local uid
  uid=$(<"$work/tls-external-installation-uid")
  [[ -n $uid ]]
  if [[ ${1:-} = test ]]; then
    pg_restore_prepare_source "$uid"
    trap 'pg_operation_owner_stop "$pg_restore_source_pod" || exit 1' EXIT
  fi
  tls_external_snapshot | diff -u "$work/tls-external-baseline" -
  jq -cn --arg uid "$uid" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}' |
    k delete --raw '/apis/install.kaname.cloud/v1alpha1/namespaces/kaname/kanameinstallations/kaname' -f - >/dev/null
  kn wait --for=delete kanameinstallation/kaname --timeout=5m
  tls_external_snapshot | diff -u "$work/tls-external-baseline" -
  stamp 'Verified user TLS Secrets and both external issuers survived installation deletion'
}
