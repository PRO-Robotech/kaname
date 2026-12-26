#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077

fixtures="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly fixtures
readonly kind_node='kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0'
readonly cert_manager=v1.22.0 trust_manager=v0.25.0 cnpg=1.31.0 openbao=0.7.1
readonly cert_csi=v0.16.0 store_csi=v1.6.0

usage() {
  printf 'Usage:\n  %s create CLUSTER /absolute/kubeconfig [standard|ha]\n  %s install CLUSTER /absolute/kubeconfig ([with-csi] [without-cnpg] | with-cert-csi | cnpg-only | cnpg-pki)\n  %s delete CLUSTER /absolute/kubeconfig\n' "$0" "$0" "$0" >&2
  exit 2
}

log() {
  printf '%s %s\n' "$(date -u '+%FT%TZ')" "$*"
}

die() {
  echo "$*" >&2
  exit 1
}

[[ $# -ge 3 && $# -le 5 ]] || usage
action=$1 cluster=$2 config=$3
shift 3
[[ $cluster =~ ^kaname-[a-z0-9]+(-[a-z0-9]+)*$ && ${#cluster} -le 40 ]] || die 'Use a unique kaname-* Kind cluster name, at most 40 characters'
[[ $config = /* && $config != *:* && ! -L $config ]] || die 'Use an absolute, dedicated kubeconfig path'
readonly context="kind-$cluster" claim="$config.cluster"

k() {
  kubectl --kubeconfig "$config" --context "$context" "$@"
}

check_context() {
  [[ -f $config ]] || die "Missing Kind kubeconfig: $config"
  local expected server
  expected=$(kind get kubeconfig --name "$cluster" | kubectl --kubeconfig /dev/stdin config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  server=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  [[ -n $server && $server = "$expected" ]] || die 'The supplied kubeconfig does not identify the requested Kind API server'
}

create_cluster() {
  local mode=${1:-standard} workers=2 clusters node
  [[ $# -le 1 && ( $mode = standard || $mode = ha ) ]] || usage
  [[ $mode != ha ]] || workers=3
  [[ ! -e $config ]] || die "Refusing to overwrite kubeconfig: $config"
  clusters=$(kind get clusters)
  if grep -Fxq "$cluster" <<< "$clusters"; then
    die "Kind cluster already exists: $cluster"
  fi
  (set -o noclobber; printf '%s\n' "$cluster" > "$claim") || die "Cluster claim already exists: $claim"
  log "Creating $cluster with $workers workers ($kind_node)"
  {
    printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\n'
    # kubectl logs returns the current file only. Retain the startup census
    # and the audit from all own collections until the final verification.
    if [[ ${KANAME_KIND_PROFILE:-} = own ]]; then
      cat <<'YAML'
kubeadmConfigPatches:
- |
  apiVersion: kubelet.config.k8s.io/v1beta1
  kind: KubeletConfiguration
  containerLogMaxSize: 64Mi
YAML
    fi
    printf 'nodes:\n- role: control-plane\n'
    for ((node = 0; node < workers; node++)); do
      printf -- '- role: worker\n'
    done
  } | kind create cluster --name "$cluster" --image "$kind_node" --kubeconfig "$config" --wait 3m --config -
  check_context
  k wait --for=condition=Ready node --all --timeout=3m
}

rollout() {
  k -n "$1" rollout status "$2" --timeout=4m
}

established() {
  k wait --for=condition=Established "$@" --timeout=2m
}

apply_bundle() {
  local message attempt
  for ((attempt = 1; attempt <= 30; attempt++)); do
    if message=$(k apply -f "$fixtures/trust-bundle.yaml" 2>&1); then
      printf '%s\n' "$message"
      return 0
    fi
    if [[ $message != *'failed calling webhook'* ]] ||
      [[ $message != *'connection refused'* && $message != *'no endpoints available'* ]]; then
      die "$message"
    fi
    sleep 2
  done
  die "$message"
}

apply_chart() (
  local rendered
  rendered=$(mktemp -d)
  trap 'rm -rf -- "$rendered"' EXIT
  # Helm 4 prints its OCI pull receipt on stdout along with streamed YAML.
  # Apply only the files the renderer wrote, with kubectl validation enabled.
  helm template "$@" --output-dir "$rendered"
  k apply --server-side -R -f "$rendered"
)

install_cert_manager() {
  k apply --server-side -f "https://github.com/cert-manager/cert-manager/releases/download/$cert_manager/cert-manager.yaml"
  established crd/certificates.cert-manager.io crd/clusterissuers.cert-manager.io
  rollout cert-manager deploy/cert-manager
  rollout cert-manager deploy/cert-manager-cainjector
  rollout cert-manager deploy/cert-manager-webhook
  k wait '--for=jsonpath={.webhooks[0].clientConfig.caBundle}' validatingwebhookconfiguration/cert-manager-webhook --timeout=2m
}

install_trust_manager() {
  apply_chart trust-manager oci://quay.io/jetstack/charts/trust-manager --version "$trust_manager" \
    --namespace cert-manager --kube-version 1.35.8
  established crd/bundles.trust.cert-manager.io
  rollout cert-manager deploy/trust-manager
  k wait '--for=jsonpath={.webhooks[0].clientConfig.caBundle}' validatingwebhookconfiguration/trust-manager --timeout=2m
}

install_trust_fixtures() {
  k apply -f "$fixtures/openbao-namespace.yaml"
  k apply -f "$fixtures/ca.yaml"
  k -n cert-manager wait --for=condition=Ready certificate/kaname-kind-root --timeout=2m
  k wait --for=condition=Ready clusterissuer/kaname-kind-ca --timeout=2m
  k -n cert-manager get secret kaname-kind-root -o 'jsonpath={.data.tls\.crt}' | base64 -d |
    k -n cert-manager create configmap kaname-kind-trust-source --from-file=ca.crt=/dev/stdin --dry-run=client -o yaml |
    k apply -f -
  apply_bundle
  k wait --for=condition=Synced bundle/kaname-kind-ca --timeout=2m
  k -n openbao-ci wait '--for=jsonpath={.data.ca\.crt}' configmap/kaname-kind-ca --timeout=2m
}

install_cnpg() {
  k apply --server-side -f "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v$cnpg/cnpg-$cnpg.yaml"
  established crd/clusters.postgresql.cnpg.io crd/databases.postgresql.cnpg.io crd/databaseroles.postgresql.cnpg.io
  rollout cnpg-system deploy/cnpg-controller-manager
}

assert_no_pki_crds() {
  local groups group
  groups=$(k get crd -o 'jsonpath={range .items[*]}{.spec.group}{"\n"}{end}')
  while IFS= read -r group; do
    case "$group" in
      cert-manager.io|*.cert-manager.io|kubebao.org) die "Unexpected API group in CNPG-only platform: $group" ;;
    esac
  done <<< "$groups"
}

install_openbao() {
  k create namespace openbao-operator-system --dry-run=client -o yaml | k apply -f -
  k apply --server-side -f "https://github.com/kubebao/openbao-operator/releases/download/$openbao/install.yaml"
  established crd/openbaoclusters.kubebao.org crd/openbaotenants.kubebao.org crd/openbaorestores.kubebao.org
  rollout openbao-operator-system deploy/openbao-operator-controller
  rollout openbao-operator-system deploy/openbao-operator-provisioner
  k apply -f "$fixtures/openbao-tenant.yaml"
  k -n openbao-ci wait --for=condition=Provisioned openbaotenant/openbao-ci --timeout=2m
  k -n openbao-ci get rolebinding openbao-operator-tenant-rolebinding
  k apply -f "$fixtures/openbao-cluster.yaml"
  local api_endpoints
  # Kind enforces egress after translating kubernetes.default to the API endpoint.
  api_endpoints=$(k -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o json |
    jq -ce '[.items[] | select(any(.ports[]; .port == 6443)) | .endpoints[].addresses[]] | unique | select(length > 0)')
  k -n openbao-ci patch openbaocluster kaname-bao --type=merge \
    --patch "$(jq -cn --argjson endpoints "$api_endpoints" '{spec:{network:{apiServerEndpointIPs:$endpoints}}}')"
  k -n openbao-ci wait --for=condition=TLSReady openbaocluster/kaname-bao --timeout=3m
  k -n openbao-ci wait --for=condition=Available openbaocluster/kaname-bao --timeout=6m
  k -n openbao-ci wait --for=condition=Ready pod/kaname-bao-0 --timeout=2m
  # The OpenBao container expands the shell variables using the token on stdin.
  # shellcheck disable=SC2016
  k -n openbao-ci create token kaname-bao-fixture --audience=openbao-kaname-fixture --duration=10m -o 'jsonpath={.status.token}{"\n"}' |
    k -n openbao-ci exec -i kaname-bao-0 -c openbao -- sh -ec '
      IFS= read -r jwt
      export BAO_ADDR=https://127.0.0.1:8200
      export BAO_CACERT=/etc/bao/tls/ca.crt
      export BAO_TLS_SERVER_NAME=openbao-cluster-kaname-bao.local
      BAO_TOKEN="$(printf "%s" "$jwt" | bao write -field=token auth/jwt-operator/login role=kaname-fixture jwt=-)"
      export BAO_TOKEN
      test "$(bao token capabilities sys/health)" = read
    '
  log 'OpenBao authorization and CA-verified HTTPS succeeded'
}

wait_csi_driver() {
  local driver=$1 workers registered missing deadline=$((SECONDS + 120))
  k get csidriver "$driver"
  workers=$(k get nodes -l '!node-role.kubernetes.io/control-plane' -o json |
    jq -ce '[.items[].metadata.name] | select(length > 0)')
  # A Ready DaemonSet can precede kubelet registration. CSINode.spec.drivers
  # may still be null, which causes kubectl wait's JSONPath filter to abort.
  while :; do
    registered=$(k get csinodes -o json | jq -c --arg driver "$driver" '
      [.items[] | select(any(.spec.drivers[]?; .name == $driver)) | .metadata.name]')
    missing=$(jq -nr --argjson workers "$workers" --argjson registered "$registered" '
      ($workers - $registered) | join(", ")')
    if [[ -z $missing ]]; then
      log "Verified $driver registration on every Kind worker"
      return
    fi
    ((SECONDS < deadline)) || die "Timed out waiting for $driver on $missing"
    sleep 2
  done
}

install_cert_csi() {
  apply_chart cert-manager-csi-driver oci://quay.io/jetstack/charts/cert-manager-csi-driver --version "$cert_csi" \
    --namespace cert-manager --kube-version 1.35.8
  rollout cert-manager ds/cert-manager-csi-driver
  wait_csi_driver csi.cert-manager.io
}

apply_openbao_provider() (
  # A transient raw.githubusercontent.com error makes Kustomize fall back to
  # git fetch against the raw file host. Fetch the pinned YAML as data first.
  local bundle="$fixtures/openbao-provider/kustomization.yaml" tmp url
  local digest=e70db8ddf35490b2a04816208f341741d0259a30d8613e412b1028ac69acdd39
  url=$(awk '/^  - https:/ {print $2}' "$bundle")
  [[ $url = https://raw.githubusercontent.com/openbao/openbao-csi-provider/v2.0.3/deployment/openbao-csi-provider.yaml ]] ||
    die 'Review the OpenBao provider version and checksum together'
  tmp=$(mktemp -d)
  trap 'rm -f -- "$tmp/provider.yaml" "$tmp/kustomization.yaml"; rmdir -- "$tmp"' EXIT
  curl --proto '=https' --fail --silent --show-error --connect-timeout 10 --max-time 45 \
    --retry 4 --retry-max-time 90 --output "$tmp/provider.yaml" "$url"
  printf '%s  %s\n' "$digest" "$tmp/provider.yaml" | sha256sum --check --status ||
    die 'OpenBao CSI provider manifest checksum mismatch'
  sed 's@^  - https://.*@  - provider.yaml@' "$bundle" > "$tmp/kustomization.yaml"
  k apply -k "$tmp"
)

install_csi() {
  install_cert_csi
  apply_chart secrets-store-csi-driver secrets-store-csi-driver --version "${store_csi#v}" \
    --repo https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts \
    --namespace kube-system --kube-version 1.35.8 \
    --include-crds --set fullnameOverride=csi-secrets-store \
    --set 'tokenRequests[0].audience=openbao-kaname-csi,tokenRequests[0].expirationSeconds=600'
  established crd/secretproviderclasses.secrets-store.csi.x-k8s.io

  apply_openbao_provider
  k -n openbao-ci get secret kaname-bao-tls-ca -o 'jsonpath={.data.ca\.crt}' | base64 -d |
    k -n csi create configmap openbao-ca --from-file=ca.crt=/dev/stdin --dry-run=client -o yaml | k apply -f -

  rollout kube-system ds/csi-secrets-store
  rollout csi ds/openbao-csi-provider
  wait_csi_driver secrets-store.csi.k8s.io
  k apply -f "$fixtures/csi-probe.yaml"
  k -n openbao-ci rollout status deploy/kaname-csi-probe --timeout=3m
  k -n openbao-ci exec deploy/kaname-csi-probe -- cat /tls/tls.crt |
    openssl verify -purpose sslserver -verify_hostname kaname-csi-probe.openbao-ci.svc.cluster.local \
      -CAfile <(k -n openbao-ci get configmap kaname-kind-ca -o 'jsonpath={.data.ca\.crt}') /dev/stdin
  log 'Both CSI volumes mounted and the CSI leaf verifies against the distributed trust bundle'
}

case "$action" in
  create) create_cluster "$@" ;;
  install)
    csi_mode=none with_cnpg=true cnpg_only=false cnpg_pki=false
    for option in "$@"; do
      case "$option" in
        with-csi|with-cert-csi)
          [[ $csi_mode = none || $csi_mode = "$option" ]] || usage
          csi_mode=$option
          ;;
        without-cnpg) with_cnpg=false ;;
        cnpg-only) cnpg_only=true ;;
        cnpg-pki) cnpg_pki=true ;;
        *) usage ;;
      esac
    done
    if "$cnpg_only" || "$cnpg_pki" || [[ $csi_mode = with-cert-csi ]]; then
      [[ $# -eq 1 ]] || usage
    fi
    check_context
    if "$cnpg_only"; then
      log "Installing CloudNativePG $cnpg"
      install_cnpg
      assert_no_pki_crds
      log 'CNPG is ready and cert-manager, trust-manager and OpenBao CRDs are absent'
      exit 0
    fi
    log "Installing dependencies: cert-manager $cert_manager, trust-manager $trust_manager"
    install_cert_manager
    install_trust_manager
    if ! "$cnpg_pki" && [[ $csi_mode != with-cert-csi ]]; then
      install_trust_fixtures
    fi
    if "$with_cnpg"; then
      log "Installing CloudNativePG $cnpg"
      install_cnpg
    fi
    if ! "$cnpg_pki" && [[ $csi_mode != with-cert-csi ]]; then
      log "Installing OpenBao Operator $openbao"
      install_openbao
    fi
    case "$csi_mode" in
      with-cert-csi)
        log "Installing cert-manager CSI driver $cert_csi"
        install_cert_csi
        ;;
      with-csi)
        log "Installing CSI drivers: cert-manager $cert_csi, Secrets Store $store_csi, OpenBao provider from the pinned override"
        install_csi
        ;;
    esac
    log 'Platform dependencies are ready'
    ;;
  delete)
    [[ $# -eq 0 ]] || usage
    [[ -f $claim && ! -L $claim && $(< "$claim") = "$cluster" ]] || exit 0
    clusters=$(kind get clusters)
    if grep -Fxq "$cluster" <<< "$clusters"; then
      # A failed Kind creation may leave containers before writing the kubeconfig.
      if [[ -e $config ]]; then
        check_context
      fi
      kind delete cluster --name "$cluster" --kubeconfig "$config"
    fi
    rm -f -- "$claim"
    ;;
  *) usage ;;
esac
