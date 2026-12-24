#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# shellcheck disable=SC2154 # scenario and work are provided by product.sh.
# The CNPG profiles issue SMTP and edge fixtures locally. The operator
# issues its own workload certificates through the installation TLS contract.
install_standalone_support_tls() (
  local inputs
  umask 077
  inputs=$(mktemp -d "${work:?}/support-tls.XXXXXXXX")
  trap 'rm -rf -- "$inputs"' EXIT

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$inputs/ca.key"
  openssl req -new -x509 -sha256 -days 3 -key "$inputs/ca.key" -out "$inputs/ca.crt" \
    -subj '/CN=Kaname Kind fixture root' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'

  issue_fixture_leaf() {
    local secret=$1 san=$2 usage=$3 extended_usage=$4
    openssl genrsa -out "$inputs/tls.key" 2048
    openssl req -new -key "$inputs/tls.key" -out "$inputs/tls.csr" -subj "/CN=$secret"
    openssl x509 -req -sha256 -days 1 -in "$inputs/tls.csr" -out "$inputs/tls.crt" \
      -CA "$inputs/ca.crt" -CAkey "$inputs/ca.key" -CAcreateserial \
      -extfile <(printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=%s\nkeyUsage=%s\nextendedKeyUsage=%s\n' \
        "$san" "$usage" "$extended_usage")
    kn create secret tls "$secret" --cert="$inputs/tls.crt" --key="$inputs/tls.key"
  }

  issue_fixture_leaf kaname-ci-mail-tls 'DNS:kaname-ci-mail.kaname.svc.cluster.local' \
    digitalSignature,keyEncipherment serverAuth
  issue_fixture_leaf kaname-ci-edge-client 'URI:spiffe://kaname.example.test/ns/kaname/sa/kaname-api-gateway' \
    digitalSignature clientAuth
  issue_fixture_leaf kaname-ci-edge-server 'DNS:localhost,DNS:kaname.example.test' \
    digitalSignature,keyEncipherment serverAuth
  if [[ $scenario = own ]]; then
    # Only this dedicated client may mint the fixture's first token. The edge
    # client and every Kaname server certificate have different identities.
    issue_fixture_leaf kaname-ci-bootstrap-client 'URI:spiffe://kaname.example.test/ns/kaname/sa/kaname-ci-bootstrap' \
      digitalSignature clientAuth
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$inputs/bootstrap.key"
    openssl pkey -in "$inputs/bootstrap.key" -pubout | sha256sum | cut -d' ' -f1 > "$work/bootstrap-public.sha256"
    kn create secret generic kaname-ci-bootstrap --from-file="private-key-pem=$inputs/bootstrap.key"
  fi
  kn create configmap kaname-kind-ca --from-file="ca.crt=$inputs/ca.crt"
  cp -- "$inputs/ca.crt" "$work/ca.crt"
)
