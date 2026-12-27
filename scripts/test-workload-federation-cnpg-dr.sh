#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Real CloudNativePG (CNPG) Backup + Point-In-Time Recovery (PITR) DR proof
# for R4 Workload Federation (PRO-Robotech/kaname#1185, kaname#1186, kaname#1193, E09.2):
#   1. Creates an isolated kind cluster (`kaname-cnpg-dr`), installs the
#      CloudNativePG operator, and deploys an in-cluster MinIO S3 Barman store.
#   2. Deploys a 2-instance CloudNativePG PostgreSQL 16 Cluster (`kaname-pg-src`)
#      with continuous WAL archiving to MinIO S3.
#   3. Runs `kaname-migrator up`, seeds R4 state (`dr-pitr-seed`), triggers a
#      real CNPG `Backup` (barmanObjectStore), and captures earlier point `T1`.
#   4. Executes post-T1 mutations (`dr-pitr-post-t1`: Provider B, emergency
#      `RevokeKey(K1)`, `SAKey.Revoke` subject fence, durable SIEM receipt) and
#      captures `T2`.
#   5. Recovers TWO independent CNPG Clusters via `bootstrap.recovery`:
#      - `kaname-pg-rec-t2` (`recoveryTarget.targetTime: T2`): boots real Kaname
#        and proves bans, subject fences, Provider B, and durable SIEM receipts
#        survive CNPG physical backup + WAL recovery.
#      - `kaname-pg-rec-t1` (`recoveryTarget.targetTime: T1`, earlier point!):
#        boots real Kaname in safe stop-exchange posture
#        (`WORKLOAD_FEDERATION_EXCHANGE_ENABLED=false`), verifies 400
#        `unsupported_grant_type`, reconciles K1 ban + subject fence + creates
#        non-colliding Provider C, reopens exchanges, and verifies K1 & revoked
#        subject are denied while unaffected K2 succeeds.
#
# Usage:
#   bash scripts/test-workload-federation-cnpg-dr.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
KIND_CLUSTER="${KANAME_CNPG_KIND_CLUSTER:-kaname-cnpg-dr}"
KIND_IMAGE="${KANAME_E2E_KIND_IMAGE:-kindest/node:v1.34.0}"
ALPINE_IMAGE="${KANAME_E2E_ALPINE_IMAGE:-mirror.gcr.io/library/alpine:3.24}"
MINIO_IMAGE="${KANAME_CNPG_MINIO_IMAGE:-quay.io/minio/minio:latest}"
MC_IMAGE="${KANAME_CNPG_MC_IMAGE:-quay.io/minio/mc:latest}"
CNPG_MANIFEST_URL="${KANAME_CNPG_MANIFEST_URL:-https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/release-1.25/releases/cnpg-1.25.0.yaml}"
CNPG_OPERATOR_IMAGE="${KANAME_CNPG_OPERATOR_IMAGE:-ghcr.io/cloudnative-pg/cloudnative-pg:1.25.0}"
CNPG_PG_IMAGE="${KANAME_CNPG_PG_IMAGE:-ghcr.io/cloudnative-pg/postgresql:16.6}"
REPORT_DIR="${KANAME_CNPG_REPORT_DIR:-$ROOT/.tmp-cnpg-dr-report}"
NS="kaname-cnpg"

say() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

RUN="$(mktemp -d "${TMPDIR:-/tmp}/kaname-cnpg-dr.XXXXXX")"
BIN="$RUN/bin"
PKI="$RUN/pki"
KUBECONFIG_FILE="$RUN/kubeconfig"
mkdir -p "$BIN" "$PKI" "$REPORT_DIR"

PF_PIDS=()
CTR_LIST=(kaname-cnpg-svc-src kaname-cnpg-svc-t2 kaname-cnpg-svc-t1)

cleanup() {
  local rc=$?
  say "Cleaning up CNPG DR resources..."
  for pid in "${PF_PIDS[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  for c in "${CTR_LIST[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  kind delete cluster --name "$KIND_CLUSTER" >/dev/null 2>&1 || true
  rm -rf "$RUN"
  exit "$rc"
}
trap cleanup EXIT

for c in "${CTR_LIST[@]}"; do
  docker rm -f "$c" >/dev/null 2>&1 || true
done
kind delete cluster --name "$KIND_CLUSTER" >/dev/null 2>&1 || true

DOCKER_ARCH="$(docker info --format '{{.Architecture}}' 2>/dev/null || uname -m)"
case "$DOCKER_ARCH" in
  aarch64|arm64) TARGET_GOARCH=arm64 ;;
  x86_64|amd64)  TARGET_GOARCH=amd64 ;;
  *) die "unsupported Docker architecture: $DOCKER_ARCH" ;;
esac

GIT_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
say "Compiling Linux/$TARGET_GOARCH kaname + migrator and host e2e-ops-verifier (git=$GIT_SHA)..."
(
  cd "$ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/kaname" ./cmd/kaname
  CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/kaname-migrator" ./cmd/migrator
  GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/kaname-migrator-host" ./cmd/migrator
  GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/e2e-ops-verifier" ./tests/e2e/workload-federation-two-kind/cmd/e2e-ops-verifier
)
KANAME_BIN_SHA256="$(sha256_file "$BIN/kaname")"
say "kaname binary SHA-256: $KANAME_BIN_SHA256"

# Generate shared test PKI for Kaname mTLS / HTTPS.
cat > "$PKI/ca.cnf" <<'EOF'
[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=kaname-cnpg-ca
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -keyout "$PKI/ca.key" -out "$PKI/ca.crt" -config "$PKI/ca.cnf" >/dev/null 2>&1

cat > "$PKI/srv.cnf" <<'EOF'
[req]
distinguished_name=dn
req_extensions=v3_req
prompt=no
[dn]
CN=localhost
[v3_req]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,DNS:kaname,DNS:kaname.local,IP:127.0.0.1,URI:spiffe://kaname.local/ns/kaname/sa/kaname
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$PKI/srv.key" -out "$PKI/srv.csr" -config "$PKI/srv.cnf" >/dev/null 2>&1
openssl x509 -req -in "$PKI/srv.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
  -out "$PKI/srv.crt" -days 2 -extensions v3_req -extfile "$PKI/srv.cnf" >/dev/null 2>&1
chmod 644 "$PKI/ca.crt" "$PKI/srv.crt" "$PKI/srv.key"

printf '%s\n' '{"registration-account-writers":{"assignments":[],"disabled":[],"retire-cluster-writer":false}}' \
  > "$BIN/registration-writers.json"
openssl rand -hex 32 > "$RUN/wrapping.key"
openssl rand -hex 32 > "$RUN/second-factor.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$RUN/bootstrap-sa.key" >/dev/null 2>&1

cat > "$RUN/kind-config.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30432
        hostPort: 25432
        listenAddress: "127.0.0.1"
      - containerPort: 30433
        hostPort: 25433
        listenAddress: "127.0.0.1"
      - containerPort: 30434
        hostPort: 25434
        listenAddress: "127.0.0.1"
EOF

say "Creating kind cluster '$KIND_CLUSTER' ($KIND_IMAGE)..."
kind create cluster --name "$KIND_CLUSTER" --image "$KIND_IMAGE" --config "$RUN/kind-config.yaml" --kubeconfig "$KUBECONFIG_FILE" --wait 120s >/dev/null
KCTL=(kubectl --kubeconfig "$KUBECONFIG_FILE")

# Preload local images into kind (falls back to single-arch docker save | ctr import
# when Docker Desktop containerd image store holds a multi-arch manifest index).
for img in "$MINIO_IMAGE" "$MC_IMAGE" "$CNPG_OPERATOR_IMAGE" "$CNPG_PG_IMAGE"; do
  if docker image inspect "$img" >/dev/null 2>&1; then
    say "Preloading cached image $img into kind cluster..."
    if ! kind load docker-image --name "$KIND_CLUSTER" "$img" >/dev/null 2>&1; then
      docker save --platform "linux/$TARGET_GOARCH" "$img" | \
        docker exec -i "${KIND_CLUSTER}-control-plane" \
          ctr --namespace=k8s.io images import --platform "linux/$TARGET_GOARCH" --digests=false - >/dev/null
    fi
  fi
done

say "Installing CloudNativePG operator from $CNPG_MANIFEST_URL..."
"${KCTL[@]}" apply --server-side -f "$CNPG_MANIFEST_URL" >/dev/null
"${KCTL[@]}" -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=180s

say "Deploying MinIO S3 Barman object store in namespace '$NS'..."
"${KCTL[@]}" create namespace "$NS" >/dev/null
"${KCTL[@]}" -n "$NS" create secret generic minio-creds \
  --from-literal=ACCESS_KEY_ID=cnpgadmin \
  --from-literal=ACCESS_SECRET_KEY=cnpgsecretkey123 >/dev/null
"${KCTL[@]}" -n "$NS" create secret generic kaname-pg-app \
  --type=kubernetes.io/basic-auth \
  --from-literal=username=kaname \
  --from-literal=password=stand >/dev/null

"${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: minio
spec:
  replicas: 1
  selector:
    matchLabels:
      app: minio
  template:
    metadata:
      labels:
        app: minio
    spec:
      containers:
        - name: minio
          image: $MINIO_IMAGE
          imagePullPolicy: IfNotPresent
          args: ["server", "/data"]
          env:
            - name: MINIO_ROOT_USER
              value: cnpgadmin
            - name: MINIO_ROOT_PASSWORD
              value: cnpgsecretkey123
          ports:
            - containerPort: 9000
          volumeMounts:
            - name: data
              mountPath: /data
          readinessProbe:
            httpGet:
              path: /minio/health/live
              port: 9000
            initialDelaySeconds: 2
            periodSeconds: 2
      volumes:
        - name: data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: minio
spec:
  selector:
    app: minio
  ports:
    - port: 9000
      targetPort: 9000
EOF
if ! "${KCTL[@]}" -n "$NS" rollout status deployment/minio --timeout=120s; then
  "${KCTL[@]}" -n "$NS" get pods -o wide >&2 || true
  "${KCTL[@]}" -n "$NS" describe pods -l app=minio >&2 || true
  "${KCTL[@]}" -n "$NS" logs -l app=minio --tail=50 >&2 || true
  die "MinIO deployment did not become ready"
fi

say "Creating S3 bucket 'cnpg-backups' in MinIO..."
"${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: minio-init-bucket
spec:
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: mc
          image: $MC_IMAGE
          imagePullPolicy: IfNotPresent
          command:
            - /bin/sh
            - -c
            - mc alias set local http://minio.$NS.svc.cluster.local:9000 cnpgadmin cnpgsecretkey123 && mc mb --ignore-existing local/cnpg-backups
EOF
if ! "${KCTL[@]}" -n "$NS" wait --for=condition=complete job/minio-init-bucket --timeout=90s; then
  "${KCTL[@]}" -n "$NS" describe job/minio-init-bucket >&2 || true
  "${KCTL[@]}" -n "$NS" logs job/minio-init-bucket --tail=50 >&2 || true
  die "minio-init-bucket job did not complete"
fi

wait_cnpg_cluster() {
  local name="$1"
  local i phase
  for i in $(seq 1 120); do
    phase="$("${KCTL[@]}" -n "$NS" get cluster "$name" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    if [ "$phase" = "Cluster in healthy state" ]; then
      say "CNPG Cluster $name is healthy."
      return 0
    fi
    sleep 2
  done
  "${KCTL[@]}" -n "$NS" describe cluster "$name" >&2 || true
  "${KCTL[@]}" -n "$NS" get pods -o wide >&2 || true
  "${KCTL[@]}" -n "$NS" describe pods -l "cnpg.io/cluster=$name" >&2 || true
  die "CNPG Cluster $name did not become healthy (last phase: $phase)"
}

say "Deploying 2-instance CloudNativePG PostgreSQL 16 Cluster 'kaname-pg-src' with Barman S3 WAL archiving..."
"${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: kaname-pg-src
spec:
  instances: 2
  imageName: $CNPG_PG_IMAGE
  bootstrap:
    initdb:
      database: kaname
      owner: kaname
      secret:
        name: kaname-pg-app
  storage:
    size: 1Gi
  backup:
    barmanObjectStore:
      destinationPath: s3://cnpg-backups/
      endpointURL: http://minio.$NS.svc.cluster.local:9000
      s3Credentials:
        accessKeyId:
          name: minio-creds
          key: ACCESS_KEY_ID
        secretAccessKey:
          name: minio-creds
          key: ACCESS_SECRET_KEY
      wal:
        compression: gzip
EOF
wait_cnpg_cluster kaname-pg-src

expose_cnpg_nodeport() {
  local cluster="$1"
  local node_port="$2"
  local host_port="$3"
  "${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata:
  name: ${cluster}-np
spec:
  type: NodePort
  selector:
    cnpg.io/cluster: ${cluster}
    cnpg.io/instanceRole: primary
  ports:
    - name: postgres
      port: 5432
      targetPort: 5432
      nodePort: ${node_port}
EOF
  local i
  for i in $(seq 1 40); do
    if docker exec "${KIND_CLUSTER}-control-plane" bash -c "(echo >/dev/tcp/127.0.0.1/${node_port}) 2>/dev/null"; then
      return 0
    fi
    sleep 0.5
  done
  "${KCTL[@]}" -n "$NS" get endpoints "${cluster}-np" -o yaml >&2 || true
  die "NodePort service ${cluster}-np (nodePort=${node_port}) did not become reachable"
}

# Expose source primary on host loopback via kind extraPortMappings -> NodePort 30432!
"${KCTL[@]}" -n "$NS" get secret kaname-pg-src-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "$PKI/cnpg-src-ca.crt"
chmod 644 "$PKI/cnpg-src-ca.crt"
expose_cnpg_nodeport kaname-pg-src 30432 25432

SRC_DSN="postgresql://kaname:stand@127.0.0.1:25432/kaname?sslmode=verify-ca&sslrootcert=$PKI/cnpg-src-ca.crt"
say "Running kaname-migrator up against CNPG Cluster 'kaname-pg-src'..."
"$BIN/kaname-migrator-host" --dsn "$SRC_DSN" up >/dev/null

DR_STATE="$RUN/cnpg-dr-state.json"
say "Seeding pre-T1 state into CNPG Cluster 'kaname-pg-src'..."
"$BIN/e2e-ops-verifier" dr-pitr-seed --pg-dsn "$SRC_DSN" --state-file "$DR_STATE"

switch_and_wait_cnpg_wal_archived() {
  local pod="$1"
  local before cur i
  before="$("${KCTL[@]}" -n "$NS" exec "$pod" -- psql -U postgres -d kaname -tAc "SELECT archived_count FROM pg_stat_archiver;" | tr -d '[:space:]')"
  "${KCTL[@]}" -n "$NS" exec "$pod" -- psql -U postgres -d kaname -c "SELECT pg_switch_wal();" >/dev/null
  for i in $(seq 1 45); do
    cur="$("${KCTL[@]}" -n "$NS" exec "$pod" -- psql -U postgres -d kaname -tAc "SELECT archived_count FROM pg_stat_archiver;" | tr -d '[:space:]')"
    if [ -n "$cur" ] && [ "$cur" -gt "$before" ]; then
      return 0
    fi
    sleep 1
  done
  die "CNPG WAL archiver did not advance after pg_switch_wal (before=$before cur=${cur:-?})"
}

deploy_cnpg_recovery_cluster() {
  local rec_name="$1"
  local target_name="$2"
  say "Deploying CNPG recovery Cluster '$rec_name' (bootstrap.recovery targetName='$target_name')..."
  "${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: $rec_name
spec:
  instances: 1
  imageName: $CNPG_PG_IMAGE
  storage:
    size: 1Gi
  bootstrap:
    recovery:
      source: kaname-pg-src
      recoveryTarget:
        backupID: "$BACKUP_ID"
        targetName: "$target_name"
  externalClusters:
    - name: kaname-pg-src
      barmanObjectStore:
        destinationPath: s3://cnpg-backups/
        endpointURL: http://minio.$NS.svc.cluster.local:9000
        s3Credentials:
          accessKeyId:
            name: minio-creds
            key: ACCESS_KEY_ID
          secretAccessKey:
            name: minio-creds
            key: ACCESS_SECRET_KEY
EOF
}

start_kaname_for_local_pg() {
  local ctr_name="$1"
  local pg_port="$2"
  local wf_enabled="$3"
  local pg_ca_name="$4"
  local env_file="$RUN/${ctr_name}.env"

  cat > "$env_file" <<EOF
KANAME_CONFIG_PATH=/bin-kaname/registration-writers.json
KANAME_BOOTSTRAP_TOKEN_AUDIENCE=https://kaname.local
KANAME_AUTHN__BOOTSTRAP_MINT__ALLOWED_CLIENT_SANS=spiffe://kaname.local/ns/kaname/sa/kaname
KANAME_DB_HOST=${KIND_CLUSTER}-control-plane
KANAME_DB_PORT=$pg_port
KANAME_DB_USER=kaname
KANAME_DB_NAME=kaname
KANAME_DB_PASSWORD=stand
KANAME_DB_SSLMODE=verify-ca
PGSSLROOTCERT=/pki/$pg_ca_name
KANAME_AUTHORITY_PROTOCOL__PARTICIPATION=legacy
KANAME_REPOSITORY__POSTGRES__MAX_CONNS=16
KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET=1
KANAME_JWKS_ENC_KEY=$(cat "$RUN/wrapping.key")
KANAME_SECOND_FACTOR_ENC_KEY=$(cat "$RUN/second-factor.key")
KANAME_AUTHN__DOMAIN=kaname.local
KANAME_AUTHN__TRUST_DOMAIN=kaname.local
KANAME_AUTHN__SERVICE_NAME_FORM=kacho-{service}
KANAME_AUTHN__TRUSTED_FORWARDER_SANS=spiffe://kaname.local/ns/kaname/sa/kaname,spiffe://kaname.local/ns/kaname/sa/kacho-api-gateway
KANAME_AUTHN__MODULE_IDENTITIES=kaname/kacho-api-gateway=edge@internal
KANAME_AUTHN__CLIENT_ISSUERS=internal=/pki/ca.crt
KANAME_API_SERVER__REGISTRY_TOKEN__SERVICE=registry.kaname.local
KANAME_API_SERVER__REGISTRY_TOKEN__ISSUER=https://iam.kaname.local/iam/token
KANAME_API_SERVER__SUBSCRIPTION__MAX_STREAMS=8
KANAME_OWN_CEILINGS__ACCOUNTS_PER_IDENTITY=10
KANAME_OWN_CEILINGS__CREDENTIALS_PER_USER=5
KANAME_OWN_CEILINGS__CREDENTIALS_PER_SERVICE_ACCOUNT=10
KANAME_OWN_CEILINGS__ACCESS_KEYS_PER_USER=5
KANAME_AUTHN__LOGIN__SESSION_TTL=24h
KANAME_AUTHN__LOGIN__COOKIE_DOMAIN=none
KANAME_AUTHN__LOGIN__ADDRESS_ATTEMPTS=20
KANAME_AUTHN__LOGIN__ADDRESS_WINDOW=15m
KANAME_AUTHN__LOGIN__SOURCE_ATTEMPTS=100
KANAME_AUTHN__LOGIN__SOURCE_WINDOW=15m
KANAME_AUTHN__LOGIN__PASSWORD_MIN_LENGTH=8
KANAME_AUTHN__LOGIN__BREACH_CHECK=disabled
KANAME_AUTHN__LOGIN__HASHER_FORMAT=argon2id
KANAME_AUTHN__LOGIN__HASHER_MEMORY=65536
KANAME_AUTHN__LOGIN__HASHER_ITERATIONS=3
KANAME_AUTHN__LOGIN__HASHER_PARALLELISM=4
KANAME_AUTHN__LOGIN__RECOVERY_CODE_TTL=5m
KANAME_AUTHN__LOGIN__VERIFICATION_CODE_TTL=30m
KANAME_AUTHN__LOGIN__VERIFICATION_CODE_ATTEMPTS=5
KANAME_AUTHN__LOGIN__VERIFICATION_RESEND_INTERVAL=60s
KANAME_AUTHN__LOGIN__VERIFICATION_RESEND_LIMIT=5
KANAME_AUTHN__LOGIN__VERIFICATION_RESEND_WINDOW=24h
KANAME_INVITE_MAIL__RELAY=127.0.0.1:14465
KANAME_INVITE_MAIL__FROM=kaname@kaname.local
KANAME_INVITE_MAIL__TLS_MODE=implicit
KANAME_INVITE_MAIL__CA_BUNDLE_FILE=/pki/ca.crt
KANAME_AUTHN__LOGIN__VERIFIER_CAPACITY=8
KANAME_AUTHN__LOGIN__MEMORY_RESERVE_BYTES=268435456
KANAME_AUTHN__REGISTRATION__ADMISSIONS_PER_WINDOW=10
KANAME_AUTHN__REGISTRATION__ADMISSION_WINDOW=1h
KANAME_AUTHN__SELF_SERVICE_FRESHNESS=15m
KANAME_AUTHN__ACCESS_KEYS__RP_ID=kaname.local
KANAME_AUTHN__ACCESS_KEYS__ORIGINS=https://console.kaname.local
KANAME_AUTHN__ACCESS_KEYS__ALGORITHMS=-7,-8,-257
KANAME_API_SERVER__LOGIN_LANE_ENDPOINT=0.0.0.0:9100
KANAME_API_SERVER__REST_ENDPOINT=0.0.0.0:9098
KANAME_API_SERVER__INTERNAL_REST_ENDPOINT=0.0.0.0:9099
KANAME_AUTHN__PRESENTED_CREDENTIAL__ENABLED=true
KANAME_AUTHN__PRESENTED_CREDENTIAL__AUDIENCE=https://kaname.local
KANAME_AUTHN__PRESENTED_CREDENTIAL__REVOCATION_CACHE_TTL=2s
KANAME_AUTHN__TOKEN_SIGNING__ENABLED=true
KANAME_AUTHN__TOKEN_SIGNING__ISSUER=https://kaname.local
KANAME_AUTHN__TOKEN_SIGNING__ALGORITHM=ES256
KANAME_AUTHN__TOKEN_SIGNING__ALLOWED_ALGORITHMS=ES256
KANAME_AUTHN__TOKEN_SIGNING__KEY_LIFETIME=2160h
KANAME_AUTHN__CLIENT_TOKEN__ENABLED=true
KANAME_AUTHN__CLIENT_TOKEN__WORKLOAD_FEDERATION_EXCHANGE_ENABLED=$wf_enabled
KANAME_AUTHN__CLIENT_TOKEN__ALLOWED_AUDIENCES=https://kaname.local,registry.kaname.local
KANAME_AUTHN__CLIENT_TOKEN__DEFAULT_AUDIENCE=https://kaname.local
KANAME_AUTHN__CLIENT_TOKEN__TOKEN_TTL=25m
KANAME_AUTHN__CLIENT_TOKEN__BODY_CEILING=16384
KANAME_AUTHN__CLIENT_TOKEN__IN_FLIGHT_CEILING=64
KANAME_AUTHN__CLIENT_TOKEN__EXCHANGES_PER_CLIENT_PER_SEC=100
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOFS_PER_SOURCE=1000
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOF_WINDOW=1m
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_PER_SOURCE_PER_SEC=100
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_IN_FLIGHT_CEILING=64
KANAME_AUTHN__CEREMONY__CODE_TTL=60s
KANAME_AUTHN__CEREMONY__REFRESH_TTL=168h
KANAME_INTERNAL_SERVER_MTLS_ENABLE=true
KANAME_INTERNAL_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_INTERNAL_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_INTERNAL_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_INTERNAL_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_INTERNALREST_SERVER_MTLS_ENABLE=true
KANAME_INTERNALREST_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_INTERNALREST_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_INTERNALREST_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_INTERNALREST_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_METRICS_SERVER_MTLS_ENABLE=true
KANAME_METRICS_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_METRICS_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_METRICS_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_METRICS_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_PUBLIC_SERVER_MTLS_ENABLE=true
KANAME_PUBLIC_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_PUBLIC_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_PUBLIC_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_PUBLIC_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_REST_SERVER_MTLS_ENABLE=true
KANAME_REST_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_REST_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_REST_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_REST_SERVER_MTLS_CLIENTAUTHMODE=server-tls-only
KANAME_JWKSPROXY_SERVER_MTLS_ENABLE=true
KANAME_JWKSPROXY_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_JWKSPROXY_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_JWKSPROXY_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_JWKSPROXY_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_REGISTRYTOKEN_SERVER_MTLS_ENABLE=true
KANAME_REGISTRYTOKEN_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_REGISTRYTOKEN_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_REGISTRYTOKEN_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_REGISTRYTOKEN_SERVER_MTLS_CLIENTAUTHMODE=optional-mutual
KANAME_LOGINLANE_SERVER_MTLS_ENABLE=true
KANAME_LOGINLANE_SERVER_MTLS_CERTFILE=/pki/srv.crt
KANAME_LOGINLANE_SERVER_MTLS_KEYFILE=/pki/srv.key
KANAME_LOGINLANE_SERVER_MTLS_CLIENTCAFILES=/pki/ca.crt
KANAME_LOGINLANE_SERVER_MTLS_CLIENTAUTHMODE=mutual
KANAME_REST_UPSTREAM_MTLS_ENABLE=true
KANAME_REST_UPSTREAM_MTLS_CERTFILE=/pki/srv.crt
KANAME_REST_UPSTREAM_MTLS_KEYFILE=/pki/srv.key
KANAME_REST_UPSTREAM_MTLS_CAFILES=/pki/ca.crt
KANAME_REST_UPSTREAM_MTLS_SERVERNAME=localhost
KANAME_INTERNALREST_UPSTREAM_MTLS_ENABLE=true
KANAME_INTERNALREST_UPSTREAM_MTLS_CERTFILE=/pki/srv.crt
KANAME_INTERNALREST_UPSTREAM_MTLS_KEYFILE=/pki/srv.key
KANAME_INTERNALREST_UPSTREAM_MTLS_CAFILES=/pki/ca.crt
KANAME_INTERNALREST_UPSTREAM_MTLS_SERVERNAME=localhost
EOF

  docker rm -f "$ctr_name" >/dev/null 2>&1 || true
  KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM="$(cat "$RUN/bootstrap-sa.key")" \
  docker run -d --name "$ctr_name" --network kind \
    --memory 1280m --memory-swap 1280m \
    --env-file "$env_file" \
    -e KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM \
    -p 127.0.0.1::9096 \
    -p 127.0.0.1::9097 \
    -p 127.0.0.1::9098 \
    -v "$BIN:/bin-kaname:ro" -v "$PKI:/pki:ro" \
    --entrypoint "" "$ALPINE_IMAGE" \
    /bin-kaname/kaname >/dev/null

  local p9097 i
  p9097="$(docker port "$ctr_name" 9097/tcp | head -n 1 | awk -F: '{print $NF}')"
  for i in $(seq 1 60); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$ctr_name" 2>/dev/null || true)" != "true" ]; then
      docker logs "$ctr_name" 2>&1 | tail -n 50 >&2
      die "$ctr_name exited prematurely"
    fi
    if curl -fsS --cacert "$PKI/ca.crt" --cert "$PKI/srv.crt" --key "$PKI/srv.key" \
        "https://localhost:$p9097/.well-known/kaname/jwks.json" >/dev/null 2>&1; then
      say "$ctr_name ready (attempt $i)."
      return 0
    fi
    sleep 1
  done
  docker logs "$ctr_name" 2>&1 | tail -n 50 >&2
  die "$ctr_name did not become ready"
}

kaname_url() {
  printf 'https://localhost:%s' "$(docker port "$1" "$2/tcp" | head -n 1 | awk -F: '{print $NF}')"
}

# Initialize the Kaname signing key before either physical restore point.
start_kaname_for_local_pg kaname-cnpg-svc-src 30432 "true" "cnpg-src-ca.crt"

say "Triggering real CNPG Backup 'kaname-pg-src-bkp-1' (method: barmanObjectStore)..."
"${KCTL[@]}" -n "$NS" apply -f - >/dev/null <<'EOF'
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata:
  name: kaname-pg-src-bkp-1
spec:
  method: barmanObjectStore
  cluster:
    name: kaname-pg-src
EOF
for i in $(seq 1 90); do
  bphase="$("${KCTL[@]}" -n "$NS" get backup kaname-pg-src-bkp-1 -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  if [ "$bphase" = "completed" ]; then
    BACKUP_ID="$("${KCTL[@]}" -n "$NS" get backup kaname-pg-src-bkp-1 -o jsonpath='{.status.backupId}')"
    say "CNPG Backup kaname-pg-src-bkp-1 completed (backupId=$BACKUP_ID)."
    break
  fi
  [ "$i" -lt 90 ] || die "CNPG Backup did not complete (phase=$bphase)"
  sleep 2
done

# Capture T1 restore point AFTER base backup consistent point and BEFORE post-T1 bans/Provider B!
PRIMARY_POD="$("${KCTL[@]}" -n "$NS" get cluster kaname-pg-src -o jsonpath='{.status.currentPrimary}')"
T1_LSN="$("${KCTL[@]}" -n "$NS" exec "$PRIMARY_POD" -- psql -U postgres -d kaname -tAc "SELECT pg_create_restore_point('kaname_dr_t1');")"
T1_TS="$("${KCTL[@]}" -n "$NS" exec "$PRIMARY_POD" -- psql -U postgres -d kaname -tAc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US+00');")"
switch_and_wait_cnpg_wal_archived "$PRIMARY_POD"

# Begin the independent T1 restore while T2 is still being prepared.
deploy_cnpg_recovery_cluster kaname-pg-rec-t1 kaname_dr_t1

say "Applying post-T1 mutations (Provider B, emergency RevokeKey(K1), SAKey.Revoke fence, durable SIEM receipt)..."
"$BIN/e2e-ops-verifier" dr-pitr-post-t1 --pg-dsn "$SRC_DSN" --state-file "$DR_STATE" \
  --issuance-url "$(kaname_url kaname-cnpg-svc-src 9096)" \
  --introspection-url "$(kaname_url kaname-cnpg-svc-src 9097)" \
  --rest-url "$(kaname_url kaname-cnpg-svc-src 9098)" --pki-dir "$PKI"
T2_LSN="$("${KCTL[@]}" -n "$NS" exec "$PRIMARY_POD" -- psql -U postgres -d kaname -tAc "SELECT pg_create_restore_point('kaname_dr_t2');")"
T2_TS="$("${KCTL[@]}" -n "$NS" exec "$PRIMARY_POD" -- psql -U postgres -d kaname -tAc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US+00');")"
switch_and_wait_cnpg_wal_archived "$PRIMARY_POD"
say "CNPG PITR restore points captured: T1=kaname_dr_t1 ($T1_LSN @ $T1_TS), T2=kaname_dr_t2 ($T2_LSN @ $T2_TS)"

# 1. CNPG Recovery to T2 (latest point with bans, fences, Provider B, durable SIEM receipt).
deploy_cnpg_recovery_cluster kaname-pg-rec-t2 kaname_dr_t2
wait_cnpg_cluster kaname-pg-rec-t2
"${KCTL[@]}" -n "$NS" get secret kaname-pg-rec-t2-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "$PKI/cnpg-rec-t2-ca.crt"
chmod 644 "$PKI/cnpg-rec-t2-ca.crt"
expose_cnpg_nodeport kaname-pg-rec-t2 30433 25433
T2_DSN="postgresql://kaname:stand@127.0.0.1:25433/kaname?sslmode=verify-ca&sslrootcert=$PKI/cnpg-rec-t2-ca.crt"
start_kaname_for_local_pg kaname-cnpg-svc-t2 30433 "true" "cnpg-rec-t2-ca.crt"
T2_ISS="https://localhost:$(docker port kaname-cnpg-svc-t2 9096/tcp | head -n 1 | awk -F: '{print $NF}')"
"$BIN/e2e-ops-verifier" dr-pitr-check-t2 \
  --pg-dsn "$T2_DSN" --issuance-url "$T2_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" \
  --introspection-url "$(kaname_url kaname-cnpg-svc-t2 9097)" \
  --rest-url "$(kaname_url kaname-cnpg-svc-t2 9098)"

# 2. CNPG Recovery to EARLIER POINT T1 (before RevokeKey(K1) and Provider B!).
wait_cnpg_cluster kaname-pg-rec-t1
"${KCTL[@]}" -n "$NS" get secret kaname-pg-rec-t1-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "$PKI/cnpg-rec-t1-ca.crt"
chmod 644 "$PKI/cnpg-rec-t1-ca.crt"
expose_cnpg_nodeport kaname-pg-rec-t1 30434 25434
T1_DSN="postgresql://kaname:stand@127.0.0.1:25434/kaname?sslmode=verify-ca&sslrootcert=$PKI/cnpg-rec-t1-ca.crt"

start_kaname_for_local_pg kaname-cnpg-svc-t1 30434 "false" "cnpg-rec-t1-ca.crt"
T1_ISS="https://localhost:$(docker port kaname-cnpg-svc-t1 9096/tcp | head -n 1 | awk -F: '{print $NF}')"
"$BIN/e2e-ops-verifier" dr-pitr-check-t1 \
  --pg-dsn "$T1_DSN" --issuance-url "$T1_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" --phase stopped

start_kaname_for_local_pg kaname-cnpg-svc-t1 30434 "true" "cnpg-rec-t1-ca.crt"
T1_ISS="https://localhost:$(docker port kaname-cnpg-svc-t1 9096/tcp | head -n 1 | awk -F: '{print $NF}')"
"$BIN/e2e-ops-verifier" dr-pitr-check-t1 \
  --pg-dsn "$T1_DSN" --issuance-url "$T1_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" --phase serving \
  --introspection-url "$(kaname_url kaname-cnpg-svc-t1 9097)" \
  --rest-url "$(kaname_url kaname-cnpg-svc-t1 9098)" \
  --t1-lsn "$T1_LSN" --t2-lsn "$T2_LSN" --t1-timestamp "$T1_TS" --t2-timestamp "$T2_TS" \
  --git-sha "$GIT_SHA" --kaname-binary-sha256 "$KANAME_BIN_SHA256" \
  --report-path "$REPORT_DIR/cnpg-dr.json"

say "CLOUDNATIVEPG (CNPG) BACKUP & EARLIER-POINT RECOVERY DR PASSED (report: $REPORT_DIR/cnpg-dr.json)"
