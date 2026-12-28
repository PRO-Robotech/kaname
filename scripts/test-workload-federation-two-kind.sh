#!/usr/bin/env bash

# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Reproducible R4 two-cluster kind workload federation E2E runner
# (PRO-Robotech/kaname#1185, PRO-Robotech/kaname#1186).
#
# Modes:
#   run     (default) setup -> run full E2E -> scan logs -> write report -> cleanup
#   up                setup two kind clusters + PG16 + sink + production-posture kaname
#   cleanup           tear down clusters, containers, and temporary runtime state

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SUITE_DIR="$ROOT/tests/e2e/workload-federation-two-kind"

MODE="${1:-run}"
case "$MODE" in
  run|up|cleanup) ;;
  *)
    printf 'usage: %s [run|up|cleanup]\n' "$0" >&2
    exit 64
    ;;
esac

CLUSTER_A="kaname-r4-kind-a"
CLUSTER_B="kaname-r4-kind-b"
PG_CONTAINER="kaname-r4-pg"
SINK_CONTAINER="kaname-r4-sink"
SVC_CONTAINER="kaname-r4-svc"
PROBE_IMAGE="kaname-r4-probe:local"
PG_IMAGE="${KANAME_E2E_PG_IMAGE:-postgres:16-alpine}"
ALPINE_IMAGE="${KANAME_E2E_ALPINE_IMAGE:-alpine:3.21}"

STATE_DIR="${KANAME_E2E_STATE_DIR:-$ROOT/.e2e-two-kind}"
REPORT_DIR="${KANAME_E2E_REPORT_DIR:-$STATE_DIR/report}"
ROTATIONS="${KANAME_E2E_ROTATIONS:-2}"
ROTATION_TIMEOUT="${KANAME_E2E_ROTATION_TIMEOUT:-25m}"

say() { printf '[r4-two-kind] %s\n' "$*"; }
die() { printf '[r4-two-kind] ERROR: %s\n' "$*" >&2; exit 1; }

need_tool() {
  command -v "$1" >/dev/null 2>&1 || die "required tool not found in PATH: $1"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

cleanup_all() {
  say "Cleaning up containers, kind clusters, and temporary state..."
  docker rm -fv "$SVC_CONTAINER" "$SINK_CONTAINER" "$PG_CONTAINER" >/dev/null 2>&1 || true
  kind delete cluster --name "$CLUSTER_A" >/dev/null 2>&1 || true
  kind delete cluster --name "$CLUSTER_B" >/dev/null 2>&1 || true
  if [ "$MODE" = "cleanup" ] || [ "$REPORT_DIR" != "$STATE_DIR/report" ]; then
    rm -rf -- "$STATE_DIR"
  else
    rm -rf -- "$STATE_DIR/pki" "$STATE_DIR/bin" "$STATE_DIR/kube" "$STATE_DIR/run"
  fi
  say "Cleanup complete."
}

if [ "$MODE" = "cleanup" ]; then
  cleanup_all
  exit 0
fi

for tool in docker kind kubectl go openssl curl; do
  need_tool "$tool"
done

if [ "$MODE" = "run" ]; then
  trap cleanup_all EXIT
fi

# Start from a clean slate so no stale clusters/containers interfere.
docker rm -fv "$SVC_CONTAINER" "$SINK_CONTAINER" "$PG_CONTAINER" >/dev/null 2>&1 || true
kind delete cluster --name "$CLUSTER_A" >/dev/null 2>&1 || true
kind delete cluster --name "$CLUSTER_B" >/dev/null 2>&1 || true
rm -rf -- "$STATE_DIR/pki" "$STATE_DIR/bin" "$STATE_DIR/kube" "$STATE_DIR/run"

PKI="$STATE_DIR/pki"
BIN="$STATE_DIR/bin"
KUBE="$STATE_DIR/kube"
RUN="$STATE_DIR/run"
mkdir -p "$PKI" "$BIN" "$KUBE" "$RUN" "$REPORT_DIR"
chmod 700 "$PKI" "$RUN"

RAW_DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "$RAW_DOCKER_ARCH" in
  aarch64|arm64) DOCKER_GOARCH="arm64" ;;
  x86_64|amd64)  DOCKER_GOARCH="amd64" ;;
  *) die "unsupported Docker architecture: $RAW_DOCKER_ARCH" ;;
esac

GIT_SHA="$(git -C "$ROOT" rev-parse HEAD)"
KIND_VERSION="$(kind version | head -n 1)"
say "Building static Linux/$DOCKER_GOARCH binaries (GOWORK=off, git=$GIT_SHA)..."
(
  cd "$ROOT"
  GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$DOCKER_GOARCH" go build -o "$BIN/kaname" ./cmd/kaname
  GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$DOCKER_GOARCH" go build -o "$BIN/kaname-migrator" ./cmd/migrator
  GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$DOCKER_GOARCH" go build -o "$BIN/workload-probe" ./tests/e2e/workload-federation-two-kind/cmd/workload-probe
  GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$DOCKER_GOARCH" go build -o "$BIN/e2e-sink" ./tests/e2e/workload-federation-two-kind/cmd/e2e-sink
  GOWORK=off go build -o "$BIN/e2e-driver" ./tests/e2e/workload-federation-two-kind/cmd/e2e-driver
)

KANAME_SHA256="$(sha256_file "$BIN/kaname")"
MIGRATOR_SHA256="$(sha256_file "$BIN/kaname-migrator")"
say "Built kaname ($KANAME_SHA256) and kaname-migrator ($MIGRATOR_SHA256)"

printf '%s\n' '{"registration-account-writers":{"assignments":[],"disabled":[],"retire-cluster-writer":false}}' \
  > "$BIN/registration-writers.json"

say "Generating ephemeral PKI (CA + server cert + edge cert)..."
cat > "$PKI/openssl.cnf" <<EOF
[req]
distinguished_name=dn
[dn]
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[v3_srv]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:localhost,DNS:kaname,DNS:kaname.local,DNS:kaname.e2e.internal,DNS:kaname-r4-pg,DNS:kaname-r4-sink,DNS:sink.e2e.internal,IP:127.0.0.1,URI:spiffe://kaname.local/ns/kaname/sa/kaname
[v3_edge]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=URI:spiffe://kaname.local/ns/kaname/sa/kacho-api-gateway
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=kaname-r4-e2e-ca' \
  -config "$PKI/openssl.cnf" -extensions v3_ca \
  -keyout "$PKI/ca.key" -out "$PKI/ca.crt" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes -subj '/CN=kaname' \
  -keyout "$PKI/srv.key" -out "$PKI/srv.csr" >/dev/null 2>&1
openssl x509 -req -in "$PKI/srv.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
  -CAcreateserial -days 2 -extfile "$PKI/openssl.cnf" -extensions v3_srv \
  -out "$PKI/srv.crt" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes -subj '/CN=kacho-api-gateway' \
  -keyout "$PKI/edge.key" -out "$PKI/edge.csr" >/dev/null 2>&1
openssl x509 -req -in "$PKI/edge.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
  -CAcreateserial -days 2 -extfile "$PKI/openssl.cnf" -extensions v3_edge \
  -out "$PKI/edge.crt" >/dev/null 2>&1

cp "$PKI/srv.crt" "$PKI/pg.crt"
cp "$PKI/srv.key" "$PKI/pg.key"

say "Building $PROBE_IMAGE container image..."
docker build -q -f "$SUITE_DIR/Dockerfile.probe" -t "$PROBE_IMAGE" "$BIN" >/dev/null

say "Creating two real kind clusters ($CLUSTER_A and $CLUSTER_B)..."
kind create cluster --config "$SUITE_DIR/kind-a.yaml" --kubeconfig "$KUBE/kind-a.kubeconfig"
kind create cluster --config "$SUITE_DIR/kind-b.yaml" --kubeconfig "$KUBE/kind-b.kubeconfig"

say "Loading $PROBE_IMAGE into both kind clusters..."
kind load docker-image "$PROBE_IMAGE" --name "$CLUSTER_A"
kind load docker-image "$PROBE_IMAGE" --name "$CLUSTER_B"

say "Starting PostgreSQL 16 (TLS enabled) on kind Docker network..."
docker run --rm -v "$PKI:/k" "$PG_IMAGE" \
  sh -c 'chown 70:70 /k/pg.key /k/pg.crt && chmod 600 /k/pg.key && chmod 644 /k/pg.crt'

docker run -d --name "$PG_CONTAINER" --network kind --network-alias kaname-r4-pg \
  -e POSTGRES_PASSWORD=stand -e POSTGRES_USER=kaname -e POSTGRES_DB=kaname \
  -p 127.0.0.1::5432 \
  -v "$PKI/pg.crt:/tls/server.crt:ro" -v "$PKI/pg.key:/tls/server.key:ro" \
  "$PG_IMAGE" \
  -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c max_connections=160 >/dev/null

for i in $(seq 1 60); do
  if docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U kaname >/dev/null 2>&1; then
    break
  fi
  [ "$i" -lt 60 ] || die "PostgreSQL did not become ready in 60s"
  sleep 1
done

say "Running kaname-migrator up against PostgreSQL 16..."
run_migrator() {
  docker run --rm --network kind \
    -v "$BIN:/bin-kaname:ro" \
    -e KANAME_DB_HOST=kaname-r4-pg \
    -e KANAME_DB_PORT=5432 \
    -e KANAME_DB_USER=kaname \
    -e KANAME_DB_NAME=kaname \
    -e KANAME_DB_PASSWORD=stand \
    -e KANAME_DB_SSLMODE=require \
    -e KANAME_STAND_EXECUTOR_DSN="${KANAME_STAND_EXECUTOR_DSN:-}" \
    -e MIGRATOR_DSN="${MIGRATOR_DSN:-}" \
    --entrypoint "" "$ALPINE_IMAGE" \
    /bin-kaname/kaname-migrator "$@"
}

pg_authority_psql() {
  docker exec -i "$PG_CONTAINER" sh -c '
    PGPASSWORD=$POSTGRES_PASSWORD PGSSLMODE=require exec psql -X --no-password \
      -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"
  ' sh -v runtime_role=kaname_stand_runtime -v executor_role=kaname_stand_executor "$@"
}

run_migrator up

openssl rand -hex 32 > "$RUN/wrapping.key"
openssl rand -hex 32 > "$RUN/second-factor.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$RUN/bootstrap-sa.key" >/dev/null 2>&1

say "Preparing FULL signed authority bundle (separated runtime & executor PG roles)..."
RUNTIME_PASSWORD="$(openssl rand -hex 32)"
EXECUTOR_PASSWORD="$(openssl rand -hex 32)"
BOOTSTRAP_PIN="$(openssl pkey -in "$RUN/bootstrap-sa.key" -pubout | sha256_stdin)"
EXECUTOR_DSN="postgresql://kaname_stand_executor:$EXECUTOR_PASSWORD@kaname-r4-pg:5432/kaname?sslmode=require"
OWNER_DSN="postgresql://kaname:stand@kaname-r4-pg:5432/kaname?sslmode=require"

{
  printf '\\set runtime_password %s\n\\set executor_password %s\n' "$RUNTIME_PASSWORD" "$EXECUTOR_PASSWORD"
  cat "$ROOT/tests/fixtures/stand-own-authority-logins.sql"
} | pg_authority_psql >/dev/null
pg_authority_psql -v migration_role=kaname < "$ROOT/deploy/sql/authority-runtime-role.sql" >/dev/null

run_migrator authority-bundle bootstrap --image-only --runtime-role kaname_stand_runtime
for action in stage-full activate-full verify-full; do
  run_migrator authority-bundle "$action" --image-only
done
for action in enroll-credential-writers enroll-user-unblock; do
  KANAME_STAND_EXECUTOR_DSN="$EXECUTOR_DSN" run_migrator authority-bundle "$action" \
    --full --image-only --runtime-role kaname_stand_runtime --executor-role kaname_stand_executor \
    --executor-dsn-from-env KANAME_STAND_EXECUTOR_DSN
done
pg_authority_psql < "$ROOT/tests/fixtures/stand-own-authority-writers.sql" >/dev/null
KANAME_STAND_EXECUTOR_DSN="$EXECUTOR_DSN" run_migrator authority-bundle enroll-service-account-writers \
  --full --image-only --runtime-role kaname_stand_runtime --executor-role kaname_stand_executor \
  --executor-dsn-from-env KANAME_STAND_EXECUTOR_DSN --bootstrap-pem-sha256 "$BOOTSTRAP_PIN"
KANAME_STAND_EXECUTOR_DSN="$EXECUTOR_DSN" run_migrator authority-bundle enroll-module-seed \
  --full --image-only --runtime-role kaname_stand_runtime --executor-role kaname_stand_executor \
  --executor-dsn-from-env KANAME_STAND_EXECUTOR_DSN
MIGRATOR_DSN="$OWNER_DSN" run_migrator authority-bundle stage-module-seed --full --image-only
say "FULL signed authority bundle enrolled and verified."

say "Starting e2e-sink (SMTP TLS + persistent fsync WAL HTTPS SIEM + redirect/TLS traps) on kind network..."
mkdir -p "$RUN/sink-state"
docker run -d --name "$SINK_CONTAINER" --network kind \
  --network-alias kaname-r4-sink --network-alias sink.e2e.internal \
  -p 127.0.0.1::18080 -p 127.0.0.1::18443 \
  -v "$BIN:/bin-kaname:ro" -v "$PKI:/pki:ro" -v "$RUN/sink-state:/state" \
  --entrypoint "" "$ALPINE_IMAGE" \
  /bin-kaname/e2e-sink --cert /pki/srv.crt --key /pki/srv.key --state-dir /state >/dev/null

SINK_PORT="$(docker port "$SINK_CONTAINER" 18080/tcp | head -n 1 | awk -F: '{print $NF}')"
[ -n "$SINK_PORT" ] || die "failed to resolve mapped port for e2e-sink"
SINK_TLS_PORT="$(docker port "$SINK_CONTAINER" 18443/tcp | head -n 1 | awk -F: '{print $NF}')"
[ -n "$SINK_TLS_PORT" ] || die "failed to resolve mapped HTTPS port for e2e-sink"

for i in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:$SINK_PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  [ "$i" -lt 30 ] || die "e2e-sink did not become ready"
  sleep 1
done

say "Starting production-posture kaname binary on kind network (FULL authority, R4 enabled, REVOCATION_CACHE_TTL=2s, SIEM enabled)..."
ENV_FILE="$RUN/kaname.env"
cat > "$ENV_FILE" <<EOF
KANAME_CONFIG_PATH=/bin-kaname/registration-writers.json
KANAME_BOOTSTRAP_TOKEN_AUDIENCE=https://kaname.local
KANAME_AUTHN__BOOTSTRAP_MINT__ALLOWED_CLIENT_SANS=spiffe://kaname.local/ns/kaname/sa/kaname
KANAME_DB_HOST=kaname-r4-pg
KANAME_DB_PORT=5432
KANAME_DB_USER=kaname_stand_runtime
KANAME_DB_NAME=kaname
KANAME_DB_PASSWORD=$RUNTIME_PASSWORD
KANAME_DB_SSLMODE=require
KANAME_AUTHORITY_PROTOCOL__PARTICIPATION=participant
KANAME_AUTHORITY_PROTOCOL__FULL_SEMANTICS=true
KANAME_REPOSITORY__POSTGRES__MAX_CONNS=8
KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET=2
KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__USER=kaname_stand_executor
KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__PASSWORD_FROM_ENV=KANAME_OWN_STAND_EXECUTOR_PASSWORD
KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__MAX_CONNS=4
KANAME_OWN_STAND_EXECUTOR_PASSWORD=$EXECUTOR_PASSWORD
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
KANAME_OWN_CEILINGS__ACCOUNTS_PER_IDENTITY=3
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
KANAME_INVITE_MAIL__RELAY=kaname-r4-sink:14465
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
KANAME_AUTHN__TOKEN_SIGNING__ALGORITHM=RS256
KANAME_AUTHN__TOKEN_SIGNING__ALLOWED_ALGORITHMS=RS256
KANAME_AUTHN__TOKEN_SIGNING__KEY_LIFETIME=2160h
KANAME_AUTHN__CLIENT_TOKEN__ENABLED=true
KANAME_AUTHN__CLIENT_TOKEN__ALLOWED_AUDIENCES=https://kaname.local,registry.kaname.local
KANAME_AUTHN__CLIENT_TOKEN__DEFAULT_AUDIENCE=https://kaname.local
KANAME_AUTHN__CLIENT_TOKEN__TOKEN_TTL=25m
KANAME_AUTHN__CLIENT_TOKEN__BODY_CEILING=16384
KANAME_AUTHN__CLIENT_TOKEN__IN_FLIGHT_CEILING=32
KANAME_AUTHN__CLIENT_TOKEN__EXCHANGES_PER_CLIENT_PER_SEC=20
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOFS_PER_SOURCE=50
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOF_WINDOW=15m
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_PER_SOURCE_PER_SEC=20
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_IN_FLIGHT_CEILING=32
KANAME_AUTHN__CEREMONY__CODE_TTL=60s
KANAME_AUTHN__CEREMONY__REFRESH_TTL=168h
KANAME_AUDIT_SIEM_SINK_URL=https://sink.e2e.internal:18443/v1/siem/batches
KANAME_AUDIT_SIEM_TLS_CA_FILE=/pki/ca.crt
KANAME_AUDIT_SIEM_POLL_INTERVAL=500ms
KANAME_AUDIT_SIEM_BATCH_SIZE=100
KANAME_AUDIT_SIEM_SOURCE_CLUSTER=kaname-two-kind-e2e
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

start_kaname() {
  local exchange registration_disabled
  case "$1" in
    serving) exchange=true; registration_disabled=false ;;
    compatible-stop) exchange=false; registration_disabled=true ;;
    *) die "invalid federation profile" ;;
  esac
  KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM="$(cat "$RUN/bootstrap-sa.key")" \
  docker run -d --name "$SVC_CONTAINER" --network kind \
    --network-alias kaname --network-alias kaname.local --network-alias kaname.e2e.internal \
    --memory 1280m --memory-swap 1280m \
    --env-file "$ENV_FILE" \
    -e KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM \
    -e "KANAME_AUTHN__CLIENT_TOKEN__WORKLOAD_FEDERATION_EXCHANGE_ENABLED=$exchange" \
    -e "KANAME_AUTHN__CLIENT_TOKEN__WORKLOAD_FEDERATION_REGISTRATION_DISABLED=$registration_disabled" \
    -p "127.0.0.1:${PORT_9090:-}:9090" \
    -p "127.0.0.1:${PORT_9091:-}:9091" \
    -p "127.0.0.1:${PORT_9095:-}:9095" \
    -p "127.0.0.1:${PORT_9096:-}:9096" \
    -p "127.0.0.1:${PORT_9097:-}:9097" \
    -p "127.0.0.1:${PORT_9098:-}:9098" \
    -p "127.0.0.1:${PORT_9099:-}:9099" \
    -p "127.0.0.1:${PORT_9100:-}:9100" \
    -v "$BIN:/bin-kaname:ro" -v "$PKI:/pki:ro" \
    --entrypoint "" "$ALPINE_IMAGE" \
    /bin-kaname/kaname >/dev/null
}

start_kaname serving

port_of() {
  docker port "$SVC_CONTAINER" "$1/tcp" | head -n 1 | awk -F: '{print $NF}'
}

PORT_9090="$(port_of 9090)"
PORT_9091="$(port_of 9091)"
PORT_9095="$(port_of 9095)"
PORT_9096="$(port_of 9096)"
PORT_9097="$(port_of 9097)"
PORT_9098="$(port_of 9098)"
PORT_9099="$(port_of 9099)"
PORT_9100="$(port_of 9100)"
PG_PORT="$(docker port "$PG_CONTAINER" 5432/tcp | head -n 1 | awk -F: '{print $NF}')"
[ -n "$PG_PORT" ] || die "failed to resolve mapped port for PostgreSQL"
PG_HOST_DSN="postgresql://kaname:stand@127.0.0.1:$PG_PORT/kaname?sslmode=verify-full&sslrootcert=$PKI/ca.crt"

capture_kaname_logs() {
  local log_file="$RUN/kaname-$1.log"
  docker logs "$SVC_CONTAINER" > "$log_file" 2>&1
  if grep -Eq 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|BEGIN [A-Z0-9 ]*PRIVATE KEY|Bearer [A-Za-z0-9._-]{16,}' "$log_file"; then
    die "raw JWT, private key, or Bearer token detected in kaname container logs"
  fi
}

wait_for_kaname() {
  local i
  say "Waiting for kaname listeners and JWKS readiness (9097->$PORT_9097, 9098->$PORT_9098)..."
  for i in $(seq 1 60); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$SVC_CONTAINER" 2>/dev/null || true)" != "true" ]; then
      capture_kaname_logs failed-startup
      tail -n 50 "$RUN/kaname-failed-startup.log" >&2
      die "kaname container exited prematurely during startup"
    fi
    if curl -fsS --max-time 2 --cacert "$PKI/ca.crt" --cert "$PKI/srv.crt" --key "$PKI/srv.key" \
        "https://localhost:$PORT_9097/.well-known/kaname/jwks.json" >/dev/null 2>&1 &&
        curl -sS --max-time 2 --cacert "$PKI/ca.crt" \
        "https://localhost:$PORT_9098/iam/v1/identityProviders" >/dev/null 2>&1; then
      say "kaname is ready (attempt $i)."
      return
    fi
    sleep 1
  done
  capture_kaname_logs failed-startup
  tail -n 50 "$RUN/kaname-failed-startup.log" >&2
  die "kaname did not become ready"
}

wait_for_kaname

if [ "$MODE" = "up" ]; then
  say "Infrastructure is UP."
  say "  kind-a kubeconfig: $KUBE/kind-a.kubeconfig"
  say "  kind-b kubeconfig: $KUBE/kind-b.kubeconfig"
  say "  PKI dir:           $PKI"
  say "  Kaname REST:       https://localhost:$PORT_9098"
  say "  Kaname Issuance:   https://localhost:$PORT_9096"
  say "  e2e-sink control:  http://127.0.0.1:$SINK_PORT"
  say "  PostgreSQL TLS:    127.0.0.1:$PG_PORT (ca=$PKI/ca.crt)"
  exit 0
fi

switch_kaname_profile() {
  local previous
  case "$1" in
    compatible-stop) previous=serving-before-stop ;;
    serving) previous=compatible-stop ;;
    *) die "invalid federation profile" ;;
  esac
  say "Restarting the same Kaname binary in $1 mode on the existing PostgreSQL schema..."
  docker stop -t 10 "$SVC_CONTAINER" >/dev/null
  capture_kaname_logs "$previous"
  docker rm -v "$SVC_CONTAINER" >/dev/null
  start_kaname "$1"
  wait_for_kaname
}

PROFILE_SWITCH="$RUN/switch-kaname-profile"
{
  printf '#!/usr/bin/env bash\nset -euo pipefail\n'
  declare -f say die start_kaname capture_kaname_logs wait_for_kaname switch_kaname_profile
  printf 'switch_kaname_profile "$@"\n'
} > "$PROFILE_SWITCH"
chmod 700 "$PROFILE_SWITCH"
export SVC_CONTAINER BIN PKI RUN ENV_FILE ALPINE_IMAGE
export PORT_9090 PORT_9091 PORT_9095 PORT_9096 PORT_9097 PORT_9098 PORT_9099 PORT_9100

say "Running e2e-driver (rotations=$ROTATIONS, rotation-timeout=$ROTATION_TIMEOUT)..."
KANAME_E2E_PG_DSN="$PG_HOST_DSN" "$BIN/e2e-driver" \
  --pki-dir "$PKI" \
  --grpc-addr "localhost:$PORT_9091" \
  --issuance-url "https://localhost:$PORT_9096" \
  --jwks-url "https://localhost:$PORT_9097" \
  --public-url "https://localhost:$PORT_9098" \
  --internal-url "https://localhost:$PORT_9099" \
  --login-lane-url "https://localhost:$PORT_9100" \
  --sink-url "http://127.0.0.1:$SINK_PORT" \
  --siem-reader-port "$SINK_TLS_PORT" \
  --kubeconfig-a "$KUBE/kind-a.kubeconfig" \
  --kubeconfig-b "$KUBE/kind-b.kubeconfig" \
  --git-sha "$GIT_SHA" \
  --kaname-sha256 "$KANAME_SHA256" \
  --migrator-sha256 "$MIGRATOR_SHA256" \
  --kind-version "$KIND_VERSION" \
  --report-dir "$REPORT_DIR" \
  --switch-kaname-profile "$PROFILE_SWITCH" \
  --rotations "$ROTATIONS" \
  --rotation-timeout "$ROTATION_TIMEOUT"

say "Scanning kaname container logs for forbidden raw secrets..."
capture_kaname_logs serving-after-stop
say "Log secret scan passed (0 matches). Sanitized reports written to $REPORT_DIR"
