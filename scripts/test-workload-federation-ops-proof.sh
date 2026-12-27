#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Reproducible operational proof harness for R4 Workload Federation (PR kaname#1256):
#   1. e03: Real multi-process Kaname E03 (>= 2 independent kaname OS processes
#      sharing PostgreSQL 16, revocationCacheTtl=2s, InvalidationWatcher) with
#      >= 1,000 observations per (replica x class x path x load) cell (80,000 total)
#      across direct_project_api, introspect, real active open_stream (<= 1s
#      recheck + fresh_until), and new_exchange, separate transport_errors, and
#      receiver fault checks (PRO-Robotech/kaname#1196).
#   2. replica-rotation: Real PostgreSQL 16 Primary + Streaming Standby Replica
#      (pg_basebackup -R, pg_wal_replay_pause/resume) + 2 real kaname processes
#      verifying K1 -> K1+K2 -> K2 + emergency RevokeKey(K1) under standby lag.
#   3. dr-pitr: Real external PostgreSQL 16 physical pg_basebackup + WAL archive
#      PITR restore to BOTH latest (T2) and earlier point (T1), booting real
#      kaname against both restored DBs including safe stop-exchange startup,
#      ban/fence reconciliation, and non-colliding assertion_audience.
#
# Usage:
#   bash scripts/test-workload-federation-ops-proof.sh [all|e03|replica-rotation|dr-pitr]

set -euo pipefail

STAGE="${1:-all}"
PER_CELL="${KANAME_E03_PER_CELL:-1000}"
case "$STAGE" in all|e03|replica-rotation|dr-pitr) ;; *) printf "Unknown ops proof stage: %s\n" "$STAGE" >&2; exit 2 ;; esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
PG_IMAGE="${KANAME_E2E_PG_IMAGE:-postgres:16-alpine}"
ALPINE_IMAGE="${KANAME_E2E_ALPINE_IMAGE:-mirror.gcr.io/library/alpine:3.24}"
NET_NAME="${KANAME_OPS_NET:-kaname-ops-proof-net}"
REPORT_DIR="${KANAME_OPS_REPORT_DIR:-$ROOT/.tmp-ops-proof-report}"

say() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

RUN="$(mktemp -d "${TMPDIR:-/tmp}/kaname-ops-proof.XXXXXX")"
BIN="$RUN/bin"
PKI="$RUN/pki"
WAL_ARCH="$RUN/wal-archive"
BACKUP_DIR="$RUN/backup"
mkdir -p "$BIN" "$PKI" "$WAL_ARCH" "$BACKUP_DIR" "$REPORT_DIR"
chmod 777 "$WAL_ARCH" "$BACKUP_DIR"

CONTAINERS=(
  kaname-ops-pg-primary
  kaname-ops-pg-standby
  kaname-ops-r1
  kaname-ops-r2
  kaname-ops-dr-pg-t2
  kaname-ops-dr-pg-t1
  kaname-ops-dr-kaname-src
  kaname-ops-dr-kaname-t2
  kaname-ops-dr-kaname-t1
)

cleanup() {
  local rc=$?
  say "Cleaning up ops-proof containers & temp dir..."
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$RUN"
  exit "$rc"
}
trap cleanup EXIT

for c in "${CONTAINERS[@]}"; do
  docker rm -f "$c" >/dev/null 2>&1 || true
done
docker network rm "$NET_NAME" >/dev/null 2>&1 || true
docker network create "$NET_NAME" >/dev/null

# Detect Docker container Linux architecture.
DOCKER_ARCH="$(docker info --format '{{.Architecture}}' 2>/dev/null || uname -m)"
case "$DOCKER_ARCH" in
  aarch64|arm64) TARGET_GOARCH=arm64 ;;
  x86_64|amd64)  TARGET_GOARCH=amd64 ;;
  *) die "unsupported Docker architecture: $DOCKER_ARCH" ;;
esac

GIT_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
say "Compiling Linux/$TARGET_GOARCH kaname + kaname-migrator and host e2e-ops-verifier (git=$GIT_SHA)..."
(
  cd "$ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/kaname" ./cmd/kaname
  CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_GOARCH" GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/kaname-migrator" ./cmd/migrator
  GOWORK=off "$GO_BIN" build -trimpath -o "$BIN/e2e-ops-verifier" ./tests/e2e/workload-federation-two-kind/cmd/e2e-ops-verifier
)
KANAME_BIN_SHA256="$(sha256_file "$BIN/kaname")"
say "kaname binary SHA-256: $KANAME_BIN_SHA256"

# Generate shared test PKI (CA + server/client cert with SPIFFE SAN + PG TLS cert).
say "Generating test PKI..."
cat > "$PKI/ca.cnf" <<'EOF'
[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=kaname-ops-ca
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
subjectAltName=DNS:localhost,DNS:kaname,DNS:kaname.local,DNS:kaname-ops-r1,DNS:kaname-ops-r2,DNS:kaname-ops-dr-kaname-t2,DNS:kaname-ops-dr-kaname-t1,IP:127.0.0.1,URI:spiffe://kaname.local/ns/kaname/sa/kaname
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$PKI/srv.key" -out "$PKI/srv.csr" -config "$PKI/srv.cnf" >/dev/null 2>&1
openssl x509 -req -in "$PKI/srv.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
  -out "$PKI/srv.crt" -days 2 -extensions v3_req -extfile "$PKI/srv.cnf" >/dev/null 2>&1

cat > "$PKI/pg.cnf" <<'EOF'
[req]
distinguished_name=dn
req_extensions=v3_req
prompt=no
[dn]
CN=kaname-ops-pg-primary
[v3_req]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:kaname-ops-pg-primary,DNS:kaname-ops-pg-standby,DNS:kaname-ops-dr-pg-t2,DNS:kaname-ops-dr-pg-t1,DNS:localhost,IP:127.0.0.1
EOF
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$PKI/pg.key" -out "$PKI/pg.csr" -config "$PKI/pg.cnf" >/dev/null 2>&1
openssl x509 -req -in "$PKI/pg.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
  -out "$PKI/pg.crt" -days 2 -extensions v3_req -extfile "$PKI/pg.cnf" >/dev/null 2>&1
docker run --rm -v "$PKI:/k" "$PG_IMAGE" \
  sh -c 'chown 70:70 /k/pg.key /k/pg.crt && chmod 600 /k/pg.key && chmod 644 /k/pg.crt /k/ca.crt /k/srv.crt && chmod 644 /k/srv.key'

printf '%s\n' '{"registration-account-writers":{"assignments":[],"disabled":[],"retire-cluster-writer":false}}' \
  > "$BIN/registration-writers.json"

openssl rand -hex 32 > "$RUN/wrapping.key"
openssl rand -hex 32 > "$RUN/second-factor.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$RUN/bootstrap-sa.key" >/dev/null 2>&1

wait_pg_ready() {
  local ctr="$1"
  local i
  for i in $(seq 1 60); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$ctr" 2>/dev/null || true)" != "true" ]; then
      docker logs "$ctr" 2>&1 | tail -n 40 >&2 || true
      die "PostgreSQL container $ctr exited prematurely"
    fi
    if docker exec "$ctr" pg_isready -h 127.0.0.1 -U kaname >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs "$ctr" 2>&1 | tail -n 40 >&2 || true
  die "PostgreSQL container $ctr did not become ready"
}

switch_and_wait_wal_archived() {
  local before
  before="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT archived_count FROM pg_stat_archiver;" | tr -d '[:space:]')"
  docker exec kaname-ops-pg-primary psql -U kaname -d kaname -c "SELECT pg_switch_wal();" >/dev/null
  local i cur
  for i in $(seq 1 30); do
    cur="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT archived_count FROM pg_stat_archiver;" | tr -d '[:space:]')"
    if [ -n "$cur" ] && [ "$cur" -gt "$before" ]; then
      return 0
    fi
    sleep 0.5
  done
  die "WAL archive did not advance after pg_switch_wal (before=$before cur=${cur:-?})"
}

start_kaname_instance() {
  local ctr_name="$1"
  local db_host="$2"
  local slave_url="$3"
  local wf_enabled="$4"
  local env_file="$RUN/${ctr_name}.env"

  cat > "$env_file" <<EOF
KANAME_CONFIG_PATH=/bin-kaname/registration-writers.json
KANAME_BOOTSTRAP_TOKEN_AUDIENCE=https://kaname.local
KANAME_AUTHN__BOOTSTRAP_MINT__ALLOWED_CLIENT_SANS=spiffe://kaname.local/ns/kaname/sa/kaname
KANAME_DB_HOST=$db_host
KANAME_DB_PORT=5432
KANAME_DB_USER=kaname
KANAME_DB_NAME=kaname
KANAME_DB_PASSWORD=stand
KANAME_DB_SSLMODE=require
KANAME_AUTHORITY_PROTOCOL__PARTICIPATION=legacy
KANAME_REPOSITORY__POSTGRES__MAX_CONNS=40
KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET=2
KANAME_REPOSITORY__POSTGRES__SLAVE_URL=$slave_url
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
KANAME_API_SERVER__REST_LIMITS__MAX_IN_FLIGHT=512
KANAME_API_SERVER__RATE_LIMIT__PUBLIC__READ_PER_SEC=2000
KANAME_API_SERVER__RATE_LIMIT__PUBLIC__MUTATION_PER_SEC=1000
KANAME_API_SERVER__RATE_LIMIT__PUBLIC__BURST_FACTOR=4
KANAME_API_SERVER__RATE_LIMIT__PUBLIC__IN_FLIGHT=256
KANAME_API_SERVER__RATE_LIMIT__INTERNAL__READ_PER_SEC=5000
KANAME_API_SERVER__RATE_LIMIT__INTERNAL__MUTATION_PER_SEC=2000
KANAME_API_SERVER__RATE_LIMIT__INTERNAL__BURST_FACTOR=4
KANAME_API_SERVER__RATE_LIMIT__INTERNAL__IN_FLIGHT=256
KANAME_OWN_CEILINGS__ACCOUNTS_PER_IDENTITY=100
KANAME_OWN_CEILINGS__CREDENTIALS_PER_USER=10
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
KANAME_AUTHN__CLIENT_TOKEN__IN_FLIGHT_CEILING=512
KANAME_AUTHN__CLIENT_TOKEN__EXCHANGES_PER_CLIENT_PER_SEC=10000
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOFS_PER_SOURCE=200000
KANAME_AUTHN__CLIENT_TOKEN__FAILED_PROOF_WINDOW=1m
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_PER_SOURCE_PER_SEC=1000
KANAME_AUTHN__CLIENT_TOKEN__AUTHORIZE_IN_FLIGHT_CEILING=256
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
  docker run -d --name "$ctr_name" --network "$NET_NAME" \
    --memory 1280m --memory-swap 1280m \
    --env-file "$env_file" \
    -e KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM \
    -p 127.0.0.1::9096 \
    -p 127.0.0.1::9097 \
    -p 127.0.0.1::9098 \
    -v "$BIN:/bin-kaname:ro" -v "$PKI:/pki:ro" \
    --entrypoint "" "$ALPINE_IMAGE" \
    /bin-kaname/kaname >/dev/null

  local p9097
  p9097="$(docker port "$ctr_name" 9097/tcp | head -n 1 | awk -F: '{print $NF}')"
  local i
  for i in $(seq 1 60); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$ctr_name" 2>/dev/null || true)" != "true" ]; then
      docker logs "$ctr_name" 2>&1 | tail -n 60 >&2
      die "kaname container $ctr_name exited prematurely"
    fi
    if curl -fsS --cacert "$PKI/ca.crt" --cert "$PKI/srv.crt" --key "$PKI/srv.key" \
        "https://localhost:$p9097/.well-known/kaname/jwks.json" >/dev/null 2>&1; then
      say "$ctr_name ready (attempt $i)."
      return 0
    fi
    sleep 1
  done
  docker logs "$ctr_name" 2>&1 | tail -n 60 >&2
  die "kaname container $ctr_name did not become ready"
}

port_of() {
  docker port "$1" "$2/tcp" | head -n 1 | awk -F: '{print $NF}'
}

# Start PostgreSQL 16 Primary with replication + WAL archiving enabled!
say "Starting PostgreSQL 16 Primary (TLS + wal_level=replica + archive_mode=on)..."
docker run -d --name kaname-ops-pg-primary --network "$NET_NAME" \
  -e POSTGRES_PASSWORD=stand -e POSTGRES_USER=kaname -e POSTGRES_DB=kaname \
  -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
  -p 127.0.0.1::5432 \
  -v "$PKI/pg.crt:/tls/server.crt:ro" -v "$PKI/pg.key:/tls/server.key:ro" \
  -v "$WAL_ARCH:/wal-archive" -v "$BACKUP_DIR:/backup" \
  "$PG_IMAGE" \
  -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key \
  -c max_connections=260 -c wal_level=replica -c max_wal_senders=6 -c max_replication_slots=6 \
  -c archive_mode=on -c "archive_command=cp %p /wal-archive/%f" \
  -c hot_standby=on -c track_commit_timestamp=on >/dev/null

wait_pg_ready kaname-ops-pg-primary
docker exec kaname-ops-pg-primary sh -c 'echo "host replication kaname 0.0.0.0/0 scram-sha-256" >> "$PGDATA/pg_hba.conf"'
docker exec kaname-ops-pg-primary psql -U kaname -d kaname -c "SELECT pg_reload_conf();" >/dev/null

say "Running kaname-migrator up against PostgreSQL 16 Primary..."
docker run --rm --network "$NET_NAME" \
  -v "$BIN:/bin-kaname:ro" \
  -e KANAME_DB_HOST=kaname-ops-pg-primary \
  -e KANAME_DB_PORT=5432 \
  -e KANAME_DB_USER=kaname \
  -e KANAME_DB_NAME=kaname \
  -e KANAME_DB_PASSWORD=stand \
  -e KANAME_DB_SSLMODE=require \
  --entrypoint "" "$ALPINE_IMAGE" \
  /bin-kaname/kaname-migrator up >/dev/null

PG_PRIM_PORT="$(port_of kaname-ops-pg-primary 5432)"
PG_PRIM_DSN="postgresql://kaname:stand@127.0.0.1:$PG_PRIM_PORT/kaname?sslmode=verify-full&sslrootcert=$PKI/ca.crt"

# Start REAL PostgreSQL 16 Streaming Standby Replica via pg_basebackup -R!
if [ "$STAGE" = "all" ] || [ "$STAGE" = "replica-rotation" ]; then
  say "Bootstrapping REAL PostgreSQL 16 Streaming Standby Replica via pg_basebackup -R..."
  docker run -d --name kaname-ops-pg-standby --network "$NET_NAME" \
    --entrypoint sh \
    -e PGPASSWORD=stand \
    -p 127.0.0.1::5432 \
    -v "$PKI/pg.crt:/tls/server.crt:ro" -v "$PKI/pg.key:/tls/server.key:ro" \
    "$PG_IMAGE" \
    -c '
      rm -rf /var/lib/postgresql/data/*
      chown -R postgres:postgres /var/lib/postgresql/data
      su-exec postgres pg_basebackup -h kaname-ops-pg-primary -p 5432 -U kaname -D /var/lib/postgresql/data -Fp -Xs -c fast -P -R
      chmod 700 /var/lib/postgresql/data
      exec su-exec postgres postgres -D /var/lib/postgresql/data \
        -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key \
        -c hot_standby=on -c max_connections=260
    ' >/dev/null
  wait_pg_ready kaname-ops-pg-standby
  PG_STBY_PORT="$(port_of kaname-ops-pg-standby 5432)"
  PG_STBY_DSN="postgresql://kaname:stand@127.0.0.1:$PG_STBY_PORT/kaname?sslmode=verify-full&sslrootcert=$PKI/ca.crt"
  SLAVE_INTERNAL_URL="postgresql://kaname:stand@kaname-ops-pg-standby:5432/kaname?sslmode=require"
else
  SLAVE_INTERNAL_URL=""
fi

# Start 2 independent real Kaname OS processes (kaname-ops-r1 & kaname-ops-r2)!
if [ "$STAGE" = "all" ] || [ "$STAGE" = "e03" ] || [ "$STAGE" = "replica-rotation" ]; then
  say "Starting 2 independent real kaname OS processes (kaname-ops-r1 & kaname-ops-r2)..."
  start_kaname_instance kaname-ops-r1 kaname-ops-pg-primary "" "true"
  start_kaname_instance kaname-ops-r2 kaname-ops-pg-primary "$SLAVE_INTERNAL_URL" "true"

  R1_ISS="https://localhost:$(port_of kaname-ops-r1 9096)"
  R1_JWKS="https://localhost:$(port_of kaname-ops-r1 9097)"
  R1_REST="https://localhost:$(port_of kaname-ops-r1 9098)"
  R2_ISS="https://localhost:$(port_of kaname-ops-r2 9096)"
  R2_JWKS="https://localhost:$(port_of kaname-ops-r2 9097)"
  R2_REST="https://localhost:$(port_of kaname-ops-r2 9098)"
fi

if [ "$STAGE" = "all" ] || [ "$STAGE" = "replica-rotation" ]; then
  say "=== STAGE: Lagging PG 16 Streaming Standby Replica Rotation (K1 -> K1+K2 -> K2 + Emergency RevokeKey) ==="
  "$BIN/e2e-ops-verifier" replica-rotation \
    --primary-dsn "$PG_PRIM_DSN" \
    --standby-dsn "$PG_STBY_DSN" \
    --replica1-rest "$R1_REST" \
    --replica1-issuance "$R1_ISS" \
    --replica1-jwks "$R1_JWKS" \
    --replica2-rest "$R2_REST" \
    --replica2-issuance "$R2_ISS" \
    --replica2-jwks "$R2_JWKS" \
    --pki-dir "$PKI" \
    --git-sha "$GIT_SHA" \
    --kaname-binary-sha256 "$KANAME_BIN_SHA256" \
    --report-path "$REPORT_DIR/replica-rotation.json"
fi

if [ "$STAGE" = "all" ] || [ "$STAGE" = "e03" ]; then
  say "=== STAGE: Real Multi-Process Kaname E03 ($PER_CELL per cell x 80 cells; fewer than 1000 per cell is smoke) ==="
  "$BIN/e2e-ops-verifier" e03-multiprocess \
    --pg-dsn "$PG_PRIM_DSN" \
    --replica1-rest "$R1_REST" \
    --replica1-issuance "$R1_ISS" \
    --replica1-jwks "$R1_JWKS" \
    --replica2-rest "$R2_REST" \
    --replica2-issuance "$R2_ISS" \
    --replica2-jwks "$R2_JWKS" \
    --pki-dir "$PKI" \
    --per-cell "$PER_CELL" \
    --git-sha "$GIT_SHA" \
    --kaname-binary-sha256 "$KANAME_BIN_SHA256" \
    --report-path "$REPORT_DIR/e03-multiprocess.json"
fi

if [ "$STAGE" = "all" ] || [ "$STAGE" = "dr-pitr" ]; then
  say "=== STAGE: Real External PostgreSQL 16 pg_basebackup + WAL Archive PITR DR (T2 & Earlier Point T1) ==="
  DR_STATE="$RUN/dr-state.json"

  # 1. Seed pre-T1 state (Provider A with K1+K2, CredKeep, CredRevoke).
  "$BIN/e2e-ops-verifier" dr-pitr-seed --pg-dsn "$PG_PRIM_DSN" --state-file "$DR_STATE"
  # Initialize the Kaname signing key before either physical restore point.
  start_kaname_instance kaname-ops-dr-kaname-src kaname-ops-pg-primary "" "true"

  # 2. Take REAL physical pg_basebackup into $BACKUP_DIR/base BEFORE recording T1 so T1
  #    is strictly after the basebackup's consistent recovery point (PostgreSQL PITR rule).
  say "Taking real physical pg_basebackup..."
  docker exec -e PGPASSWORD=stand kaname-ops-pg-primary \
    su-exec postgres pg_basebackup -h 127.0.0.1 -p 5432 -U kaname -D /backup/base -Ft -z -X fetch -c fast >/dev/null
  T1_LSN="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT pg_create_restore_point('kaname_dr_t1');")"
  T1_TS="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US+00');")"
  switch_and_wait_wal_archived

  # 3. Record post-T1 mutations (Provider B, emergency RevokeKey(K1), SAKey.Revoke fence, durable SIEM receipt) and capture T2!
  "$BIN/e2e-ops-verifier" dr-pitr-post-t1 --pg-dsn "$PG_PRIM_DSN" --state-file "$DR_STATE" \
    --issuance-url "https://localhost:$(port_of kaname-ops-dr-kaname-src 9096)" \
    --introspection-url "https://localhost:$(port_of kaname-ops-dr-kaname-src 9097)" \
    --rest-url "https://localhost:$(port_of kaname-ops-dr-kaname-src 9098)" --pki-dir "$PKI"
  T2_LSN="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT pg_create_restore_point('kaname_dr_t2');")"
  T2_TS="$(docker exec kaname-ops-pg-primary psql -U kaname -d kaname -tAc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US+00');")"
  switch_and_wait_wal_archived

  say "PITR targets captured: T1=kaname_dr_t1 ($T1_LSN @ $T1_TS), T2=kaname_dr_t2 ($T2_LSN @ $T2_TS)"

  restore_pitr_container() {
    local ctr="$1"
    local target_name="$2"
    say "Restoring physical pg_basebackup + WAL archive into fresh PG 16 container $ctr at restore_point='$target_name'..."
    docker run -d --name "$ctr" --network "$NET_NAME" \
      --entrypoint sh \
      -p 127.0.0.1::5432 \
      -v "$PKI/pg.crt:/tls/server.crt:ro" -v "$PKI/pg.key:/tls/server.key:ro" \
      -v "$WAL_ARCH:/wal-archive:ro" -v "$BACKUP_DIR/base:/backup-base:ro" \
      "$PG_IMAGE" \
      -c "
        rm -rf /var/lib/postgresql/data/*
        tar -xzf /backup-base/base.tar.gz -C /var/lib/postgresql/data
        chown -R postgres:postgres /var/lib/postgresql/data
        chmod 700 /var/lib/postgresql/data
        touch /var/lib/postgresql/data/recovery.signal
        chown postgres:postgres /var/lib/postgresql/data/recovery.signal
        cat >> /var/lib/postgresql/data/postgresql.auto.conf <<AUTOEOF
restore_command = 'cp /wal-archive/%f %p'
recovery_target_name = '$target_name'
recovery_target_inclusive = 'true'
recovery_target_action = 'promote'
archive_mode = 'off'
AUTOEOF
        chown postgres:postgres /var/lib/postgresql/data/postgresql.auto.conf
        exec su-exec postgres postgres -D /var/lib/postgresql/data \
          -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key \
          -c max_connections=260
      " >/dev/null
    wait_pg_ready "$ctr"
    # Wait until promoted out of recovery!
    local i
    for i in $(seq 1 60); do
      if [ "$(docker exec "$ctr" psql -U kaname -d kaname -tAc 'SELECT pg_is_in_recovery();' 2>/dev/null | tr -d '[:space:]')" = "f" ]; then
        say "$ctr promoted out of PITR recovery."
        return 0
      fi
      sleep 1
    done
    docker logs "$ctr" 2>&1 | tail -n 40 >&2 || true
    die "$ctr did not promote out of PITR recovery"
  }

  # 4. Restore T2 container -> boot real kaname -> verify bans, fences, durable SIEM receipt survive physical PITR!
  restore_pitr_container kaname-ops-dr-pg-t2 kaname_dr_t2
  DR_T2_DSN="postgresql://kaname:stand@127.0.0.1:$(port_of kaname-ops-dr-pg-t2 5432)/kaname?sslmode=verify-full&sslrootcert=$PKI/ca.crt"
  start_kaname_instance kaname-ops-dr-kaname-t2 kaname-ops-dr-pg-t2 "" "true"
  DR_T2_ISS="https://localhost:$(port_of kaname-ops-dr-kaname-t2 9096)"
  "$BIN/e2e-ops-verifier" dr-pitr-check-t2 \
    --pg-dsn "$DR_T2_DSN" --issuance-url "$DR_T2_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" \
    --introspection-url "https://localhost:$(port_of kaname-ops-dr-kaname-t2 9097)" \
    --rest-url "https://localhost:$(port_of kaname-ops-dr-kaname-t2 9098)"

  # 5. Restore EARLIER POINT T1 container -> boot real kaname with WORKLOAD_FEDERATION_EXCHANGE_ENABLED=false
  #    -> verify stop-exchange 400 unsupported_grant_type -> reconcile bans/fences + non-colliding provider
  #    -> restart kaname with WORKLOAD_FEDERATION_EXCHANGE_ENABLED=true -> verify K1 denied & K2 allowed!
  restore_pitr_container kaname-ops-dr-pg-t1 kaname_dr_t1
  DR_T1_DSN="postgresql://kaname:stand@127.0.0.1:$(port_of kaname-ops-dr-pg-t1 5432)/kaname?sslmode=verify-full&sslrootcert=$PKI/ca.crt"
  start_kaname_instance kaname-ops-dr-kaname-t1 kaname-ops-dr-pg-t1 "" "false"
  DR_T1_ISS="https://localhost:$(port_of kaname-ops-dr-kaname-t1 9096)"
  "$BIN/e2e-ops-verifier" dr-pitr-check-t1 \
    --pg-dsn "$DR_T1_DSN" --issuance-url "$DR_T1_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" --phase stopped

  start_kaname_instance kaname-ops-dr-kaname-t1 kaname-ops-dr-pg-t1 "" "true"
  DR_T1_ISS="https://localhost:$(port_of kaname-ops-dr-kaname-t1 9096)"
  "$BIN/e2e-ops-verifier" dr-pitr-check-t1 \
    --pg-dsn "$DR_T1_DSN" --issuance-url "$DR_T1_ISS" --pki-dir "$PKI" --state-file "$DR_STATE" --phase serving \
    --introspection-url "https://localhost:$(port_of kaname-ops-dr-kaname-t1 9097)" \
    --rest-url "https://localhost:$(port_of kaname-ops-dr-kaname-t1 9098)" \
    --t1-lsn "$T1_LSN" --t2-lsn "$T2_LSN" --t1-timestamp "$T1_TS" --t2-timestamp "$T2_TS" \
    --git-sha "$GIT_SHA" --kaname-binary-sha256 "$KANAME_BIN_SHA256" \
    --report-path "$REPORT_DIR/dr-pitr.json"
fi

say "ALL REQUESTED OPS-PROOF STAGES PASSED (reports in $REPORT_DIR)"
