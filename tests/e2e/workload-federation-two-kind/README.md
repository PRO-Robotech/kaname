# R4 Two-Cluster `kind` Workload Federation E2E

Reproducible end-to-end verification of Kaname R4 workload identity federation
(`PRO-Robotech/kaname#1185`, `PRO-Robotech/kaname#1186`) across **two real
`kind` Kubernetes clusters** (`kaname-r4-kind-a` and `kaname-r4-kind-b`)
connected to **one production-posture `kaname` binary** backed by PostgreSQL 16.

## What This Suite Verifies

1. **Identical `iss`, distinct cluster keys:** both `kind` clusters emit
   projected ServiceAccount JWTs with
   `iss=https://kubernetes.default.svc.cluster.local`, while holding disjoint
   signing keys verified from live `/openid/v1/jwks` endpoints.
2. **Real Kaname control plane APIs (zero manual DB writes):** Account owners
   complete Login Lane registration, SMTP email verification, TOTP step-up to
   ACR2, and OAuth PKCE exchange; Accounts, Projects, Service Accounts, Custom
   Roles, AccessBindings, External Issuers (with idempotency replay/conflict
   checks), `MANAGED_PUSH` mTLS keyset publishing, and `SAKey.Issue`/`Revoke`
   all go through production Kaname listeners.
3. **Unready policy refusal:** `SAKey.Issue` (`PROVIDER_REF`) fails with
   `FAILED_PRECONDITION` before cluster JWKS publication and succeeds after.
4. **Live `ProjectService` authorization matrix + `InternalIAMService.Check`:**
   4-row cross-account/cross-project matrix (`Get` and `Update`) executed from
   real Pods carrying only projected tokens and the Kaname CA certificate (zero
   static Kaname secrets or kubeconfigs).
5. **Live permission flip on the exact same active token:** adding and removing
   an `AccessBinding` changes `ProjectService.Update` (`DENY -> ALLOW -> DENY`)
   on an already-issued Kaname access token (`jti`) without re-federating,
   measuring bounded convergence latency until both `InternalIAMService.Check`
   and direct `ProjectService.Update` agree and verifying unchanged readbacks on
   every refusal.
6. **Negative & isolation checks:** cross-cluster audience refusal, unbound KSA
   refusal, recreated KSA (`service_account_uid` mismatch) refusal, untrusted
   TLS refusal, cross-origin HTTP redirect refusal (zero JWT sent), and
   lost-response replay issuing a distinct `jti`.
7. **Real kubelet projected token rotations & Pod restart:** waits for two real
   kubelet rotations (`v1 -> v2 -> v3`, `expirationSeconds: 600`) in both
   clusters in parallel, re-exchanges and calls `ProjectService.Get` after each
   rotation, and verifies Pod deletion/recreation without static secrets.
8. **Targeted `SAKey.Revoke` + latency + positive controls:** revokes one
   binding (`kind-a/r4/probe`), measures commit-to-denial latency on the active
   token before `exp`, confirms exchange refusal, and verifies both the sibling
   binding on the same SA (`kind-a/r4/control`) and `kind-b/r4/probe` remain
   functional.
9. **Decoupled E05 SIEM delivery, PostgreSQL receipt proof & secret hygiene:**
   verifies live HTTPS SIEM delivery with `RFC3339Nano` receipts (including
   transient HTTP 503 retry recovery), directly queries PostgreSQL
   `kaname.audit_outbox` + `kaname.audit_outbox_sink_deliveries` (`sink_name =
   'siem'`) to assert 100% persisted `sent` receipts for every expected
   `event_id` with `pending = 0` and `invalid_receipt_timestamp = 0`, and scans
   all logs, SIEM payloads, and reports to confirm zero raw JWTs, access tokens,
   private keys, or `Authorization` headers.

## Prerequisites

- Docker Engine / Docker Desktop
- `kind`, `kubectl`, `go` (1.26+), `openssl`
- Cached or pullable images: `kindest/node:v1.34.0`, `postgres:16-alpine`,
  `alpine:3.21`

## Usage

From the root of the `kaname` repository:

```bash
# Full clean setup -> live two-cluster E2E -> report -> guaranteed cleanup
./scripts/test-workload-federation-two-kind.sh run

# Write sanitized JSON + Markdown proof to a specific directory
KANAME_E2E_REPORT_DIR=/tmp/r4-two-kind-report \
  ./scripts/test-workload-federation-two-kind.sh run

# Bring up infrastructure only (for debugging)
./scripts/test-workload-federation-two-kind.sh up

# Tear down all E2E clusters, containers, and temporary files
./scripts/test-workload-federation-two-kind.sh cleanup
```

> Note: Waiting for two genuine kubelet projected ServiceAccount token rotations
> at the Kubernetes minimum `expirationSeconds: 600` takes approximately 16-18
> minutes (both clusters rotate in parallel).
