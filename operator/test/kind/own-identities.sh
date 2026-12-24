#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sourced by product.sh for the two full own suites on an isolated CNPG.
# shellcheck disable=SC2154

# Reserve the handoff before kubelet can start db-check. Let initialize-db
# apply the real migrations, then import the legacy users before Gen1 takes
# its first snapshot. Only the Deployment executes the migrator.
prepare_own_identities() (
  local plan="$work/passwordless-fixtures.json" pgpod importer key
  local namespace=$((0x4b414e41)) activation=$((0x41555448)) # KANA / AUTH
  [[ $scenario = own ]]
  assert_kind_context
  kn wait --for=create deploy/kaname-api --timeout=10m
  pg_expect_missing_mount kaname kaname-ci-authn
  pgpod=$(kn get clusters.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}')
  [[ $pgpod =~ ^kaname-pg-[0-9]+$ ]]
  kn get configmap/kaname-config -o 'jsonpath={.data.config\.yaml}' > "$work/own-config.yaml"
  python3 "$repo/tests/authz-fixtures/passwordless_stand.py" --config-file "$work/own-config.yaml" --output "$plan" \
    --f13-runs "${KANAME_STAND_ACCESS_KEYS_RUNS:-2}"
  if [[ ${KANAME_BINDING_LOAD:-} = true ]]; then
    binding_prepare_invitations "$plan" || exit 1
  fi

  local match="locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE pg_database.datname=current_database())
    AND classid=$namespace AND objid=$activation AND objsubid=2 AND mode='ExclusiveLock'"
  {
    cat <<SQL
SET statement_timeout='5min';
SELECT pg_advisory_lock($namespace, $activation);
DO \$handoff\$
BEGIN
  WHILE NOT EXISTS (SELECT FROM pg_locks WHERE $match AND NOT granted
      AND pg_backend_pid() = ANY(pg_blocking_pids(pid))) LOOP
    PERFORM pg_sleep(0.2);
  END LOOP;
  IF NOT EXISTS (SELECT FROM pg_locks JOIN pg_stat_activity USING (pid)
      WHERE $match AND NOT granted AND usename='kaname_migrator') THEN
    RAISE EXCEPTION 'Expected the installation migrator to wait for import';
  END IF;
END
\$handoff\$;
SET ROLE kaname_migrator;
SQL
    printf "%s '%s'\n" '\set fixture' "$(cat "$plan")"
    cat "$repo/tests/fixtures/stand-chart-passwordless.sql"
    if [[ ${KANAME_BINDING_LOAD:-} = true ]]; then
      binding_invitation_sql || exit 1
    fi
  } | kn exec -i "$pgpod" -c postgres -- env PGAPPNAME=kaname-ci-import \
      psql -Xqtw -U postgres -d kaname -v ON_ERROR_STOP=1 > "$work/own-import.log" 2>&1 &
  importer=$!
  import_reserved() {
    kill -0 "$importer" 2>/dev/null &&
      test "$(pg_admin "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid)
        WHERE $match AND granted AND application_name='kaname-ci-import' AND client_addr IS NULL")" = 1
  }
  pg_wait 30 'the initial identity import lock' import_reserved
  for key in jwks second-factor; do
    openssl rand -hex 32 | tr -d '\n' > "$work/$key-keyring"
  done
  kn create secret generic kaname-ci-authn \
    --from-file="jwks-encryption-key-hex=$work/jwks-keyring" \
    --from-file="second-factor-encryption-key-hex=$work/second-factor-keyring"
  if ! wait "$importer"; then
    echo 'Pre-activation identity import failed. The SQL log remains private.' >&2
    exit 1
  fi
  stamp 'Imported recovery and passkey fixtures after schema migration and before initial authority activation'
)
