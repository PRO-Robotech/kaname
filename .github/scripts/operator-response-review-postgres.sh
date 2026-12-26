#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

# Test the launcher's view of real pg_stat_activity, including idle clients,
# without exposing a host port or using the runner's database.
root=$(mktemp -d /tmp/kaname-review.XXXXXXXX)
socket="$root/socket"
container=
cleanup() {
  if [[ -n "$container" ]] && docker container inspect "$container" >/dev/null 2>&1; then
    docker stop --time 5 "$container" >/dev/null
  fi
  rmdir "$socket" "$root"
}
# The private parent (0700) excludes other users of the runner. Both the
# container's postgres UID and the test process need access to the socket.
mkdir -m 1777 "$socket"
trap cleanup EXIT
container=$(POSTGRES_PASSWORD="$(openssl rand -hex 32)" docker run --rm -d --network none \
  --env POSTGRES_PASSWORD --mount "type=bind,src=$socket,dst=/socket" \
  postgres:16-alpine postgres -c "listen_addresses=" -c unix_socket_directories=/var/run/postgresql,/socket)
# Do not mistake the temporary initdb server for the final process.
ready=false
for ((attempt=0; attempt<60; attempt++)); do
  docker container inspect "$container" >/dev/null || exit 1
  if docker exec "$container" sh -ec 'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -h /socket -U postgres'; then
    ready=true
    break
  fi
  sleep 1
done
if [[ $ready != true ]]; then echo "PostgreSQL 16 did not start" >&2; exit 1; fi

export KANAME_OPERATOR_RESPONSE_REVIEW_TEST_SOCKET="$socket"
go -C operator test -mod=readonly -count=1 -v -race -timeout=2m -tags operator_response_review_pg \
  ./cmd/kaname-launch -run '^TestManagedResponseReviewPostgreSQL$'
