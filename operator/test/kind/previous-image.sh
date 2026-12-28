#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
umask 077

migration_manifest() {
  git -C "$1" ls-tree "$2:internal/migrations" |
    awk -F '\t' '$2 ~ /\.sql$/ { if ($1 !~ /^100(644|755) blob /) exit 1; print }'
}

product_code_manifest() {
  git -C "$1" ls-tree -r "$2" -- cmd/kaname internal |
    awk -F '\t' '$2 ~ /\.go$/ && $2 !~ /_test\.go$/ && $2 !~ /^internal\/testsupport\// { print }'
}

verify_migration_pair() {
  local previous=$1 previous_sha=$2 old_manifest=$3 current_manifest=$4
  local current_code previous_code
  migration_manifest . "$GITHUB_SHA" > "$current_manifest"
  migration_manifest "$previous" "$previous_sha" > "$old_manifest"
  compare_migrations "$old_manifest" "$current_manifest" || return
  current_code=$(product_code_manifest . "$GITHUB_SHA") || return
  previous_code=$(product_code_manifest "$previous" "$previous_sha") || return
  if [[ -z $current_code || -z $previous_code || $current_code == "$previous_code" ]]; then
    printf 'The previous and current revisions contain identical product Go sources. Choose a baseline before a real application change.\n' >&2
    return 1
  fi
}

strip_legacy_acceptance_header() {
  python3 -c '
import sys
data = sys.stdin.buffer.read()
annotation = "-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md\n".encode()
header, marker, sql = data.partition(b"-- +goose Up\n")
if (not marker or not header.endswith(annotation) or data.count(annotation) != 1
        or any(line.strip() and not line.startswith(b"--") for line in header.splitlines())):
    sys.exit(1)
sys.stdout.buffer.write(header[:-len(annotation)] + marker + sql)'
}

# Only the unreleased migrations of this branch can acquire the review
# citation. A difference in any migration inherited from main is an error.
legacy_migration_can_cite_acceptance() {
  case "$1" in
    20261224020000_logical_restore_function_privileges.sql|\
    20261224090000_binding_reconcile_work.sql|\
    20261226010000_binding_inventory.sql|\
    20261226020000_parallel_registration.sql|\
    20261226030000_binding_claim_receipts.sql|\
    20261226040000_binding_completion_history.sql|\
    20261226050000_binding_rejection_batch.sql|\
    20261226060000_binding_follow_on.sql|\
    20261226070000_binding_registration_delta.sql|\
    20261226080000_oauth_quota.sql|\
    20261226090000_reconcile_attempts.sql|\
    20261226100000_reconcile_mixed_consumers.sql|\
    20261226110000_binding_observations.sql|\
    20261226120000_binding_account_registration_delta.sql|\
    20261226130000_binding_publication_delta.sql|\
    20261226140000_binding_local_epoch_guard.sql|\
    20261226150000_binding_pass_origin.sql|\
    20261226160000_binding_local_epoch_rebase.sql|\
    20261226170000_selector_verbs_queue.sql|\
    20261226190000_binding_rejection_lockset.sql|\
    20261226200000_startup_sweep_work.sql|\
    20261226210000_native_batch_registration_points.sql) return 0 ;;
    *) return 1 ;;
  esac
}

compare_legacy_migrations() {
  local old=$1 current=$2 entry path previous normalized
  local -A expected=()
  awk -F '\t' '$2=="20261226215000_delivery_protocol.sql"{found=1} END{exit !found}' "$current" || return
  while IFS=$'\t' read -r entry path; do
    [[ -n $entry && -n $path && -z ${expected[$path]:-} ]] || return
    expected[$path]=$entry
  done < "$old"
  # Every old path and blob must match the current prefix. The only exception
  # normalizes one exact documentation line in the header of that same file.
  while IFS=$'\t' read -r entry path; do
    previous=${expected[$path]:-}
    [[ -n $previous ]] || return
    if [[ $entry != "$previous" ]]; then
      legacy_migration_can_cite_acceptance "$path" || return
      normalized=$(git show "$GITHUB_SHA:internal/migrations/$path" | strip_legacy_acceptance_header | git hash-object --stdin) || return
      [[ "${entry% *} $normalized" == "$previous" ]] || return
    fi
    unset 'expected[$path]'
  done < <(awk -F '\t' '$2+0<20261226215000' "$current")
  (("${#expected[@]}" == 0))
}

compare_migrations() {
  local old=$1 current=$2
  test -s "$old" && test -s "$current" || return
  if [[ $mode == operation ]]; then
    if [[ $(wc -l < "$old") == 199 && $(wc -l < "$current") == 200 ]] &&
      verify_invitation_suffix "$current" && head -n 199 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Operation upgrade requires the exact 199-file prefix followed by operation_execution.\n' >&2
    return 1
  fi
  if [[ $mode == role-output ]]; then
    if [[ $(wc -l < "$old") == 194 && $(wc -l < "$current") -ge 195 ]] &&
      verify_invitation_suffix "$current" && head -n 194 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Role output upgrade requires the exact 194-file prefix and its immediate successor.\n' >&2
    return 1
  fi
  if [[ $mode == invitation ]]; then
    # Unlike the legacy image, this predecessor already carries the
    # acceptance headers. Require an exact ordered prefix, including blobs.
    if [[ $(wc -l < "$old") == 190 ]] && verify_invitation_suffix "$current" &&
      head -n 190 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Expected the exact 190-file predecessor, immutable 063000, 064500 and 065000 migrations, then 065500, 065600, 065630, 065800, 065900, 065930 and 070000 without gaps when present.\n' >&2
    return 1
  fi
  if [[ $mode == legacy ]]; then
    compare_legacy_migrations "$old" "$current" && return 0
    printf 'The legacy image must contain exactly the embedded SQL before the delivery protocol.\n' >&2
    return 1
  fi
  if ! cmp -s "$current" "$old"; then
    printf 'Previous and current product images require identical embedded SQL. Refresh the compatible previous revision before building.\n' >&2
    return 1
  fi
}

# Preserve the published suffix byte for byte and require each later version
# to follow its exact predecessor.
verify_invitation_suffix() {
  awk -F '\t' '
    NR==190 && $2!="20261227060000_binding_verification_delta.sql" {exit 1}
    NR==191 && ($1!="100644 blob c1070c95147c1ab0d45eb74001fb4b09d2396191" ||
                $2!="20261227063000_invitation_delivery.sql") {exit 1}
    NR==192 && ($1!="100644 blob f5746e49d5a39cbef763f3d280a929c998ace6dd" ||
                $2!="20261227064500_registration_order.sql") {exit 1}
    NR==193 && ($1!="100644 blob 41bd46ba2734348e6823e0f33e4c5f2f62c1863e" ||
                $2!="20261227065000_registration_carrier.sql") {exit 1}
    NR>=194 && ($1 !~ /^100644 blob [0-9a-f]+$/ || length($1)!=52 || NF!=2) {exit 1}
    NR==194 && ($1!="100644 blob 2732906497332dcc49a7d488ae2a2a191ebec52c" ||
                $2!="20261227065500_bearer_letter_retention.sql") {exit 1}
    NR==195 && ($1!="100644 blob be74b76aada6064492571eced73635d394cf3b2f" ||
                $2!="20261227065600_role_output_reservation.sql") {exit 1}
    NR==196 && $2!="20261227065630_binding_publication_full.sql" {exit 1}
    NR==197 && $2!="20261227065800_binding_account_create_delta.sql" {exit 1}
    NR==198 && $2!="20261227065900_binding_invite_confirmation_delta.sql" {exit 1}
    NR==199 && $2!="20261227065930_binding_account_certificate.sql" {exit 1}
    NR==200 && $2!="20261227070000_operation_execution.sql" {exit 1}
    END {if (NR<193 || NR>200) exit 1}
  ' "$1"
}

invitation_migration_head() {
  local manifest last
  manifest=$(migration_manifest "$1" "$2") || return
  verify_invitation_suffix /dev/stdin <<< "$manifest" || return
  last=${manifest##*$'\n'}
  last=${last#*$'\t'}
  printf '%s\n' "${last%%_*}"
}

build_previous() {
  local previous=$1 previous_sha=$2 image="kaname:$2" id
  [[ $previous_sha =~ ^[a-f0-9]{40}$ && $previous_sha != "$GITHUB_SHA" ]]
  test "$(git -C "$previous" rev-parse HEAD)" = "$previous_sha"
  test -z "$(git -C "$previous" status --porcelain)"
  mkdir -p "$artifact"
  verify_migration_pair "$previous" "$previous_sha" "$artifact/previous-migrations.txt" "$artifact/migrations.txt"
  docker build --platform linux/amd64 -f "$previous/Dockerfile" --tag "$image" \
    --build-arg "OCI_IMAGE_REVISION=$previous_sha" \
    --build-arg "OCI_IMAGE_VERSION=ci-$previous_sha" "$previous"
  id=$(docker image inspect --format '{{.Id}}' "$image")
  [[ $id =~ ^sha256:[a-f0-9]{64}$ ]]
  printf '%s\n' "$GITHUB_SHA" "$previous_sha" "$id" > "$artifact/pair.txt"
  docker image save "$image" | gzip -1 > "$artifact/image.tar.gz"
}

load_previous() {
  local -a pair
  local image
  mapfile -t pair < "$artifact/pair.txt"
  [[ ${#pair[@]} == 3 && ${pair[0]} == "$GITHUB_SHA" && ${pair[1]} =~ ^[a-f0-9]{40}$ &&
    ${pair[1]} != "$GITHUB_SHA" && ${pair[2]} =~ ^sha256:[a-f0-9]{64}$ ]]
  if [[ $mode == invitation ]]; then
    test "${pair[1]}" = "${KANAME_INVITATION_PRODUCT_SHA:?}"
  elif [[ $mode == role-output ]]; then
    test "${pair[1]}" = "${KANAME_ROLE_OUTPUT_PRODUCT_SHA:?}"
  elif [[ $mode == operation ]]; then
    test "${pair[1]}" = "${KANAME_OPERATION_PRODUCT_SHA:?}"
  fi
  test -s "$artifact/migrations.txt"
  migration_manifest . "$GITHUB_SHA" | cmp -s "$artifact/migrations.txt" -
  compare_migrations "$artifact/previous-migrations.txt" "$artifact/migrations.txt"
  image="kaname:${pair[1]}"
  docker image load --input "$artifact/image.tar.gz"
  test "$(docker image inspect --format '{{.Id}}' "$image")" = "${pair[2]}"
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "${pair[1]}"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case "${1:-}" in
    invitation-head) invitation_migration_head "${2:?source repository required}" "${3:?revision required}" ;;
    manifest) migration_manifest "${2:?source repository required}" "${3:?revision required}" ;;
    product-code) product_code_manifest "${2:?source repository required}" "${3:?revision required}" ;;
    build|load)
      readonly mode=${2:-compatible}
      case "$mode" in
        compatible) readonly name=kaname-previous-product ;;
        legacy) readonly name=kaname-legacy-product ;;
        invitation) readonly name=kaname-invitation-product ;;
        role-output) readonly name=kaname-role-output-product ;;
        operation) readonly name=kaname-operation-product ;;
        *) exit 2 ;;
      esac
      readonly artifact="${RUNNER_TEMP:?}/$name"
      [[ ${GITHUB_SHA:?} =~ ^[a-f0-9]{40}$ && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
      case "$1:$mode" in
        build:compatible) build_previous ".kind-previous-product" "${KANAME_PREVIOUS_PRODUCT_SHA:?}" ;;
        build:legacy) build_previous ".kind-legacy-product" "${KANAME_LEGACY_PRODUCT_SHA:?}" ;;
        build:invitation) build_previous ".kind-invitation-product" "${KANAME_INVITATION_PRODUCT_SHA:?}" ;;
        build:role-output) build_previous ".kind-role-output-product" "${KANAME_ROLE_OUTPUT_PRODUCT_SHA:?}" ;;
        build:operation) build_previous ".kind-operation-product" "${KANAME_OPERATION_PRODUCT_SHA:?}" ;;
        load:*) load_previous ;;
      esac
      ;;
    *) exit 2 ;;
  esac
fi
