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

compare_legacy_migrations() {
  local old=$1 current=$2
  [[ $(wc -l < "$old") == 188 ]] || return
  awk -F '\t' '
    NR==188 {predecessor = ($2=="20261228044111_native_batch_registration_points.sql")}
    NR==189 {successor = ($2=="20261228044112_delivery_protocol.sql"); exit}
    END {if (!predecessor || !successor) exit 1}
  ' "$current" || return
  head -n 188 "$current" | cmp -s "$old" -
}

compare_migrations() {
  local old=$1 current=$2
  test -s "$old" && test -s "$current" || return
  if [[ $mode == operation ]]; then
    if [[ $(wc -l < "$old") == 207 && $(wc -l < "$current") -ge 208 ]] &&
      verify_invitation_suffix "$current" && head -n 207 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Operation upgrade requires the exact 207-file prefix followed by operation_execution and the ordered suffix.\n' >&2
    return 1
  fi
  if [[ $mode == role-output ]]; then
    if [[ $(wc -l < "$old") == 202 && $(wc -l < "$current") -ge 203 ]] &&
      verify_invitation_suffix "$current" && head -n 202 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Role output upgrade requires the exact 202-file prefix and its immediate successor.\n' >&2
    return 1
  fi
  if [[ $mode == invitation ]]; then
    if [[ $(wc -l < "$old") == 198 ]] && verify_invitation_suffix "$current" &&
      head -n 198 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Expected the exact 198-file prefix, the immutable invitation delivery, registration order and registration carrier migrations, and the ordered suffix without gaps.\n' >&2
    return 1
  fi
  if [[ $mode == target-project ]]; then
    if [[ $(wc -l < "$old") == 212 && $(wc -l < "$current") == 213 ]] &&
      verify_invitation_suffix "$current" && head -n 212 "$current" | cmp -s "$old" -; then
      return 0
    fi
    printf 'Target project upgrade requires the exact 212-file prefix and its 213th successor.\n' >&2
    return 1
  fi
  if [[ $mode == legacy ]]; then
    compare_legacy_migrations "$old" "$current" && return 0
    printf 'Legacy upgrade requires the exact 188-file prefix followed by delivery_protocol.\n' >&2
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
    NR==198 && $2!="20261228044256_binding_verification_delta.sql" {exit 1}
    NR==199 && ($1!="100644 blob c1070c95147c1ab0d45eb74001fb4b09d2396191" ||
                $2!="20261228044259_invitation_delivery.sql") {exit 1}
    NR==200 && ($1!="100644 blob f5746e49d5a39cbef763f3d280a929c998ace6dd" ||
                $2!="20261228044302_registration_order.sql") {exit 1}
    NR==201 && ($1!="100644 blob 41bd46ba2734348e6823e0f33e4c5f2f62c1863e" ||
                $2!="20261228044305_registration_carrier.sql") {exit 1}
    NR>=202 && ($1 !~ /^100644 blob [0-9a-f]+$/ || length($1)!=52 || NF!=2) {exit 1}
    NR==202 && ($1!="100644 blob 2732906497332dcc49a7d488ae2a2a191ebec52c" ||
                $2!="20261228044308_bearer_letter_retention.sql") {exit 1}
    NR==203 && ($1!="100644 blob faa2873a0056bfd3ae8712f563dfc6daa837609f" ||
                $2!="20261228044311_role_output_reservation.sql") {exit 1}
    NR==204 && $2!="20261228044314_binding_publication_full.sql" {exit 1}
    NR==205 && $2!="20261228044317_binding_account_create_delta.sql" {exit 1}
    NR==206 && $2!="20261228044320_binding_invite_confirmation_delta.sql" {exit 1}
    NR==207 && $2!="20261228044323_binding_account_certificate.sql" {exit 1}
    NR==208 && $2!="20261228044326_operation_execution.sql" {exit 1}
    NR==209 && $2!="20261228044329_registration_siem.sql" {exit 1}
    NR==210 && $2!="20261228044332_provider_replacement_order.sql" {exit 1}
    NR==211 && $2!="20261228044335_binding_empty_account.sql" {exit 1}
    NR==212 && $2!="20261228044338_binding_project_projection.sql" {exit 1}
    NR==213 && ($1!="100644 blob e8e3503c5fe428708f589242ece58962325306fb" ||
                $2!="20261229001342_binding_target_project.sql") {exit 1}
    END {if (NR<201 || NR>213) exit 1}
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

# Exercise the pinned reader itself before trusting the mixed-version result.
# A successful Go invocation with an empty or skipped selection is insufficient.
previous_reader_result() {
  # Bind both lists together. On jq 1.7, an ungrouped `as` binds only the right operand of `+`.
  jq -sr --argjson project_v3 "$1" --argjson project_v5 "${2:-false}" '
    ([ "TestBindingDeltaCapabilityBudget", "TestBindingDeltaCapabilityBudget/project",
      "TestBindingDeltaCapabilityBudget/project/exact", "TestBindingDeltaCapabilityBudget/project/one_row_short",
      "TestBindingDeltaCapabilityBudget/account", "TestBindingDeltaCapabilityBudget/account/exact",
      "TestBindingDeltaCapabilityBudget/account/one_row_short", "TestBindingInviteConfirmationMigrationErrors",
      "TestBindingInviteConfirmationMigrationErrors/missing-internal-function",
      "TestBindingInviteConfirmationMigrationErrors/execute-revoked" ] +
    (if $project_v3 then ["TestBindingProjectV3KindAck",
      "TestBindingProjectV3KindAck/selector", "TestBindingProjectV3KindAck/p8"] else [] end) +
    (if $project_v5 then ["TestBindingDeltaCapabilityBudget/empty-account",
      "TestBindingDeltaCapabilityBudget/empty-account/exact",
      "TestBindingDeltaCapabilityBudget/empty-account/one_row_short",
      "TestBindingDeltaCapabilityBudget/empty-account/one_read_short",
      "TestBindingDeltaCapabilityBudget/project/one_read_short",
      "TestBindingDeltaCapabilityBudget/account/one_read_short",
      "TestBindingProjectionCaptureAndReplay",
      "TestBindingProjectionCaptureAndReplay/previous", "TestBindingProjectionCaptureAndReplay/narrow_project",
      "TestBindingProjectionCaptureAndReplay/attested_project", "TestBindingProjectionCaptureAndReplay/account",
      "TestBindingProjectionCaptureAndReplay/inconsistent_attestation",
      "TestBindingTargetProjectFullClaim", "TestBindingTargetProjectFullClaim/first",
      "TestBindingTargetProjectFullClaim/steady"] else [] end)) as $required
    | [.[] | select(.Action=="pass" and .Test!=null) | .Test] as $seen
    | [.[] | select(.Action=="fail" or .Action=="skip") | .Test] as $rejected
    | if length==0 then "empty"
      elif any(.[]; .Package != "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg") then "package"
      elif ($rejected|length)>0 then
        first(.[] | select(.Action=="fail" or .Action=="skip")) as $e
        | $e.Action + "/" + (if ($required|index($e.Test))==null then "other" else $e.Test end)
      elif ($required-$seen|length)>0 then "missing/" + ($required-$seen)[0]
      elif ($seen|sort)!=($required|sort) then "extra"
      elif ([.[] | select(.Action=="pass" and .Test==null)] | length)!=1 then "package_result"
      else "pass" end
  '
}

verify_previous_reader() (
  local previous=$1 manifest=$2 result status=0 project_v3=false project_v5=false fixture_dir='' overlay='' checkout target
  local pattern='BindingDeltaCapabilityBudget|BindingInviteConfirmationMigrationErrors'
  local -a options=()
  local count
  count=$(wc -l < "$manifest") || return
  if (( count == 212 || count == 213 )); then
    verify_invitation_suffix "$manifest" || return
  fi
  if (( count == 212 )); then
    project_v3=true
    pattern+='|BindingProjectV3KindAck'
    fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || return
    checkout=$previous
    if [[ $checkout != /* ]]; then checkout="$PWD/$checkout"; fi
    target="$checkout/internal/repo/kaname/pg/binding_project_v3_kind_ack_overlay_test.go"
    [[ ! -e $target && ! -L $target && -r $fixture_dir/testdata/pg-project-v3-kind-ack_test.go ]] || return 1
    # Compile one extra test into the verified previous tree. The product code,
    # embedded migrations and previous tests all come from that checkout.
    overlay=$(mktemp "${RUNNER_TEMP:?}/kaname-previous-reader.XXXXXXXX") || return
    trap 'rm -f -- "$overlay"' EXIT
    jq -n --arg target "$target" --arg source "$fixture_dir/testdata/pg-project-v3-kind-ack_test.go" \
      '{Replace:{($target):$source}}' > "$overlay" || return
    options=(-overlay "$overlay")
  elif (( count == 213 )); then
    project_v5=true
    pattern+='|BindingProjectionCaptureAndReplay|BindingTargetProjectFullClaim'
  fi
  # Preserve the producer failure even if its last complete line was a pass.
  # Print only the fixed test names and outcome, never raw database messages.
  result=$(KANAME_REQUIRE_INTEGRATION=1 KANAME_C08_PROJECT_FIXTURES="$fixture_dir" GOWORK=off \
      go -C "$previous" test -mod=readonly -count=1 -timeout=6m -json "${options[@]}" \
      -run "^Test($pattern)$" ./internal/repo/kaname/pg | previous_reader_result "$project_v3" "$project_v5") || status=$?
  printf 'C08 previous reader exit=%d result=%s\n' "$status" "${result:-invalid}" >&2
  [[ $status == 0 && $result == pass ]] || return 1
  test -z "$(git -C "$previous" status --porcelain)" || return 1
)

build_previous() {
  local previous=$1 previous_sha=$2 image="kaname:$2" id
  [[ $previous_sha =~ ^[a-f0-9]{40}$ && $previous_sha != "$GITHUB_SHA" ]]
  test "$(git -C "$previous" rev-parse HEAD)" = "$previous_sha"
  test -z "$(git -C "$previous" status --porcelain)"
  mkdir -p "$artifact"
  verify_migration_pair "$previous" "$previous_sha" "$artifact/previous-migrations.txt" "$artifact/migrations.txt"
  if [[ $mode == compatible ]]; then
    verify_previous_reader "$previous" "$artifact/previous-migrations.txt" || return 1
  fi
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
  elif [[ $mode == target-project ]]; then
    test "${pair[1]}" = "${KANAME_TARGET_PROJECT_PREDECESSOR_SHA:?}"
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
        target-project) readonly name=kaname-target-project-predecessor ;;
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
        build:target-project) build_previous ".kind-target-project-predecessor" "${KANAME_TARGET_PROJECT_PREDECESSOR_SHA:?}" ;;
        load:*) load_previous ;;
      esac
      ;;
    *) exit 2 ;;
  esac
fi
