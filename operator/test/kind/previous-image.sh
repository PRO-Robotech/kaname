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
  local previous=$1 old_manifest=$2 current_manifest=$3
  local current_code previous_code
  migration_manifest . "$GITHUB_SHA" > "$current_manifest"
  migration_manifest "$previous" "$KANAME_PREVIOUS_PRODUCT_SHA" > "$old_manifest"
  if [[ ! -s $current_manifest ]] || ! cmp -s "$current_manifest" "$old_manifest"; then
    printf 'Previous and current product images require identical embedded SQL. Refresh the compatible previous revision before building.\n' >&2
    return 1
  fi
  current_code=$(product_code_manifest . "$GITHUB_SHA") || return
  previous_code=$(product_code_manifest "$previous" "$KANAME_PREVIOUS_PRODUCT_SHA") || return
  if [[ -z $current_code || -z $previous_code || $current_code == "$previous_code" ]]; then
    printf 'The previous and current revisions contain identical product Go sources. Choose a baseline before a real application change.\n' >&2
    return 1
  fi
}

build_previous() {
  local previous=.kind-previous-product image="kaname:$KANAME_PREVIOUS_PRODUCT_SHA" id
  [[ $KANAME_PREVIOUS_PRODUCT_SHA =~ ^[a-f0-9]{40}$ && $KANAME_PREVIOUS_PRODUCT_SHA != "$GITHUB_SHA" ]]
  test "$(git -C "$previous" rev-parse HEAD)" = "$KANAME_PREVIOUS_PRODUCT_SHA"
  test -z "$(git -C "$previous" status --porcelain)"
  mkdir -p "$artifact"
  verify_migration_pair "$previous" "$artifact/previous-migrations.txt" "$artifact/migrations.txt"
  docker build --platform linux/amd64 -f "$previous/Dockerfile" --tag "$image" \
    --build-arg "OCI_IMAGE_REVISION=$KANAME_PREVIOUS_PRODUCT_SHA" \
    --build-arg "OCI_IMAGE_VERSION=ci-$KANAME_PREVIOUS_PRODUCT_SHA" "$previous"
  id=$(docker image inspect --format '{{.Id}}' "$image")
  [[ $id =~ ^sha256:[a-f0-9]{64}$ ]]
  printf '%s\n' "$GITHUB_SHA" "$KANAME_PREVIOUS_PRODUCT_SHA" "$id" > "$artifact/pair.txt"
  docker image save "$image" | gzip -1 > "$artifact/image.tar.gz"
}

load_previous() {
  local -a pair
  local image
  mapfile -t pair < "$artifact/pair.txt"
  [[ ${#pair[@]} == 3 && ${pair[0]} == "$GITHUB_SHA" && ${pair[1]} =~ ^[a-f0-9]{40}$ &&
    ${pair[1]} != "$GITHUB_SHA" && ${pair[2]} =~ ^sha256:[a-f0-9]{64}$ ]]
  test -s "$artifact/migrations.txt"
  migration_manifest . "$GITHUB_SHA" | cmp -s "$artifact/migrations.txt" -
  cmp -s "$artifact/migrations.txt" "$artifact/previous-migrations.txt"
  image="kaname:${pair[1]}"
  docker image load --input "$artifact/image.tar.gz"
  test "$(docker image inspect --format '{{.Id}}' "$image")" = "${pair[2]}"
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "${pair[1]}"
}

case "${1:-}" in
  manifest) migration_manifest "${2:?source repository required}" "${3:?revision required}" ;;
  product-code) product_code_manifest "${2:?source repository required}" "${3:?revision required}" ;;
  build|load)
    readonly artifact="${RUNNER_TEMP:?}/kaname-previous-product"
    [[ ${GITHUB_SHA:?} =~ ^[a-f0-9]{40}$ && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
    if [[ $1 == build ]]; then build_previous; else load_previous; fi
    ;;
  *) exit 2 ;;
esac
