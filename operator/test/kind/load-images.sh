#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail

test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
docker image load --input "$RUNNER_TEMP/kaname-images/images.tar.gz"
docker image inspect --format '{{.Id}}' "$KANAME_PRODUCT_IMAGE" "$KANAME_OPERATOR_IMAGE" |
  diff - "$RUNNER_TEMP/kaname-images/image-ids.txt"
for image in "$KANAME_PRODUCT_IMAGE" "$KANAME_OPERATOR_IMAGE"; do
  test "$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image")" = "$GITHUB_SHA"
done
