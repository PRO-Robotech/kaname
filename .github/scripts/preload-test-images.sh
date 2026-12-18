#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail

# На GitHub-раннере Docker Hub может ограничить параллельные загрузки.
# Сохраняем имена, по которым docker run и Testcontainers ищут локальные образы.
for image in "$@"; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    continue
  fi
  case "$image" in
    */*) mirror="mirror.gcr.io/$image" ;;
    *)   mirror="mirror.gcr.io/library/$image" ;;
  esac
  if timeout --kill-after=5s 90s docker pull --quiet "$mirror"; then
    docker image tag "$mirror" "$image"
  elif ! timeout --kill-after=5s 90s docker pull --quiet "$image"; then
    echo "::error title=УСЛОВИЕ НЕ СОЗДАНО::Не удалось загрузить $image через зеркало и Docker Hub" >&2
    exit 75
  fi
done
