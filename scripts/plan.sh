#!/usr/bin/bash
# plan.sh: what one build of the apps is made from, as JSON on standard output. The base image's tag is resolved to a
# digest here, once, and checked against Universal Blue's key, so that every job of a run builds on the very same base,
# and no tag can move between the check and the build.
set -euo pipefail
cd "$(dirname "$0")/.."

value() { sed -nE "s/^$1: \"([^\"]*)\"\$/\1/p" versions.yml; }
fedora="$(value fedora)"
amethystora="$(value amethystora)"
[[ "${fedora}" =~ ^[0-9]{2}$ ]] || { echo "plan: versions.yml names no Fedora release" >&2; exit 1; }
[[ "${amethystora}" =~ ^[0-9a-f]{40}$ ]] || { echo "plan: versions.yml names no commit of Amethystora" >&2; exit 1; }

base="$(skopeo inspect --retry-times 3 --no-tags "docker://ghcr.io/ublue-os/silverblue-main:${fedora}")"
digest="$(jq -r .Digest <<<"${base}")"
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "plan: the registry gave no digest" >&2; exit 1; }
scripts/verify.sh "silverblue-main@${digest}"

created="$(date -u +%s)"
# One tag per run: 45-20261224-<run>, or 45-20261224-local
version="${fedora}-$(date -u -d "@${created}" +%Y%m%d)-${GITHUB_RUN_ID:-local}${GITHUB_RUN_ATTEMPT:+.${GITHUB_RUN_ATTEMPT}}"
jq -cn --arg version "${version}" --arg revision "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
    --argjson created "${created}" --arg fedora "${fedora}" --arg amethystora "${amethystora}" --arg base "${digest}" \
    --argjson base_created "$(date -d "$(jq -r .Created <<<"${base}")" +%s)" \
    '{schema: 1, version: $version, revision: $revision, created: $created, fedora: $fedora,
      amethystora: $amethystora, base: {digest: $base, created: $base_created}}'
