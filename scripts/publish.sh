#!/usr/bin/bash
# publish.sh PLAN: pushes the layer that layer.sh made to GHCR, signs it by digest with this repository's cosign key and
# checks the signature against cosign.pub. The signature carries the annotation
# org.amethystora.layer=amethystora-layer-apps:45, which binds the digest to what it is for: that is what Amethystora asks
# cosign for before it takes one. The tag people follow (the Fedora release) moves last, once the layer is pushed, signed
# and checked: until then it stays on the last whole one.
#
# Reads GITHUB_TOKEN (packages write) and COSIGN_PRIVATE_KEY from the environment.
set -euo pipefail
cd "$(dirname "$0")/.."

plan="$(jq -cS . "${1:?a plan}")"
version="$(jq -er .version <<<"${plan}")"
follow="$(jq -er .fedora <<<"${plan}")"
NAME=amethystora-layer-apps
image="ghcr.io/arsslensoft/${NAME}"
[[ -n "${COSIGN_PRIVATE_KEY:-}" ]] || { echo "::error::SIGNING_SECRET secret missing: no layer is published unsigned" >&2; exit 1; }

# The image is root's, and so is the login that pushes it; cosign's and skopeo's is the runner's own
auth="$(mktemp -d)"
trap 'sudo rm -rf "${auth}"' EXIT
printenv GITHUB_TOKEN | sudo podman login --authfile "${auth}/root.json" ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
export REGISTRY_AUTH_FILE="${auth}/runner.json"
printenv GITHUB_TOKEN | skopeo login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin
printenv GITHUB_TOKEN | cosign login ghcr.io -u "${GITHUB_ACTOR}" --password-stdin

for attempt in 1 2 3; do
    sudo podman push --authfile "${auth}/root.json" --digestfile "${auth}/digest" "localhost/${NAME}:${version}" "${image}:${version}" && break
    [[ ${attempt} == 3 ]] && exit 1
    sleep 15
done
digest="$(sudo cat "${auth}/digest")"
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]
# The key has no password, which has to be said: cosign takes /dev/null for a terminal and would ask for it there
COSIGN_PASSWORD="" cosign sign -y --key env://COSIGN_PRIVATE_KEY -a "org.amethystora.layer=${NAME}:${follow}" "${image}@${digest}"
cosign verify --key cosign.pub -a "org.amethystora.layer=${NAME}:${follow}" "${image}@${digest}" >/dev/null
# What a reader gets is what was built
[[ "$(skopeo inspect --retry-times 3 --no-tags "docker://${image}@${digest}" | jq -cS '.Labels["org.amethystora.apps"] | fromjson')" == "${plan}" ]]
skopeo copy --retry-times 3 --preserve-digests "docker://${image}@${digest}" "docker://${image}:${follow}"
[[ "$(skopeo inspect --retry-times 3 --no-tags "docker://${image}:${follow}" | jq -r .Digest)" == "${digest}" ]]
echo "::notice::${image}:${follow} is ${digest}"
{
    echo "## Apps ${version}"
    echo
    echo "\`${image}:${follow}@${digest}\`"
    echo
    echo '```json'
    jq . <<<"${plan}"
    echo '```'
} >>"${GITHUB_STEP_SUMMARY:-/dev/stdout}"
