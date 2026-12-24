#!/usr/bin/bash
# layer.sh PLAN FOLDER: puts the two halves (FOLDER/programs.tar and FOLDER/tests.tar) together as the layer
# localhost/amethystora-layer-apps:VERSION, as root, and checks that it is whole. Nothing of the halves is run here: this
# is the job that holds the signing key when it publishes.
#
# In the layer, which Amethystora's build mounts at /apps-stage:
#   out/        the programs, the agent's model and the crates' licences (13-apps.sh installs them)
#   usr/        the Node its image tests run on
#   apps/       the sources the programs were built from, which its image tests and its translations read
#   contract/   the tests that compare the apps with Amethystora's files, to be run against the image's own (run.sh ROOT)
set -euo pipefail
cd "$(dirname "$0")/.."

plan="$(jq -cS . "${1:?a plan}")"
halves="$(cd "${2:?the folder of the two halves}" && pwd)"
PODMAN="${PODMAN:-podman}"
NAME=amethystora-layer-apps
version="$(jq -er .version <<<"${plan}")"
revision="$(jq -er .revision <<<"${plan}")"
follow="$(jq -er .fedora <<<"${plan}")"
[[ -s "${halves}/programs.tar" && -s "${halves}/tests.tar" ]] || { echo "layer: a half is missing" >&2; exit 1; }

printf 'FROM scratch\nADD programs.tar /\nADD tests.tar /\n' |
    "${PODMAN}" build --file - --tag "localhost/${NAME}:${version}" \
        --label "org.amethystora.apps=${plan}" \
        --label "org.amethystora.layer=${NAME}:${follow}" \
        --label "org.opencontainers.image.title=${NAME}" \
        --label "org.opencontainers.image.description=The apps layer of Amethystora, not an image to run" \
        --label "org.opencontainers.image.source=https://github.com/Arsslensoft/Amethystora-Apps" \
        --label "org.opencontainers.image.url=https://github.com/Arsslensoft/Amethystora-Apps" \
        --label "org.opencontainers.image.revision=${revision}" \
        --label "org.opencontainers.image.version=${version}" \
        --label "org.opencontainers.image.licenses=Apache-2.0" "${halves}"

root="$("${PODMAN}" image mount "localhost/${NAME}:${version}")"
trap '"${PODMAN}" image unmount "localhost/${NAME}:${version}" >/dev/null' EXIT
missing=0
need() { [[ -e "${root}/$1" ]] || { echo "::error::the layer has no $1" >&2; missing=1; }; }
# Every program build-apps.sh installs, by its own lines
for program in $(grep -oE '/out/[A-Za-z0-9_.-]+' build_files/build-apps.sh | sort -u); do need "${program#/}"; done
for program in $(awk '/^for program in amethystora-agent-tools/{p=1} p{print} /; do$/{p=0}' build_files/build-apps.sh |
    grep -oE '(amethystora|git-credential|docker-credential)-[a-z-]+' | sort -u); do need "out/${program}"; done
while IFS=$'\t' read -r package target _; do need "contract/${package}.${target}"; done < <(grep -v '^#' layers/contract.tsv)
need contract/run.sh
need usr/bin/node
need out/licenses/CRATES
((missing == 0))
(cd "${root}/out/model" && sha256sum -c --quiet "${root}/model.sha256")
# The sources in the layer are this commit's, and no others
diff -r --exclude=target apps "${root}/apps" >&2 || { echo "::error::the layer's sources are not this checkout's" >&2; exit 1; }
echo "::notice::${NAME}:${version} is whole, $("${PODMAN}" image inspect --format '{{.Size}}' "localhost/${NAME}:${version}" | numfmt --to=iec)"
