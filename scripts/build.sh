#!/usr/bin/bash
# build.sh PLAN HALF OUT: one half of the layer (tests or programs, layers/apps.Containerfile) from a plan (plan.sh) and
# what inputs.sh fetched, as root, into the tar file OUT. With no layer cache, which would hand back old packages.
set -euo pipefail
cd "$(dirname "$0")/.."

plan="${1:?a plan}"
half="${2:-}"
out="$(realpath -m "${3:?the tar file to write}")"
[[ "${half}" == tests || "${half}" == programs ]] || { echo "build: which half, tests or programs?" >&2; exit 1; }
[[ -d inputs/model && -d inputs/system_files ]] || { echo "build: run scripts/inputs.sh first" >&2; exit 1; }
start="${SECONDS}"
mkdir -p "$(dirname "${out}")"
"${PODMAN:-podman}" build --layers=false --file layers/apps.Containerfile --target "${half}" \
    --build-arg "FEDORA_MAJOR_VERSION=$(jq -er .fedora "${plan}")" \
    --build-arg "BASE_IMAGE_SHA=$(jq -er .base.digest "${plan}")" \
    --output "type=tar,dest=${out}" .
echo "::notice::${half}: built in $((SECONDS - start)) s, $(du -h "${out}" | cut -f1)"
