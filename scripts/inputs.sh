#!/usr/bin/bash
# inputs.sh: what a build needs besides this repository, into inputs/: the agent's model (build_files/model.sh: checked
# by SHA-256, and kept if it is there already) and the files of Amethystora's that the tests compare the apps with
# (layers/contract-files), at the commit versions.yml names. They are data the tests read: nothing of them is run or
# reaches the layer.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=build_files/model.sh
source build_files/model.sh
model_check inputs/model >/dev/null 2>&1 || model_fetch inputs/model

commit="$(sed -nE 's/^amethystora: "([0-9a-f]{40})"$/\1/p' versions.yml)"
[[ -n "${commit}" ]] || { echo "inputs: versions.yml names no commit of Amethystora" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
git -C "${work}" init -q
git -C "${work}" remote add origin https://github.com/Arsslensoft/Amethystora
git -C "${work}" sparse-checkout set --no-cone --stdin < <(grep -v '^#' layers/contract-files)
for attempt in 1 2 3; do
    git -C "${work}" fetch -q --depth 1 --filter=blob:none origin "${commit}" && break
    [[ ${attempt} == 3 ]] && exit 1
    sleep 10
done
git -C "${work}" checkout -q FETCH_HEAD
# Every line names something that is there: a file moved in Amethystora is a line to change, not a test that skips
while read -r path; do
    [[ -e "${work}${path}" ]] || { echo "::error::Amethystora ${commit} has no ${path} (layers/contract-files)" >&2; exit 1; }
done < <(grep -v '^#' layers/contract-files)
rm -rf inputs/system_files
mv "${work}/system_files" inputs/system_files
echo "inputs: the model, and $(find inputs/system_files -type f | wc -l) files of Amethystora ${commit:0:8}"
