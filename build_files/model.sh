#!/usr/bin/bash
# The AI agent's embedding model, potion-base-8M (MIT): its files at one revision of the model's repository, each
# with its SHA-256 (Amethystora's usr/share/licenses/potion-base-8M/SOURCE). Sourced by scripts/inputs.sh, which
# downloads them from Hugging Face, and by build-apps.sh, which checks them again.
MODEL_REVISION=bf8b056651a2c21b8d2565580b8569da283cab23
declare -A MODEL=(
    [config.json]=2a6ac0e9aaa356a68a5688070db78fc3a464fefe85d2f06a1905ce3718687553
    [model.safetensors]=f65d0f325faadc1e121c319e2faa41170d3fa07d8c89abd48ca5358d9a223de2
    [tokenizer.json]=e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50
)

# model_fetch DIR - download every file of the revision into DIR, and check it
model_fetch() {
    local dir="$1" file
    mkdir -p "${dir}"
    for file in "${!MODEL[@]}"; do
        # Hugging Face answers a burst of builds with 429: wait it out rather than fail the layer
        curl -fsSL --retry 6 --retry-delay 20 --retry-all-errors -o "${dir}/${file}" \
            "https://huggingface.co/minishlab/potion-base-8M/resolve/${MODEL_REVISION}/${file}"
    done
    model_check "${dir}"
}

# model_check DIR - DIR holds every file of the revision, each with its SHA-256
model_check() {
    local dir="$1" file
    for file in "${!MODEL[@]}"; do
        echo "${MODEL[${file}]}  ${dir}/${file}" | sha256sum -c - || return 1
    done
}
