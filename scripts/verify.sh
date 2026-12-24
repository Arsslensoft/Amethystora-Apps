#!/usr/bin/bash
# verify.sh NAME@DIGEST: that an image of Universal Blue's carries its signature, against its key kept in this
# repository (keys/). What names the image comes from a registry's answer, so it is held to its shape first.
set -euo pipefail

[[ "${1:-}" =~ ^[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}$ ]] || { echo "verify: not a name and a sha256 digest: ${1:-}" >&2; exit 1; }
cosign verify --key "$(dirname "$0")/../keys/ublue-os-cosign.pub" "ghcr.io/ublue-os/$1" >/dev/null || {
    echo "::error::ghcr.io/ublue-os/$1 does not carry Universal Blue's signature" >&2
    exit 1
}
