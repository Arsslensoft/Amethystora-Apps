#!/usr/bin/bash
# build-apps.sh test|programs: the Amethystora apps (apps/, a Cargo workspace), with Fedora's Rust on the same base image
# they run on, so that they link against the GTK and libadwaita the image has. Two halves, which run at the same time on
# two machines (layers/apps.Containerfile, .github/workflows/build-apps.yml), and nothing is published unless both pass:
#
#   test      every crate's tests: the shared crate's, which hold every date, number and list to what the Electron
#             windows wrote, and every app's, Notes' among them reading and writing the Electron window's own files; and
#             the tests that compare the apps with Amethystora's files (layers/contract.tsv), whose programs it leaves in
#             /contract for the image builds to run again. The tests are optimised as the programs are, but without the
#             link-time optimisation, which takes minutes and changes nothing that they check.
#   programs  the programs as they ship, the licences of the crates built into them, the agent's model, the sources and
#             the Node that Amethystora's image tests run, in /stage.
#
# Cargo.lock pins every crate by version and checksum (--locked), and the crates come from crates.io, which
# serves them by that checksum.

echo "::group:: ===$(basename "$0") ${1:-}==="

set -eoux pipefail

half="${1:-}"
[[ "${half}" == test || "${half}" == programs ]] || { echo "build-apps: which half, test or programs?" >&2; exit 1; }

# The toolchain and the libraries' headers from Fedora's own repositories alone: the base image also has
# negativo17's, which outranks Fedora's.
# clang, bpftool, libbpf-devel and kernel-devel (for vmlinux.h) build amethystora-sensor's BPF object; the
# sensor links Fedora's libbpf, which the image itself carries, so nothing of libbpf is vendored. pam-devel is for
# pam_amethystora_any.so, which links the image's own libpam.
dnf5 -y install --repo=fedora --repo=updates --setopt=install_weak_deps=False \
    rust cargo gcc gtk4-devel libadwaita-devel jq nodejs clang llvm bpftool libbpf-devel kernel-devel libseccomp-devel \
    mutter-devel pam-devel openssl-devel pkgconf-pkg-config
# openssl-devel is for the openssl crate (keys and certificates, in the one short-lived child of the Vault's that loads
# libcrypto), whose tests hold the work to what other programs make of it: openssl, osslsigncode, pdfsig and pdftotext
# (poppler-utils), certutil (nss-tools), ssh-keygen, oathtool, qrencode, a JDK for jarsigner and a private dbus-daemon
# for the service's desktop tests. passt, bubblewrap and nftables are for the network of a CI run, whose test runs where the
# build may make a namespace
if [[ "${half}" == test ]]; then
    dnf5 -y install --repo=fedora --repo=updates --setopt=install_weak_deps=False \
        openssl osslsigncode poppler-utils nss-tools openssh-clients oathtool qrencode java-latest-openjdk-devel dbus-daemon \
        passt bubblewrap nftables iproute python3
fi
# Node's whole ICU data, for the checks of numbers and dates in other languages (Fedora's node has only English without
# it), the tests' here and those of Amethystora's 20-tests.sh, which runs this node from the layer (mounted at
# /apps-stage) with NODE_ICU_DATA; the package is named after the node version, so ask the one that came with nodejs
dnf5 -y install --repo=fedora --repo=updates --setopt=install_weak_deps=False \
    "$(rpm -qf --qf '%{NAME}' "$(command -v node)" | sed 's/-bin$//')-full-i18n"

# The workspace is copied out of the read-only context, and built outside it
cp -a /ctx/apps /tmp/apps
cd /tmp/apps
export CARGO_TARGET_DIR=/tmp/target CARGO_HOME=/tmp/cargo CARGO_TERM_COLOR=never
cargo fetch --locked

# The AI agent's search ranks passages by meaning with potion-base-8M (MIT), pinned in model.sh: scripts/inputs.sh
# downloaded it, and it is checked against its SHA-256 again here. The agent tools' tests compare their tokenizer and
# vectors with it
# shellcheck source=build_files/model.sh
source /ctx/build_files/model.sh
model_check /ctx/inputs/model

if [[ "${half}" == test ]]; then
    export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    # Amethystora's files the tests compare the apps with (layers/contract-files). The golden questions skip here, without
    # the manual: Amethystora's 20-tests.sh asks every one of them of the image's own index
    export AMETHYSTORA_MODEL=/ctx/inputs/model AMETHYSTORA_ROOT=/ctx/inputs/system_files/shared
    # A tool a Vault test needs and the stage lacks fails the build, where it would otherwise skip with a line and pass
    export VAULT_VERIFIERS_REQUIRED=1 TZ=UTC
    # The Vault's PDF test signs through the real PKCS#11 module, which `cargo test` does not build: build it first
    cargo build --release --locked -p amethystora-vault-pkcs11
    # Every test program, and where cargo put it. The golden tests of the shared crate compare with what Chromium wrote in
    # UTC. One thread: Notes' tests run its timers on GLib's default main context, which only one thread may own
    cargo test --release --locked --workspace --no-run --message-format=json-render-diagnostics >/tmp/tests.json
    # Every crate's tests, also after one that fails, so that one build names them all
    cargo test --release --locked --workspace --no-fail-fast -- --test-threads=1

    mkdir -p /contract
    install -pm0755 /ctx/layers/contract-run.sh /contract/run.sh
    install -pm0644 /ctx/layers/contract.tsv /contract/contract.tsv
    grep -v '^#' /contract/contract.tsv | cut -f1,2 | sort -u | while IFS=$'\t' read -r package target; do
        program="$(jq -r --arg package "${package}" --arg target "${target}" 'select(.reason == "compiler-artifact"
            and .profile.test and .executable != null and (.package_id | contains("#" + $package + "@"))
            and (if $target == "lib" then .target.kind != ["bin"] and .target.kind != ["test"]
                else .target.kind == ["test"] and .target.name == $target end)) | .executable' /tmp/tests.json)"
        [[ -x "${program}" ]] || { echo "::error::no one test program for ${package} (${target}): ${program}"; exit 1; }
        install -pm0755 "${program}" "/contract/${package}.${target}"
    done
    /contract/run.sh "${AMETHYSTORA_ROOT}"

    # Last, since it builds the module again with its test backend, which is never in the layer: with it, the module signs a
    # PDF through pdfsig
    cargo test --release --locked -p amethystora-vault-pkcs11 --features amethystora-vault-pkcs11/test-backend -- --test-threads=1

    cd /
    rm -rf /tmp/apps /tmp/target /tmp/cargo /tmp/tests.json /tmp/amethystora-notes-test-*
    ls -l /contract
    echo "::endgroup::"
    exit 0
fi

mkdir -p /out/model
cp /ctx/inputs/model/* /out/model/
cargo build --release --locked -p amethystora-apps
# The sensor is a binary of its own (no GTK): it loads a BPF object and writes audit records for the
# security watcher (plans/done/PLAN-audit-cost.md).
cargo build --release --locked -p amethystora-sensor
# Ask before connect's daemon (no GTK): it answers the packet queue for an app's first connection
cargo build --release --locked -p amethystora-outbound
# The network guard (no GTK): says when a network looks like someone is in the middle
cargo build --release --locked -p amethystora-net-guard
# What answers "no such name" for the trackers `ame security anti-fingerprint` blocks (no GTK, and no crate at all)
cargo build --release --locked -p amethystora-dns-block
# The agent's tools are two more (no GTK): its MCP server and the helper that runs its root commands
cargo build --release --locked -p amethystora-agent-tools
# And one more for Amethystora Clipboard, the GNOME Shell extension, which seals its history with it
cargo build --release --locked -p amethystora-clipboard-seal
# The phone link's program (no GTK): it speaks the KDE Connect protocol, so that the phone's app works with it
cargo build --release --locked -p amethystora-connect
# Move to this computer: the two ends of a move over the home network (no GTK)
cargo build --release --locked -p amethystora-move
# The freeze guard (no GTK): it pauses the program that takes all of the memory, and answers the rescue key
cargo build --release --locked -p amethystora-freeze-guard
# `ame dev share`, `ame dev names` and the developer image's project commands (no GTK): build-dx.sh installs them
cargo build --release --locked -p amethystora-dev-names
cargo build --release --locked -p amethystora-dev-project
# The plugin system (plans/done/PLAN-plugins.md): the host that runs plugins in a sandbox, the root helper that is the only writer of
# their store, and the sandbox's seccomp filter, written by a small C program with libseccomp (the version the image has)
cargo build --release --locked -p amethystora-plugin-host
gcc -Wall -O2 -o /tmp/seccomp-gen /tmp/apps/plugin-host/seccomp/gen.c -lseccomp
/tmp/seccomp-gen /out/seccomp.bpf
# An AI agent's sandbox (plans/done/PLAN-agent-sandbox.md): the same program, allowing the agent's own namespaces
/tmp/seccomp-gen --agent /out/agent-sandbox.bpf
# The Vault (plans/done/PLAN-vault.md): the service, its command line and the child that does its libcrypto work,
# the PKCS#11 module pdfsig loads, and the network service that sync reaches a server through (no key, no state)
cargo build --release --locked -p amethystora-vault-service -p amethystora-vault-pkcs11 -p amethystora-vault-net
# The glass's paint in native code (plans/PLAN-shell-performance.md, phase 3): a library GNOME Shell loads through
# introspection, linked against the image's own Mutter (whose libraries carry GNOME's major version), and its typelib,
# compiled from the hand-written GIR against Mutter's
cargo build --release --locked -p amethystora-glass
# The safe room (no GTK): the service that opens it and the program that clears its memory afterwards. Its window is one of the apps
cargo build --release --locked -p amethystora-safe-room-service
# polkit's prompt with the fingerprint, a security key and the password at the same time (etc/pam.d/polkit-1): a PAM module,
# loaded into polkit's root helper, with nothing in it but libc
cargo build --release --locked -p amethystora-pam-any
MUTTER_API="$(pkg-config --list-package-names | sed -n 's/^mutter-clutter-\([0-9]*\)$/\1/p' | sort -n | tail -n 1)"
[[ -n "${MUTTER_API}" ]]
sed -e "s|@LIBRARY@|/usr/lib64/amethystora/libamethystora_glass.so|" -e "s|@MUTTER@|${MUTTER_API}|g" \
    /tmp/apps/glass/AmethystoraGlass-1.gir.in >/tmp/AmethystoraGlass-1.gir
gi-compile-repository --includedir "/usr/lib64/mutter-${MUTTER_API}" -o /tmp/AmethystoraGlass-1.typelib /tmp/AmethystoraGlass-1.gir
# The safe room's window layout: a plugin its own compositor loads by path, never GNOME Shell
MUTTER_FLAGS="$(pkg-config --cflags --libs "libmutter-${MUTTER_API}")"
read -ra MUTTER_FLAGS <<<"${MUTTER_FLAGS}"
gcc -shared -fPIC -O2 -Wall -Wextra -Wno-unused-parameter -Wno-cast-function-type -o /tmp/libamethystora_safe_room.so \
    /tmp/apps/safe-room-service/display/room.c "${MUTTER_FLAGS[@]}"
grep -q "libmutter-clutter-${MUTTER_API}\.so" <<<"$(ldd "${CARGO_TARGET_DIR}/release/libamethystora_glass.so")" ||
    { echo "::error::libamethystora_glass.so is not linked against Mutter ${MUTTER_API}'s Clutter"; exit 1; }

mkdir -p /out/licenses
install -Dpm0755 "${CARGO_TARGET_DIR}/release/amethystora-apps" /out/amethystora-apps
install -Dpm0755 "${CARGO_TARGET_DIR}/release/amethystora-sensor" /out/amethystora-sensor
install -Dpm0755 "${CARGO_TARGET_DIR}/release/amethystora-outbound" /out/amethystora-outbound
for program in amethystora-agent-tools amethystora-agent-root amethystora-clipboard-seal amethystora-connect amethystora-freeze-guard amethystora-move amethystora-plugin-host amethystora-plugin-root \
    amethystora-vault-service amethystora-vault-cli amethystora-vault-work amethystora-vault-net \
    git-credential-amethystora docker-credential-amethystora amethystora-net-guard amethystora-dns-block \
    amethystora-dev-names amethystora-dev-project amethystora-safe-room-service amethystora-safe-room-clear; do
    install -Dpm0755 "${CARGO_TARGET_DIR}/release/${program}" "/out/${program}"
done
install -Dpm0755 "${CARGO_TARGET_DIR}/release/libamethystora_vault_pkcs11.so" /out/libamethystora_vault_pkcs11.so
install -Dpm0755 "${CARGO_TARGET_DIR}/release/libamethystora_glass.so" /out/libamethystora_glass.so
install -Dpm0755 /tmp/libamethystora_safe_room.so /out/libamethystora_safe_room.so
install -Dpm0755 "${CARGO_TARGET_DIR}/release/libpam_amethystora_any.so" /out/pam_amethystora_any.so
install -Dpm0644 /tmp/AmethystoraGlass-1.typelib /out/AmethystoraGlass-1.typelib
# The service holds every open vault's keys and must never map libcrypto (its memory is 8 MB, and libcrypto parses what it is
# given): the openssl crate is the work child's and the command line's alone
LINKED="$(ldd "${CARGO_TARGET_DIR}/release/amethystora-vault-service")"
if grep -q libcrypto <<<"${LINKED}"; then
    echo "::error::amethystora-vault-service is linked against libcrypto"
    exit 1
fi
# It must link the image's own libbpf, not a vendored copy, or the version it was built against travels with
# it: the image carries libbpf and the apps stage built against the same Fedora release.
grep -q 'libbpf\.so\.1' <<<"$(ldd "${CARGO_TARGET_DIR}/release/amethystora-sensor")" ||
    { echo "::error::amethystora-sensor is not linked against the system libbpf"; exit 1; }

# Every crate built into the program (its normal dependencies: build tools and test-only crates are not in
# it), with its licence, and the licence and notice files it ships: most are MIT or Apache-2.0, whose
# terms ask for their notices to travel with the program
cargo tree --locked -p amethystora-apps -p amethystora-sensor -p amethystora-outbound -p amethystora-agent-tools -p amethystora-clipboard-seal -p amethystora-connect -p amethystora-freeze-guard \
    -p amethystora-move -p amethystora-plugin-host -p amethystora-vault-service -p amethystora-vault-pkcs11 -p amethystora-vault-net -p amethystora-glass \
    -p amethystora-pam-any -p amethystora-net-guard -p amethystora-dns-block -p amethystora-dev-names -p amethystora-dev-project -p amethystora-safe-room-service -e normal --prefix none --format '{p}' |
    sed -n 's/^\([^ ]*\) v\([^ ]*\)\( (\*)\)\{0,1\}$/\1\t\2/p' | sort -u >/tmp/built.tsv
cargo metadata --locked --format-version 1 >/tmp/metadata.json
jq -r '.packages[] | select(.source != null)
    | [.name, .version, (.license // "see its licence file"), (.repository // ""), (.manifest_path | sub("/Cargo.toml$"; ""))]
    | @tsv' /tmp/metadata.json | sort -u >/tmp/packages.tsv
printf '# The Rust crates built into the Amethystora apps, amethystora-sensor, the agent tools, the clipboard seal, the phone link, the freeze guard, the move, the plugin host, the Vault, the glass, the polkit PAM module, the network guard, the tracker responder and the safe room: name, version, licence, source\n' \
    >/out/licenses/CRATES
missing=()
while IFS=$'\t' read -r name version licence repository folder; do
    grep -qxF "${name}"$'\t'"${version}" /tmp/built.tsv || continue
    printf '%s\t%s\t%s\t%s\n' "${name}" "${version}" "${licence}" "${repository}" >>/out/licenses/CRATES
    mkdir -p "/out/licenses/${name}-${version}"
    find "${folder}" -maxdepth 1 -type f \( -iname 'LICEN[CS]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'COPYRIGHT*' -o -iname 'UNLICENSE*' \) \
        -exec install -pm0644 -t "/out/licenses/${name}-${version}" {} +
    rmdir "/out/licenses/${name}-${version}" 2>/dev/null && missing+=("${name}-${version}")
done </tmp/packages.tsv
# Every crate in the program is listed, and one that ships no licence file of its own stops the build, so
# that its licence is looked at before it reaches the image
[[ "$(($(wc -l </out/licenses/CRATES) - 1))" == "$(wc -l </tmp/built.tsv)" ]]
if ((${#missing[@]})); then
    echo "::error::crates with no licence file of their own: ${missing[*]}"
    exit 1
fi
ls -l /out
echo "$(($(wc -l </out/licenses/CRATES) - 1)) crates, each with its licence"

# The layer: /out, and the Node that Amethystora's 20-tests.sh runs from /apps-stage with its own libraries (not glibc's,
# which the image has), and its whole ICU data
mkdir -p /stage/usr/bin /stage/usr/lib64
mv /out /stage/out
NODE="$(readlink -f "$(command -v node)")"
cp -L "${NODE}" /stage/usr/bin/node
ldd "${NODE}" | awk '$3 ~ /^\// { print $3 }' | grep -Ev '/(libc|libm|libpthread|libdl|librt|ld-linux[^/]*)\.so' |
    xargs -r cp -L -t /stage/usr/lib64
for icu in /usr/share/node-*/icudata; do
    mkdir -p "/stage${icu%/*}"
    cp -a "${icu}" "/stage${icu}"
done
env LD_LIBRARY_PATH=/stage/usr/lib64 NODE_ICU_DATA="$(echo /stage/usr/share/node-*/icudata)" /stage/usr/bin/node \
    -e 'if (new Intl.NumberFormat("de").format(1234.5) !== "1.234,5") process.exit(1)'

# The sources the programs were built from, which Amethystora's image tests read
cp -a /ctx/apps /stage/apps
# The model's sums, for the image's tests to hold the model to
for file in "${!MODEL[@]}"; do echo "${MODEL[${file}]}  ${file}"; done | sort -k2 >/stage/model.sha256

cd /
rm -rf /tmp/apps /tmp/target /tmp/cargo /tmp/AmethystoraGlass-1.gir /tmp/AmethystoraGlass-1.typelib /tmp/libamethystora_safe_room.so /tmp/built.tsv /tmp/packages.tsv /tmp/metadata.json

echo "::endgroup::"
