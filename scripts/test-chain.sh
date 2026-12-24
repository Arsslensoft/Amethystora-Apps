#!/usr/bin/bash
# shellcheck disable=SC2016 # the ${...} in the patterns below is the text of the scripts it reads, not ours
# The publishing chain's static invariants, from the checkout, for the Checks workflow's Lint job: the signature names the
# layer, the tag moves last, a run that publishes nothing holds a read-only token, the jobs that run the crates' code hold no
# secret, and what is pinned is data.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
    echo "test-chain: $*" >&2
    exit 1
}

build=.github/workflows/build-apps.yml
# The body of one job of a workflow, and of one of its steps
job() { awk -v job="  $2:" '$0 == job {p=1; next} /^  [a-z]/{p=0} p' "$1"; }

# cosign asks a terminal for the key's password unless it is told there is none, and takes /dev/null for a terminal
! grep -rnE '(^|[^"] )cosign sign(-blob)? ' scripts/publish.sh | grep -vE '^[^:]+:[0-9]+: *#' || fail "every cosign sign says COSIGN_PASSWORD, or the publish stops there"
# The layer's signature carries its name and the Fedora release, and is verified with them, before the tag moves
grep -q 'cosign sign .*-a "org.amethystora.layer=' scripts/publish.sh || fail "publish.sh does not sign with the layer's annotation"
signed="$(grep -n '^cosign verify .*-a "org.amethystora.layer=' scripts/publish.sh | cut -d: -f1)"
moved="$(grep -n '^skopeo copy ' scripts/publish.sh | cut -d: -f1)"
[[ "${signed}" =~ ^[0-9]+$ && "${moved}" =~ ^[0-9]+$ && "${signed}" -lt "${moved}" ]] ||
    fail "publish.sh must verify the layer's signature before it moves the tag"

# A run that publishes nothing has no write token anywhere in what it can reach, and no secret; only publish.yml grants
# them, from main
! grep -nE '^\s*[a-z-]+: write' "${build}" .github/workflows/apps.yml || fail "only publish.yml may grant a write permission"
! grep -n 'secrets' .github/workflows/apps.yml || fail "apps.yml may pass no secret on"
! grep -rn 'secrets: inherit' .github/workflows || fail "a workflow passes on the secrets it names, not every one"
# The jobs that publish take their caller's token, which a permissions line of the workflow's or of their own would take
# away; every other job names a token that only reads
! grep -n '^permissions:' "${build}" || fail "${build}: its publishing jobs need their caller's permissions"
token() { awk -v job="  $1:" '$0 == job {on = 1; next} on && /^  [a-z]/ {exit} on && /^    permissions:/ {print; getline; print}' "${build}"; }
for name in layer; do
    [[ -z "$(token "${name}")" ]] || fail "${build}: ${name} publishes with its caller's permissions, and names none"
done
for name in plan half; do
    [[ "$(token "${name}")" == $'    permissions:\n      contents: read' ]] || fail "${build}: ${name} may only read"
done
[[ "$(sed -n '/^jobs:/,$p' "${build}" | grep -cE '^  [a-z-]+:$')" == 3 ]] || fail "${build}: say here whether a new job publishes"
grep -qx '      packages: write' .github/workflows/publish.yml || fail "publish.yml must grant the permission to publish"
grep -q "^    if: github.ref == 'refs/heads/main'$" .github/workflows/publish.yml || fail "publish.yml must run on main alone"
[[ "$(grep -c "inputs.publish && github.ref == 'refs/heads/main'" "${build}")" == 2 ]] ||
    fail "${build}: the environment and PUBLISH must each ask for publish and main"
# The jobs that run the crates' build scripts and tests hold no secret, and the one that holds the key runs neither: it
# puts the two halves together, and needs them both
for name in plan half; do
    [[ -n "$(job "${build}" "${name}")" ]] || fail "${build} has no job ${name}"
    ! job "${build}" "${name}" | grep -nE 'secrets\.|environment:|GITHUB_TOKEN' || fail "${build}: ${name} may hold no secret"
done
grep -qx '    needs: \[plan, half\]' <<<"$(job "${build}" layer)" || fail "${build}: the layer must need both halves"
! job "${build}" layer | grep -nE 'cargo|scripts/build\.sh|contract/run\.sh' || fail "${build}: the job with the key may run nothing of the halves"
! grep -nE '^\s*("\$\{PODMAN\}"|podman) run|chroot' scripts/layer.sh scripts/publish.sh || fail "the layer is put together and never run"

# versions.yml is data and nothing else
! grep -nvE '^(#.*)?$|^fedora: "[0-9]{2}"$|^amethystora: "[0-9a-f]{40}"$' versions.yml ||
    fail "versions.yml may hold only the Fedora release and Amethystora's commit"
# The files the layer is made from are the same list where a pull request looks and where main publishes
for path in apps build_files keys layers scripts; do
    grep -q "\"${path}/\*\*\"" .github/workflows/publish.yml || fail "publish.yml does not publish a change to ${path}/"
    grep -qE "grep -E '\^\(.*\b${path}\b.*\)/" .github/workflows/apps.yml || fail "apps.yml does not build a change to ${path}/"
done

# Every test that reads AMETHYSTORA_ROOT is in a crate whose tests the image builds run again (layers/contract.tsv)
while read -r crate; do
    package="$(sed -nE '/^\[package\]/,/^\[/s/^name = "([^"]+)"$/\1/p' "apps/${crate}/Cargo.toml")"
    grep -q "^${package}"$'\t' layers/contract.tsv ||
        fail "a test of ${package} reads Amethystora's files (AMETHYSTORA_ROOT), and layers/contract.tsv has no line for it"
done < <(grep -rl --include='*.rs' AMETHYSTORA_ROOT apps | cut -d/ -f2 | sort -u)

echo "test-chain: ok"
