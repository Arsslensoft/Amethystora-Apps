#!/usr/bin/bash
# run.sh ROOT: the tests that compare the apps with Amethystora's own files (contract.tsv, beside this), run against ROOT,
# a folder laid out as system_files/shared is. In the layer as /contract/run.sh. A line that names no test, or a test that
# says it skipped because a file is not there, fails: it would otherwise pass with nothing compared.
set -euo pipefail

root="$(cd "${1:?the folder that stands for system_files/shared}" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
failed=0
while IFS=$'\t' read -r package target tests; do
    [[ -z "${package}" || "${package}" == "#"* ]] && continue
    status=0
    out="$(cd / && TZ=UTC AMETHYSTORA_ROOT="${root}" "${here}/${package}.${target}" --test-threads=1 --nocapture "${tests}" 2>&1 </dev/null)" || status=$?
    passed="$(sed -nE 's/^test result: ok\. ([0-9]+) passed; 0 failed.*/\1/p' <<<"${out}")"
    if ((status)) || [[ -z "${passed}" || "${passed}" == 0 ]] ||
        grep -qE 'skipped$|not compared$|was not read$|is not here' <<<"${out}"; then
        printf '%s\n' "${out}"
        echo "::error::${package} (${target}) ${tests}: failed, skipped, or no such test"
        failed=1
    else
        echo "${package} (${target}) ${tests}: ${passed} passed"
    fi
done <"${here}/contract.tsv"
exit "${failed}"
