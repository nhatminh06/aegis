#!/usr/bin/env fish
# Preserve the 20 original expectations; 1.20 test omits skipped IVPOL results.
test (count $argv) -eq 1; or exit 1
set -l cli $argv[1]
set -l here (path dirname (status --current-filename))
$cli version | string match -rq 'Version: v1\.20\.0'; or exit 1
$cli test "$here" --test-case-selector 'policy=disallow-*,rule=*,resource=*'; or exit 1
set -l trace ($cli apply "$here/verify-aegis-api-image.yaml" --resource "$here/../../../security/policies/tests/valid-unrelated-pod-excluded.yaml" --explain | string collect)
string match -rq 'VERDICT[[:space:]]+SKIP' -- "$trace"; or exit 1
string match -q '*workload-label*' -- "$trace"; or exit 1
printf '%s\n' "$trace"
echo 'PASS: 19 policy expectations and the original workload-exclusion expectation'
