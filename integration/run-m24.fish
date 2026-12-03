#!/usr/bin/env fish
# One entrypoint for the separately authorized development and formal phases.
set -gx PYTHONDONTWRITEBYTECODE 1
cd (path dirname (status --current-filename))/..; or exit 1
test (count $argv) -le 1; or exit 1
set -l phase development
if test (count $argv) -eq 1
    set phase $argv[1]
end
contains -- $phase development formal; or exit 1
set -l common (git rev-parse --path-format=absolute --git-common-dir); or exit 1
set -l root "$HOME/.cache/aegis-integration-runs"
set -l daemon (docker --context aegis-m2-local info --format '{{.ID}}'); or exit 1
test (docker context show) = default; or exit 1
test (git branch --show-current) = implementation/m2-4-flux; or exit 1
if test "$phase" = formal
    python3 -c 'import sys;from pathlib import Path;from integration.harness.m24 import formal_gate;formal_gate(Path(sys.argv[1]),Path(sys.argv[2]))' "$common" "$root"; or exit 1
end
set -l run_id (python3 -c 'import secrets;print(secrets.token_hex(16))'); or exit 1
set -l evidence "$common/m2-4-$phase/$run_id"
python3 -c 'import hashlib,sys;from pathlib import Path;from integration.harness.lifecycle import config_for;from integration.harness.runtime import private_dir,write_private;root,run,daemon,evidence,phase=sys.argv[1:];private_dir(root);private_dir(evidence);write_private(Path(evidence)/"input.json",config_for(root,run,hashlib.sha256(daemon.encode()).hexdigest()));write_private(Path(evidence)/"authorization.json",dict(profile="M2.4",phase=phase,run_id=run,max_clusters=1,lifetime_seconds=2100))' "$root" "$run_id" "$daemon" "$evidence" "$phase"; or exit 1
printf 'M2.4 %s run %s\nEvidence: %s\n' "$phase" "$run_id" "$evidence"
python3 -m integration.harness.m24 run --phase "$phase" --config "$evidence/input.json" --root "$root" --record "$evidence/private.json" --authorize-runtime
set -l run_rc $status
python3 -m integration.harness.m24 cleanup --phase "$phase" --config "$evidence/input.json" --root "$root" --record "$evidence/private.json" --authorize-runtime
set -l cleanup_rc $status
if test $run_rc -ne 0; or test $cleanup_rc -ne 0
    printf 'STOP: preserve evidence. Runtime exit %s; cleanup exit %s\n' "$run_rc" "$cleanup_rc"
    exit 1
end
python3 -m integration.harness.m24 validate --phase "$phase" --config "$evidence/input.json" --root "$root" --record "$evidence/private.json"; or exit 1
printf 'M2.4 %s PASS; independent cleanup verified.\n' "$phase"
