#!/usr/bin/env fish
# One native-host M2.3 experiment. All runtime paths and the run identity are generated here.
set -gx PYTHONDONTWRITEBYTECODE 1
set -l script_dir (path dirname (status --current-filename))
cd "$script_dir/.."; or exit 1
set -l common (git rev-parse --path-format=absolute --git-common-dir); or exit 1
set -l root "$HOME/.cache/aegis-integration-runs"
set -l evidence "$common/m2-3-runtime-evidence"
set -l qualified "$common/m2-3-static/qualified.json"
set -l campaign "$common/m2-3-static/recovery-20261203.json"

function recovery_hint --argument-names config root record
    printf 'STOP: preserve this run. Independent recovery command:\n'
    printf 'cd %s; and python3 -m integration.harness.m23 cleanup --config %s --root %s --record %s --authorize-runtime\n' (pwd) "$config" "$root" "$record"
end

test (git branch --show-current) = implementation/m2-3-cilium-api; or begin
    echo 'STOP: unexpected branch'
    exit 1
end
set -l dirty (git status --porcelain=v1 -uall)
test -z "$dirty"; or begin
    echo 'STOP: candidate worktree is not clean'
    exit 1
end
test -f "$qualified"; or begin
    echo 'STOP: qualified candidate fingerprint missing'
    exit 1
end
test -f "$campaign"; or begin
    echo 'STOP: separate M2.3 campaign authorization missing'
    exit 1
end
python3 -c 'import json,sys,hashlib;from pathlib import Path;from integration.harness.runtime import read_private;r=Path(sys.argv[1]);a=json.loads(read_private(Path(sys.argv[2])));old=read_private(r/".m2-3-creations.json");prior=read_private(r/".m2-3-campaign-20261203.json");new=r/".m2-3-recovery-20261203.json";ids=json.loads(read_private(new))["run_ids"] if new.exists() else [];assert a=={"campaign":"M2.3-recovery-20261203","authorized_attempts":2,"ledger":".m2-3-recovery-20261203.json","original_ledger_sha256":hashlib.sha256(old).hexdigest(),"exhausted_campaign_sha256":hashlib.sha256(prior).hexdigest()} and len(ids)<2;print("M2.3 recovery attempts remaining:",2-len(ids))' "$root" "$campaign"; or begin
    echo 'STOP: campaign authorization invalid or attempt budget exhausted'
    exit 1
end
python3 -c 'import json,sys; from pathlib import Path; from integration.harness.runtime import read_private; from integration.harness.lifecycle import candidate_fingerprint; q=json.loads(read_private(Path(sys.argv[1]))); c=candidate_fingerprint(); assert c["candidate_sha256"]==q["candidate_sha256"] and c["baseline_commit"]==q["commit"] and c["baseline_tree"]==q["tree"] and c["harness_sha256"]==q["harness_sha256"]' "$qualified"; or begin
    echo 'STOP: candidate differs from static qualification'
    exit 1
end
set -l global_context (docker context show 2>/dev/null)
test "$global_context" = default; or begin
    echo 'STOP: global Docker context changed'
    exit 1
end
set -l daemon_id (docker --context aegis-m2-local info --format '{{.ID}}' 2>/dev/null); or begin
    echo 'STOP: approved Docker context unavailable'
    exit 1
end
test -n "$daemon_id"; or exit 1
mkdir -p -m 700 "$root" "$evidence"; or exit 1
set -l run_id (python3 -c 'import secrets;print(secrets.token_hex(16))'); or exit 1
set -l run_evidence "$evidence/$run_id"
set -l config "$run_evidence/input.json"
set -l record "$run_evidence/private.json"
python3 -c 'import hashlib,sys;from pathlib import Path;from integration.harness import lifecycle as l;from integration.harness.runtime import write_private,private_dir;root,run,daemon,target=sys.argv[1:];private_dir(Path(target).parent);write_private(target,l.config_for(root,run,hashlib.sha256(daemon.encode()).hexdigest()))' "$root" "$run_id" "$daemon_id" "$config"; or begin
    echo 'STOP: private runtime configuration failed'
    exit 1
end
printf 'M2.3 run identity: %s\n' "$run_id"
printf 'Fresh native resource admission occurs inside the lifecycle before acquisition and creation.\n'
python3 -m integration.harness.m23 run --config "$config" --root "$root" --record "$record" --authorize-runtime
set -l run_rc $status
python3 -c 'import json,sys;from pathlib import Path;from integration.harness.runtime import read_private;p=Path(sys.argv[1]);j=json.loads(read_private(p)) if p.exists() else {};r=p.parent/"run.json";e=json.loads(read_private(r)) if r.exists() else {};o=p.parent/"observations.json";d=json.loads(read_private(o)) if o.exists() else {};m=p.parent/"m23.json";a=json.loads(read_private(m)) if m.exists() else {};print(json.dumps({"journal_state":j.get("state"),"failure":j.get("failure"),"failure_detail":e.get("execution",{}).get("failure_detail"),"diagnostics":d.get("diagnostics"),"lifecycle_outcome":e.get("outcome"),"application_outcome":a.get("outcome"),"cleanup_verified":(j.get("cleanup") or {}).get("verified_absent")},sort_keys=True))' "$record"
if test $run_rc -ne 0
    echo 'STOP: M2.3 experiment failed; preserving all evidence.'
    if test -f "$record"
        python3 -m integration.harness.m23 cleanup --config "$config" --root "$root" --record "$record" --authorize-runtime
        printf 'Independent recovery exit: %s\n' $status
    end
    recovery_hint "$config" "$root" "$record"
    exit 1
end
python3 -m integration.harness.m23 validate --config "$config" --root "$root" --record "$record"; or begin
    echo 'STOP: M2.3 evidence validation failed.'
    recovery_hint "$config" "$root" "$record"
    exit 1
end
python3 -m integration.harness.m23 cleanup --config "$config" --root "$root" --record "$record" --authorize-runtime; or begin
    echo 'STOP: repeated independent cleanup failed.'
    recovery_hint "$config" "$root" "$record"
    exit 1
end
python3 -c 'import json,sys;from pathlib import Path;from integration.harness.runtime import read_private;p=Path(sys.argv[1]);j=json.loads(read_private(p));e=json.loads(read_private(p.parent/"run.json"));a=json.loads(read_private(p.parent/"m23.json"));assert j["state"]=="CLEANED" and j["cleanup"]["verified_absent"] and a["outcome"]=="PASS";s=e["resource_samples"];print(json.dumps({"decision":"M2_3_PASS","run_id":a["run_id"],"sampled_peak_memory_bytes":max(v["incremental_memory_bytes"] for v in s),"sampled_peak_disk_bytes":max(v["incremental_disk_bytes"] for v in s),"cleanup_verified":True,"evidence_dir":str(p.parent)},sort_keys=True))' "$record"; or begin
    echo 'STOP: final independent absence check failed.'
    recovery_hint "$config" "$root" "$record"
    exit 1
end
