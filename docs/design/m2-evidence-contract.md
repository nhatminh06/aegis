# M2 evidence contract v1

Status: original M2.0 design. Implemented local evidence uses
`integration/contracts/`, `integration/harness/` and the
[M2.7 acceptance report](../audits/m2-7-acceptance-report.md); the schema and
file names below describe the original proposal. Hosted M2.8 results are in the
[runtime qualification report](../audits/m2-runtime-qualification.md).
See [test IDs](m2-runtime-test-matrix.md) and [architecture](m2-integration-ci-design.md).

## Identity and required records

One evidence directory per workflow run/attempt/lane and nonce. Paths are
relative to that directory, not absolute machine/recovery paths. Evidence
contains `run.json`, `tests/<test-id>.json`, allowlisted sanitized outputs,
`artifacts.json`, `artifacts.sha256` and a final cleanup record. Before any
allocation, create an incomplete run record with known identity and NOT_RUN
cases; a crash cannot look like an absent successful suite.

| Field | Required type / meaning |
|---|---|
| schema_version | String `aegis.integration/v1`; reject unsupported major versions |
| run_id, attempt, lane, nonce | Strings/positive integer identifying one execution; local runs explicitly marked local |
| candidate | Repository HTTPS identity, full Git object SHA C, candidate tree SHA, PR/base SHA if applicable, checkout SHA; all checked for equality where appropriate |
| harness | Trusted harness repository/SHA H, test-definition and policy hash map; never substitute H for C |
| environment | Hosted/local, OS/runner image/kernel/architecture/Docker versions, selected source mode; dependency ledger hashes and resolved versions/digests |
| cluster | Unique name, expected context name, API endpoint fingerprint, kube-system UID, node ownership labels, kind config SHA-256 and rendered config hash; no kubeconfig or certificate/private-key bytes |
| scope | Claimed capabilities, excluded components, required test IDs, fixture/profile version; no full-platform claim |
| source | Intended SHA C, observed source artifact revision/digest, observed/applied Kustomization revisions/generations and inventory hashes |
| test_id | Stable unique ID from the matrix; no duplicate case IDs in one lane |
| expected_result | Structured semantic assertion: operation, allow/deny/restore outcome, field value, policy/rule/failure category, bounded time |
| actual_result | Structured observed semantic result or null before execution; API status and exit code are supplemental fields |
| status | Exactly PASS, FAIL, BLOCKED, NOT_RUN or UNVERIFIED |
| reason_code | Stable enum-like reason: e.g. revision_mismatch, registry_unreachable, unexpected_admission, missing_artifact, timeout, cleanup_unconfirmed |
| started_at, finished_at | RFC3339 UTC timestamps or null if not started; no invented completion time |
| duration_ms | Nonnegative integer monotonic elapsed time or null; do not derive subsecond precision from coarse wall timestamps |
| commands | Ordered redacted command descriptors, timeout, exit status/signal, output artifact refs, assertion IDs; no full environment dumps |
| assertions | Expected vs observed values, comparison result, observation artifact refs and timestamps; every PASS has at least one independently checked behavioral assertion |
| artifacts | Relative path, media type, byte length, SHA-256, sanitization result, producer/test ID; symlinks/traversal rejected |
| resources | Timestamped samples plus start/peak/end CPU/memory/disk, units/method/sample interval, relevant filesystem/cgroup identity; unavailable values remain null with reason |
| cleanup | Attempted, deadline, verified owned-resource absence, last observation, outcome and residual inventory; see finalization |
| workflow_result | Actual workflow conclusion or UNVERIFIED until available; not guessed from a script exit |

Illustrative unexecuted record (placeholders, not valid qualification evidence):

```json
{
  "schema_version": "aegis.integration/v1",
  "run_id": "design-example",
  "attempt": 1,
  "candidate": {"commit": null, "tree": null},
  "test_id": "FLUX-03",
  "expected_result": {"annotation_restored": true, "deadline_ms": 120000},
  "actual_result": null,
  "status": "NOT_RUN",
  "reason_code": "design_only",
  "started_at": null,
  "finished_at": null,
  "duration_ms": null,
  "assertions": [],
  "artifacts": [],
  "cleanup": {"attempted": false, "status": "NOT_RUN"}
}
```

Executed records require real SHA values with the repository's object format;
baseline SHA-1 identifiers are 40 lowercase hex characters. Config/artifact
checksums use 64-character lowercase SHA-256 hex. The future JSON Schema must
use conditional requirements for each status, close unexpected fields where
appropriate, reject null identity on executed cases, and constrain enum values,
paths, durations and types. Schema validation alone cannot establish runtime
truth; the trusted semantic validator verifies revisions, assertions, complete
required-case coverage, checksums and cleanup facts.

## Outcomes and aggregation

| Outcome | Meaning | May count toward qualification? |
|---|---|---|
| PASS | Expected behavior observed, assertions match, dependencies healthy, required artifacts valid | Yes, only for that exact scope/revision |
| FAIL | Unexpected behavior, failed guard/assertion, timeout after execution, invalid/missing/corrupt required evidence, or incomplete verified cleanup | No |
| BLOCKED | Known external prerequisite unavailable before reliable evaluation (registry/service/quota/resource floor) | No; distinguish from an observed control failure |
| NOT_RUN | Not attempted, deliberately deferred, or not reached because a predecessor failed | No |
| UNVERIFIED | Observation incomplete or cleanup/remote result cannot be established | No |

A complete qualifying run requires every declared mandatory case PASS, intact
candidate/harness identity, resource ceilings respected, artifacts valid and
cleanup verified. Any FAIL wins; otherwise BLOCKED wins over UNVERIFIED, then
NOT_RUN. Optional diagnostics may be NOT_RUN without hiding mandatory failures;
their IDs must be explicitly optional before execution. Status aggregation
does not erase the individual outcomes or causal predecessor.

Proposed process exits: 0 only fully qualified; 1 FAIL; 2 BLOCKED; 3 UNVERIFIED;
4 NOT_RUN/incomplete. A killed process/workflow cancellation is non-success
even if no final JSON could be written. A validator must reject an exit-0 run
with absent records, expected failures counted as successes, or missing cleanup.
Negative-control children deliberately return nonzero; the parent meta-test
passes only after asserting that exact non-success category and evidence.
Do not flatten an intentionally broken child into a successful runtime claim.

## Sanitized diagnostics and checksum rules

Allowlisted evidence: owned workload/endpoint readiness projections, relevant
policy and webhook fields, normalized Flux conditions/revisions, redacted
admission messages, bounded Cilium tuple/verdict/endpoint observations, resource
samples and explicit failure reasons. Collect only owned namespaces/objects;
do not run bulk secret, kubeconfig, environment or host-directory exports.

Never upload credentials, Authorization headers, tokens, kubeconfig contents,
Secret data/stringData, decrypted manifests, private keys, personal filesystem
paths or recoverable registry auth. Ephemeral generated secrets remain secret.
Helm rendered hooks/values and API errors can expose data: extract allowlisted
fields, then apply secret scanning/redaction and private-path checks before
upload. Do not print raw rejected output while reporting sanitizer failure.
Artifacts can contain hostile strings and Markdown; consumers treat them as
data, never execute extracted scripts or interpolate them into shell commands.

Commands use argument arrays or fixed guarded wrapper calls. Substitute logical
paths such as `<run-dir>` and `<kubeconfig>` in evidence. Truncate output with
an explicit truncation flag; missing required assertion output due truncation
is a non-success result, not a silent loss. Keep <=250 MiB raw output and
<=20 MiB compressed upload; recommend <=2 MiB per diagnostic file with precise
bounded limits for required summaries. Do not upload full node logs by default.

Hash sanitized bytes, not raw sensitive intermediates. `artifacts.json` indexes
all required data files and their SHA-256 values; it does not hash itself.
`artifacts.sha256` records the index's SHA-256; this sidecar is not recursively
included in the index. Validate path containment, no symlinks, file sizes and
hashes before upload and after download. The Actions artifact archive digest
is separate from hashes of files inside it. Store an upload receipt/run result
separately after upload; upload failure prevents CI qualification even when
local assertions passed. Seven-day retention is a proposed setting, not proof
of durable archival. Retain small approved summaries for longer-lived claims
only through a separately reviewed documentation change.

## Cleanup and finalization

Lifecycle: create incomplete record -> allocate -> execute -> bounded sanitized
diagnostics -> ownership-checked teardown -> verify absence -> finalize hashes
and assertions -> upload -> verify workflow/upload result. A persistent failure
record survives until finalization; an early exit cannot overwrite it with PASS.

Cleanup identifies the exact run-owned kind node(s), temporary identities,
scratch files and any auxiliary resources. Verify deletion through Docker
ownership metadata/container absence and closed API listener, not a Kubernetes
query that merely cannot connect. Distinguish absent cluster from broken Docker
daemon; the latter is UNVERIFIED. Do not delete another cluster or the shared
Docker network, prune images globally, or enumerate unrelated secret stores.
Record cleanup start/end/duration, attempted actions, checked identifiers and
residual resources. API errors do not prove resource absence.

Reserve a separate always-run cleanup step and timeout margin, with EXIT/INT/TERM
traps in the trusted controller process. If force termination, VM loss or
cancel processing prevents observation, mark cleanup UNVERIFIED/missing and
reject qualification. Hosted VM destruction is an external containment property,
not a fabricated successful CLEAN-01 assertion. Local hard-failure recovery
requires an owner-controlled watchdog/disposable host and exact run ownership;
no cleanup guarantee can be made from a dead process alone. The
[GitHub cancellation reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-cancellation)
documents signal escalation and a five-minute forced cancellation cutoff.

CI aggregator must reconcile the final workflow conclusion, evidence upload
receipt and required case inventory; a cancelled/skipped/stale run never proves
success. Missing artifacts after cancellation remain a failed/incomplete
qualification, even if some case records say PASS.
