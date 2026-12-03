# Integration contracts and reviewed local lifecycle

M2.1 established the offline contracts. M2.2A adds a local lifecycle executor,
resource sampler and independent recovery entrypoint. M2.2 native qualification
completed the nominal, readiness-failure, and interruption experiments; see the
[M2.2 acceptance report](../docs/audits/m2-2-acceptance-report.md). No production
overlay or CI workflow is included. The approved architecture remains in the
[M2 design](../docs/design/m2-integration-ci-design.md).

Run from the repository root with Python 3.10 or newer:

```sh
bash scripts/verify-repo.sh integration-offline
```

This runs the offline unittest suite, parses every integration Python and JSON file,
and validates the checked-in lock inventory. Existing verification stages remain
available. The full verifier also includes this stage; its existing prerequisites,
including the Renovate container, still apply.

## Contracts and API

The implementation is [harness/contracts.py](harness/contracts.py). Its public
validators raise `Invalid` for rejected inputs. JSON loading rejects duplicate keys
and nonfinite values. Versioned schemas use a deliberately small, closed JSON Schema
subset implemented with the standard library: types, required/closed properties,
local definitions, enums, full-string patterns, bounds and unique arrays. Unsupported
keywords and external references fail closed. This is not a general JSON Schema engine.

| Contract | Purpose |
|---|---|
| `contracts/input-v1.schema.json` | Immutable candidate, run paths, budgets, mode and test selection |
| `contracts/lock-v1.schema.json` | Required dependencies, integrity receipts and resolution states |
| `contracts/checkout-v1.schema.json` | Actual checkout facts, clean state and full identity |
| `contracts/identity-v1.schema.json` | Context, loopback API, CA, namespace UID, node and Docker identity |
| `contracts/ownership-v1.schema.json` | Run marker and explicit lifecycle state |
| `contracts/resources-v1.schema.json` | Timestamped host and Docker capacity/availability |
| `contracts/evidence-v1.schema.json` | `aegis.integration/v1` run envelope and test records |
| `contracts/test-matrix-v1.json` | All 49 mandatory design test identifiers |

`validate_config(config, approved_root)` requires a caller-approved temporary root,
unique 32-hex run identity, exact derived names and paths, explicit Docker context,
Linux/amd64 and bounded budgets. Unknown fields, moving candidate refs and unsafe
modes fail. The root itself and every path component must be symlink-free.

`validate_candidate(config, facts)` binds approved repository, full commit, optional
expected tree and clean checkout. `inspect_checkout(directory)` uses only read-only
Git metadata commands; callers supply trusted repository identity. Neither function
proves remote reachability: the returned fetchability is always `UNVERIFIED`.
`validate_revisions` compares both fetched and applied synthetic Flux revisions to
the candidate SHA, with no fallback to main.

`validate_ownership` compares the complete observed identity to the run marker and
lifecycle state. `command` returns fixed argv/environment dictionaries only; it never
executes them. Create planning requires CONFIGURED ownership; Kubernetes inspection
requires READY; delete planning requires TEARDOWN_REQUESTED. Kubernetes vectors have
explicit kubeconfig/context, kind vectors have explicit name/configuration paths, and
Docker context is explicit. Arbitrary arguments, operations and ambient connection
overrides are rejected. These builders are intentionally limited primitives, not a
runtime harness. Future adapters must sanitize the execution environment and recheck
ownership, paths and connection identity immediately before each action. Pure path
checks cannot make later command execution atomic. Evidence reads use descriptor-relative
`O_NOFOLLOW` traversal, reject special files, and enforce a 2 MiB per-file bound.

`validate_resources` checks fresh (at most 60 seconds old), complete host and Docker
observations, not installed host RAM alone. Unknown allocation fails. Floors remain
4 CPUs, 10 GiB available memory and 12 GiB available disk; disk allowance is at most
9 GiB with at least 3 GiB reserve. Job limit is 35 minutes, compressed evidence limit
20 MiB and retention seven days. These are conservative proposals, not measurements.
`runtime_admission` additionally requires a matching lock fingerprint, compatible
resolved required pins and selection of all 49 tests. Its result is offline admission
only; remote fetchability and actual runtime behavior remain unverified.

`validate_evidence` requires all mandatory cases, consistent identity, chronology,
assertions, output hashes/paths, resource facts and run-bound teardown observations
before accepting an overall PASS. Fixture records cannot qualify runtime. The
`sanitized` flag is an assertion by a trusted collector, not an implemented sanitizer.
Likewise, validators check supplied observations; they do not independently attest to
runtime truth. Collector, redaction, compressed-upload enforcement, signature checks,
runtime execution and runtime cleanup remain later work. Tests construct clearly
synthetic records in temporary directories, including runtime-shaped negative-control
inputs; no runtime qualification record is emitted.

## Dependency and signing readiness

[dependencies-v1.json](locks/dependencies-v1.json) now contains 21 entries: 16
metadata-resolved, three unresolved and two deferred. `config/dependency-profiles-v1.json`
declares complete milestone closures for M2.2, M2.3, M2.4, M2.5, M2.6 and M2.8.
`admit_dependencies(lock, profile)` validates the selected closure against retained
public metadata bytes. M2.2 requires kind, node and kubectl only. A lifecycle-only
admission cannot qualify later milestones. Full runtime admission remains blocked.

Helm 3.21.0 is newly selected for the previously unselected CLI; existing platform
versions are unchanged. Node and other image indexes are distinguished from verified
Linux/amd64 child manifests. Actual Kyverno rendering adds migration/readiness hook
images and uses reg.kyverno.io for admission/init. The metrics-test hook's mutable
latest image, probe tool compatibility and dynamic fixture image closure remain
unresolved. `composition/inventory-v1.json` is deterministic and explicitly partial;
its fingerprint is bound in the unresolved inventory sentinel. The reduced values
are offline assessment inputs, never installed runtime configuration.

[upstream-metadata.json](locks/upstream-metadata.json) preserves public metadata sources
and observations. [signatures-v1.json](fixtures/signatures-v1.json) records three
UNRESOLVED signing fixtures. The historical v0.1.0 digest has a public signature
manifest, but that does not establish signer identity, cryptographic validity or
policy admission. Separate unsigned and wrong-signer cases require later verification.
No image layers, runtime binaries, signing credentials or clusters were used for this
assessment. Static validation tools are separate from runtime dependency installation.

## Implementation decisions relative to M2.0

The five design documents remain byte-for-byte preserved. For this offline milestone,
Python safety primitives live together under `integration/harness/` rather than adding
runtime shell orchestration under `scripts/integration/`. The existing verifier is the
entry point. The evidence contract uses an `outcome` field within one versioned run
envelope containing the mandatory individual cases; this implements the design's
status vocabulary without generating runtime files. Output references are relative
to the run-specific artifact directory. No runtime overlays, workflow, executor,
container probes or production-root references are introduced. The M2.1 envelope covers the mandatory offline fields in this milestone. The full
M2.0 runtime format also describes separate run/test/command records, lane and
nonce, richer candidate/base and trusted policy hashes, structured operation
semantics, source generations/inventory hashes, peak/end resource sampling and
cleanup deadlines/residual inventory. Those collector and runtime profile fields
are deferred, not implicitly qualified by this initial schema. A later runtime
profile must add and validate them before claiming full M2.0 evidence compatibility.
These are scope-limited implementation decisions, not changes to the approved runtime
architecture.

See the [qualification report](../docs/audits/m2-1-offline-foundation-report.md) for
actual checks, preservation evidence, unresolved pins and acceptance decisions.

## M2.1A lifecycle-only contracts

`lifecycle_admission` requires exactly `LIFE-01`, `LIFE-02`, `CLEAN-01`, the M2.2
pins, matching lock fingerprint and fresh identity-bound resource observations.
`runtime_admission` still requires the complete integration case set and M2.8 pins.
Resources and configuration now require `docker_daemon_id_sha256`; observations
also record Docker context/endpoint/OS/architecture. These are required additions
to the unpublished v1 contracts, not a claim of backward compatibility with saved
M2.1 synthetic fixtures. No qualified runtime evidence exists to migrate.

`validate_evidence(..., profile="M2.2")` uses
`contracts/lifecycle-evidence-v1.schema.json` and its separate schema/matrix version.
It checks lifecycle transitions, start/finish times, start/peak/end resource samples,
artifact refs and positive teardown observations. Its PASS means only the declared
lifecycle scope. Resource samples carry units in field names, method/interval,
filesystem identity hash and CPU time. Non-success and incomplete runs are representable.

See the [gap assessment](../docs/audits/m2-1a-evidence-gap-assessment.md) and
[readiness report](../docs/audits/m2-1a-runtime-readiness-report.md) for remaining
milestone work, preservation and actual static results. No runtime collector,
executor or cluster lifecycle operation was added.

## M2.1B disk-backed local scratch

The root allowlist additionally permits exactly the current OS account's
`.cache/aegis-integration-runs` directory. The account home is obtained from the
OS account database, never the `HOME` environment variable. This directory must
already exist, be owned by the current UID and have mode `0700`. Existing symlink,
traversal, unique run path, ownership, explicit connection and cleanup checks remain.
No general home/cache-directory permission is granted by this exception.

A preflight must independently verify that the selected root is disk-backed and
has sufficient free capacity, separately measure Docker storage, and pass fresh
resource admission. Path validation alone does not establish filesystem capacity.
Validators create no directory and change no permission. The M2.1B preflight created
one dedicated empty `0700` run directory; it created no Kubernetes configuration,
Docker context or runtime resources. A new non-default context still requires
operator approval; changing path admission does not bypass that gate.


## M2.2A offline lifecycle implementation

`harness/lifecycle.py` extends the existing contracts; `harness/runtime.py` provides
bounded subprocess and resource primitives. Imports and `--help` perform no probes.
Only the CLI's explicit `--authorize-runtime` switch permits later runtime entrypoints.
This is an accidental-execution guard, not a substitute for operator authorization.
No lifecycle command has been executed during M2.2A.

The persistent development worktree is `.worktrees/m2-offline-lifecycle` under the
original checkout, on disk-backed storage, on branch
`implementation/m2-2a-offline-lifecycle`. The original temporary design worktree,
M1 working tree, branches and all checkpoints remain separate and preserved.
The nested worktree is excluded locally through shared Git metadata; no tracked
ignore file or workflow was changed.

Runtime inputs require exactly `aegis-m2-local`, the local Unix endpoint and retained
daemon-ID hash. The adapter builds a private endpoint-only Docker context mirror
under durable evidence, with no registry auth or personal Docker configuration.
Every Docker operation checks the selected endpoint and live daemon hash; native
host identity, cgroup memory headroom/CPU quota and filesystem observations fail
closed when unavailable. No normal kubeconfig, cloud environment or credential
configuration is inherited. Kubernetes vectors have explicit dedicated kubeconfig,
context and request deadline. Connection overrides and unknown operations fail
before execution. Only the generated kubeconfig is read, and its ephemeral client
key is never logged or retained in evidence. Plugin/user/cluster connection options
outside the generated shape are rejected. CA, loopback endpoint, context, Docker
node ID, kube-system UID, ownership namespace UID/label and node UID are rechecked.
Bootstrap identity probes necessarily precede namespace creation; they are bound to
the verified new Docker node and the dedicated kubeconfig/CA rather than an existing
context. Later operations additionally require the run ownership marker.

The state journal distinguishes PREFLIGHT, ADMITTED, PROVISIONING, CREATED,
OWNERSHIP_VERIFIED, READY, TESTING, FAILED, BLOCKED, CLEANUP, CLEANED and
CLEANUP_UNVERIFIED. Fixed argument vectors, bounded stdout/stderr, process-group
timeouts, monotonic deadlines, signal recovery and private atomic journals are
implemented. Subprocess output is parsed into allowlisted projections; raw stderr,
node logs, kubeconfigs and environment dumps are never archived. Command records
contain sanitized argv, operation, timestamps, duration, exit status, timeout,
interruption and truncation facts. The outer workload bound is 25 minutes; startup
has a 12-minute ceiling, diagnostics reserve 120 seconds, cleanup 180 seconds.
Process-group SIGKILL is used only to bound a child started in its own session.
A killed controller or lost host still cannot guarantee cleanup; use the independent
recovery entrypoint and require positive verification.

Fresh existing lifecycle admission is required before acquisition and creation.
Every mutating acquisition/provisioning command also validates the last observation's
freshness. Downloads use only the lock's official immutable sources; SHA-256 is checked
before chmod/version execution. Node pull uses its exact index digest and platform,
then checks repository digest, Linux/amd64 and image config identity against retained
child-manifest bytes. The image's pre-existing-cache status is recorded. No platform
workload/profile is admitted through M2.2.

`kind/lifecycle.json` is JSON accepted as YAML by kind: one control plane, random
loopback API port, no host port mappings or extra host mounts. **Default kind CNI
and iptables kube-proxy are enabled for M2.2 only**, so real Node Ready can be required.
This explicitly differs from M2.0/M2.1A's eventual Cilium configuration with default
CNI and kube-proxy disabled. The original M2.2/M2.2A prompts permit this disclosed
lifecycle-only composition. It proves no later Cilium compatibility; later milestones
must create and qualify their own networking composition. Bundled node services are
transitively bound by the node image; no extra host image pull is implemented.

A dedicated run-labeled Docker network avoids deletion of the shared kind network.
Before provisioning, record pre-existing node IDs and volume-name hashes and require
absence of the new target and any earlier disposable cluster. Partial cleanup checks
labels, exact node name, image ID, creation time, non-preexistence and any pinned node
ID. Only fresh anonymous volumes are eligible for `docker rm --force --volumes`.
Network cleanup checks its ID, run label, name, creation time and absence of attached
containers. The Kubernetes ownership namespace is not required when provisioning
failed before it could exist. Cleanup verifies reachable daemon, node/owned-volume/
network absence, closed API port when known and removed scratch. Unknown ownership,
residuals or unreachable daemon prevent success. A private three-attempt ledger and
exclusive lock prevent retries beyond the M2.2 limit; do not reset that ledger or
start another run after unverified cleanup without operator review.

The sampler records pre-acquisition, post-image, pre-creation, provisioning intervals,
API-ready, node-ready, pre-cleanup and post-cleanup observations. It measures physical
MemAvailable, native daemon cgroup headroom, scratch allocated blocks, independent
scratch/Docker backing-filesystem free/capacity, controller CPU time and safely queried
owned-container memory. Filesystem free-space deltas include unrelated concurrent
usage conservatively; they are not precise exclusive Docker-directory allocation.
Shared backing capacity is not added twice. Sampled peaks are not guaranteed maxima;
retained-image footprint and resource recovery are observed deltas, not assumed zero.
Runtime stop thresholds remain distinct from admission: disk delta >9 GiB or free
<3 GiB stops; <2 GiB available or >8 GiB incremental memory for 30 seconds stops;
node/OOM pressure and timeouts fail. Cleanup remains permitted below admission floors.

The lifecycle schema gains a closed `execution` extension. The collector's
`validate_execution_evidence` requires candidate/harness content fingerprints, explicit
dirty/unpublished identity, dependency identities, detailed states/commands/samples,
experiment identity and cleanup consistency in addition to the existing lifecycle
validator. Original full-integration/legacy fixtures remain supported; collector
qualification requires the new extension. Local process success is distinct from
GitHub workflow success: local qualification may use workflow `UNVERIFIED`, while
full integration retains its previous workflow gate. Caller-supplied retained artifact
directories must be private and symlink-free; logical run configuration stays bound
by its original fingerprint after scratch removal. A sanitized observations artifact,
run record, index/checksum receipt and <=20 MiB compressed archive remain in shared
Git metadata. No private journal, context mirror or kubeconfig enters that archive.

Readiness-failure injection raises only after the current run's node is created.
Interruption targets only the current controller PID and must actually reach its
handler. Expected-failure children retain FAIL; an expected recovery control is
verified separately only if the exact injected failure and cleanup are observed.
Synthetic tests are labeled fixtures with runtime NOT_RUN and cannot produce PASS
qualification. No runtime assertion is inferred from offline test success.

For future execution, use the exact preparation/run/validate/recovery procedure in
the [M2.2A report](../docs/audits/m2-2a-offline-lifecycle-report.md). It requires separate
M2.2B authorization, fresh resources, reviewed private paths and at most three sequential
runs. Runtime CLI commands and probes are not part of `verify-repo.sh`; its integration
stage discovers only mocked tests. All existing M1 static stages remain intact.
