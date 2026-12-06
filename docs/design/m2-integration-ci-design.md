# M2 runtime integration CI design

Status: original design snapshot dated 2026-12-01; its then-current runtime
status was **NOT_RUN**. The implemented M2.8 hosted profile subsequently
qualified twice; see the [acceptance report](../audits/m2-runtime-qualification.md).
Baseline main `78ef7e032d9dd218cddf226bb9ce52919969b231`, tree
`71560ec2fbea1ca89433bb6b4d17d426e4c1127f`. No runtime implementation is
included in that baseline. See the [test matrix](m2-runtime-test-matrix.md), [budget](m2-resource-budget.md), and
[evidence contract](m2-evidence-contract.md).

## Decision and boundaries

Select **B: one minimal, dedicated, single-node kind environment**, installed
incrementally in one isolated hosted-runner job: Cilium CNI, Flux source /
kustomize / helm controllers, Kyverno admission, a signed aegis-api Deployment
and Service, and two tiny network probe clients. Run assertions sequentially.
Use production-derived directory bases with explicit test-only patches and a
rendered-object allowlist. Do not reproduce the existing dev-kind root.

This proves selected GitOps, admission, and ingress-policy interactions in a
reduced environment. It does not qualify the full platform, home-k3s, Gateway
datapath, identity, TLS, backup/recovery, monitoring, production reliability,
or resource fit until execution. The existing feature freeze remains intact.

## Alternatives

All consumption and duration ranges are **estimates**, not measurements.

| Dimension | A: complete dev-kind | B: minimal integrated cluster (selected) | C: independent capability clusters/jobs |
|---|---|---|---|
| Fidelity | Most topology coverage, still kind not home-k3s | Same policy YAML, app image, CNI/Flux/Kyverno versions; omitted services disclosed | Strong component isolation; cannot claim combined interactions |
| CPU / peak workload RAM | 4–8 vCPU / 10–16+ GiB | 4 vCPU / 5–8 GiB | 4 vCPU / 3–6 GiB per job, repeated control planes |
| Additional disk | 15–25+ GiB risk | Target 8–9 GiB; upper estimate 11 GiB can fail budget | 5–8 GiB per job; repeated pulls/storage |
| Startup / total | 12–25 / 25–45+ min | 6–12 / 15–25 min target | 4–10 / 8–18 min each; larger aggregate |
| Registries | GHCR, Quay, Docker Hub, chart repos, Sigstore, more services | Same core endpoints; fewer images; signature cases still online | Fewer endpoints per job; total downloads duplicated |
| Secrets | Existing bootstrap requires SOPS key; cannot run unchanged | No existing secrets, PAT, CA, backup or identity state | Same isolation achievable but repeated setup |
| Reproduction | Hard to isolate unrelated chart/identity failures | Narrow fixed fixture set and sequential checkpoints | Best single-control attribution; inter-job nondeterminism possible |
| Maintenance / debugging | Many unrelated charts, migrations, logs | Small adapters and three-controller Flux subset | More job configs, aggregation and teardown paths |
| False positives / negatives | Unrelated service outage can fail tests; green stack can omit assertions | Explicit assertions/positive controls; risk of adapter divergence | Less noise; misses cross-controller/policy interactions |
| Cleanup | More volumes, listeners, state | One owned cluster plus small files; verified teardown | Each job independent cleanup; more potential partial records |

Repository-specific reasons: [kind config](../../bootstrap/kind/cluster.yaml)
fixes name `aegis-dev` and binds host 80/443; [Flux bootstrap](../../scripts/bootstrap-flux.sh)
requires an existing SOPS identity and applies the main-following root;
[application composition](../../apps/aegis-api/kustomization.yaml) includes
Gateway, monitoring, and writer resources; [Cilium bootstrap](../../scripts/bootstrap-cilium.sh)
always installs Gateway CRDs and Hubble Relay. None should execute unchanged
in hosted integration CI. Option C is a measured-budget fallback, not silently
equivalent evidence for B. Do not buy a larger runner or prune unrelated host
images merely to make the design fit.

## Component reuse assessment

| Component / exact source | Classification | Planned use and limit |
|---|---|---|
| `bootstrap/kind/cluster.yaml` | Reusable with test-only configuration | Keep node tag/digest, one node, no default CNI and no kube-proxy; replace name, remove fixed ingress ports |
| `scripts/cluster-up.sh`, `cluster-down.sh` | Dedicated integration adapter | Fixed names/default kubeconfig and existing-cluster reuse are unsafe for this harness |
| `bootstrap/cilium/values.yaml`, `bootstrap-cilium.sh` | Test-only values + adapter | Keep 1.20.0, Kubernetes IPAM and kube-proxy replacement; explicit API host; omit Gateway/Envoy L7 features and Relay after chart-render validation |
| `clusters/dev-kind/flux-system/gotk-components.yaml` | Reusable with test-only composition | Select source/kustomize/helm controllers and their required RBAC/CRDs, same component versions; no notification or image controllers |
| `scripts/bootstrap-flux.sh`, `gotk-sync.yaml` | Dedicated integration adapter | Do not restore age key or point at main; candidate-pinned source and dedicated integration root |
| `security/kyverno/helmrelease.yaml` | Reusable with test-only configuration | Same 3.9.1 chart / 1.19.1 expected app; one admission replica and omit optional controllers only after verifying exact pinned-chart keys/rendering; no background-coverage claim |
| `security/policies/*.yaml` | Reusable unchanged | Exact rule semantics, exceptions, namespace/label/image matching; inspect actual webhooks/autogen at runtime |
| `security/policies/tests/` | Reusable unchanged as static fixtures | Existing 20-case gate retained; not a substitute for real CREATE/UPDATE/DELETE |
| `apps/aegis-api/deployment.yaml`, `service.yaml`, `namespace.yaml` | Reusable unchanged | Known signed image, resource/probe settings and workload labels; test namespace remains `aegis-api` inside the unique cluster |
| `apps/aegis-api/kustomization.yaml` | Test-only overlay | Directory base plus explicit deletion of route/monitoring/writer objects and staged policy removal; allowed final object inventory is checked |
| `apps/aegis-api/networkpolicy.yaml` | Reusable unchanged | Probe impersonates the documented Prometheus labels; proves selector/port behavior, not a real Prometheus integration |
| `security/authentik/networkpolicy-*.yaml` | Deferred | Synthetic Authentik-shaped topology could be a later extension; no identity/database deployment now |
| `security-lab/unsigned-image/test.sh` | Dedicated adapter; external dependency | Preserve cases but replace context, hard-coded old release and generic-error acceptance; see signature fixture conflict below |
| `security-lab/network-lateral-movement/test.sh` | Dedicated adapter | No baseline/positive control in script; generic kubectl failure is incorrectly sufficient for a deny observation; missing worker can be skipped |
| `security-lab/image-automation/test.sh` | Deferred / unsuitable here | Needs writer/controller topology; script checks selection vs Deployment, not the claimed third Git value; no writer allowed |
| `security-lab/flux-drift/README.md` | Reusable test idea, adapter required | Correct owned Deployment annotation drift, not the real demo-app or historical timing |
| `security-lab/leaked-secret/test.sh` | Reusable unchanged static-only idea | Distinguishes actual scanner finding from tool errors; existing static suite remains separate |
| `reliability-lab/aegis-api-slo/load.sh` | Deferred | Background curls lack concurrency cap/timeout; not a bounded CI benchmark; no repeated incident benchmarking |
| `scripts/verify-repo.sh`, M1 workflow | Reusable unchanged | Preserve all nine jobs; runtime gate added separately only in M2.8 |
| Existing SOPS manifests/keys, writer PAT, CA and recovery roots | Inappropriate for hosted CI | Never import, decrypt, discover, or upload; no personal credential reuse |
| Authentik, Grafana, Prometheus, PKI, stateful/home recovery | Deferred | Full-stack dependencies and persistence are outside selected claims |
| GHCR/Sigstore/Helm/chart endpoints | Blocked if unavailable | Explicit prerequisite outcome; no fallback signature policy or generic denial PASS |

## Candidate and GitOps source binding

Choose **anonymous public HTTPS GitRepository with immutable `spec.ref.commit`**.
For a PR, candidate C is the event's full PR **head SHA**, not moving main and
not an implicitly selected merge ref. Checkout the event's head repository at
C; record base SHA B separately. For main runs, C is the push SHA. Validate
repository identity and SHA with a trusted harness before using either value.
This initial model tests head behavior, not compatibility of a synthetic PR
merge; that distinction must appear in evidence. Unpushed/dirty local candidates
are BLOCKED for this source mode, never quietly substituted with main.

M2.8's implemented initial mode is narrower: manual dispatch from reviewed
`main` with H=C and separate clean checkouts. Flux tests an isolated read-only
Git fixture derived from C's manifests, with generated revisions for update and
rollback. See the [hosted qualification report](../audits/m2-runtime-qualification.md).

The future `integration/manifests/flux/` fixture declares a GitRepository at
the public head-repository HTTPS URL, without secretRef, with `ref.commit: C`.
There is no branch-following fallback. Confirm the commit is fetchable; a
removed/unavailable fork or unreachable object is BLOCKED. A changed remote
branch cannot change C. [Flux documents commit precedence](https://fluxcd.io/flux/components/source/gitrepositories/#commit-example).

Future candidate paths `integration/manifests/workload/` and
`integration/manifests/policies/` reference production directory bases.
Policy files without an existing directory base are imported by the trusted
adapter into a generated local staging base with an exact source hash map;
that staging bootstrap installs policies, not a fabricated candidate commit.
Flux owns a canary/selected workload path actually present at C. Never claim
the imperatively bootstrapped components were reconciled from Git.
App directory overlay deletes unwanted resources explicitly; require its
rendered object list and each test patch digest in evidence. No editing or
committing production paths, generated commits, Git write token, or image
automation to publish test data. Reject unexpected nested Flux sources,
decryption refs, generators, remote bases, plugins, hooks, and resource kinds.

| Source alternative | Assessment |
|---|---|
| Candidate-pinned public HTTPS | Selected: no source service/image/token; PR heads accessible publicly; source availability still external |
| Local read-only smart-HTTP Git mirror | Useful offline/unpublished extension; requires pinned serving image/adapter, routing and upload-pack-only enforcement; not needed for public PR scope |
| OCI artifact by immutable digest | Can bind bundle hash to C, but export/push introduces publication/credential/registry lifecycle; bundled artifact revision differs from Git SHA; deferred |
| Test-only GitRepository override | Required mechanism with any option; override URL/ref/path only in test root, never existing cluster files |

Only HTTP/S or SSH addresses are documented for GitRepository; do not assume
a raw `git://` daemon or a dumb-file HTTP server is supported. All external
Kustomize/Helm dependencies must be digest/checksum bound or recorded as an
unresolved reproducibility gap; a commit SHA alone cannot pin remote bases.

GitOps assertion sequence:

1. Resolve C and candidate tree; ensure clean checkout and rendered root
   allowlist. Bootstrap only the required controllers/CNI/admission.
2. Apply the test GitRepository and Kustomization using the isolated context.
3. Require source Ready, observedGeneration current, nonempty artifact digest,
   and normalized artifact revision SHA exactly C. An old Ready flag fails.
4. Require Kustomization Ready, current observedGeneration, lastAppliedRevision
   SHA C and expected inventory; verify Deployment/Pod readiness and app result.
5. Patch a benign annotation on the **Deployment object**, already declared in
   Git; do not change pod-template/image/replicas. Confirm drift really exists.
6. With no forced reconcile in this case, poll for annotation restoration by
   periodic reconciliation within 120s at test interval 30s. No sleep-only PASS.
7. Require restored field, Ready/current revision C and unchanged app readiness.
   A separate forced-reconcile case, if added later, must say it is forced.

## Isolation and bootstrap contract

Future run identity is a safe numeric run-id/attempt plus lane and random nonce:
`aegis-ci-<run>-<attempt>-<nonce>`. Validate name length/characters and reject
`aegis-dev`, `home-k3s`, empty names, and preexisting owned-name collisions.
Use one node, loopback API listener, no host 80/443, no personal directory or
Docker-socket mounts in Pods, and one explicit temporary kubeconfig (0600).

Every Kubernetes command, including cleanup diagnostics, must receive explicit
`--kubeconfig` and `--context`; Helm gets its corresponding explicit flags.
The wrapper must reject caller-supplied connection overrides (server, user,
token, certificates, alternate kubeconfig/context), not merely prepend flags
that later arguments can override. Only fixed, validated operation arguments
are accepted from the trusted harness.
Flux CLI commands get both flags if supported by the pinned binary, otherwise
use the guarded Kubernetes API path; no inherited current-context defaults.
Never run `kubectl config use-context` against the default file. Strip inherited
KUBECONFIG/cloud/SSH/git helper variables; give the harness an empty temporary
HOME and no kubeconfig exec/auth-provider plugins. Validate context, expected
API endpoint/CA fingerprint, Docker node ownership and kube-system Namespace UID
after creation and before mutations. A name match alone is insufficient.

Dedicated namespaces include flux-system, kyverno, aegis-api, observability
(only synthetic allowed client), and m2-denied. Real-looking namespaces inside
a unique cluster preserve selectors without touching actual environments.
Use per-run ServiceAccounts with automount disabled on fixtures; Kubernetes
bootstrap/webhook certificates are ephemeral. No reusable identities/secrets
are imported. A future SOPS test would generate a new key and synthetic input
only, but is not required or enabled in this initial design.

## CI execution trust and failure handling

Initial rollout: manually reviewed `workflow_dispatch` on a trusted default-
branch harness with validated candidate SHA/repository inputs; no environment
secrets or write token. Review candidate manifests before running. Later
`pull_request` on isolated GitHub-hosted public Linux VMs can be considered
after meta-tests. Never execute untrusted candidate code via
`pull_request_target`, a privileged workflow_run, or a personal/self-hosted
runner. Approval of a run does not make its candidate code harmless.

Docker and privileged kind nodes grant substantial runner-host authority.
Explicit kubeconfig flags prevent accidents, not malicious code escaping a
container or fabricating evidence on that host. Use a trusted harness checkout
at reviewed SHA H separate from read-only candidate C; execute harness code,
not candidate bootstrap scripts. Disable Kustomize exec plugins; reject extra
host mounts and Helm hooks/custom jobs unless reviewed. Runtime evidence is
not an attestation against arbitrary hostile code with host access.

Future workflow: contents:read only, checkout persistence false, full action
SHAs, published SHA-256 downloads, no id-token/packages/pages writes, no secrets
context imports, per-run unique outputs, no trusted-main cache writes from
candidate work. Record runner image version; ubuntu-24.04 pins OS family but
is not an immutable VM. Pin runtime/chart images and chart archive checksums
in a test dependency ledger without changing platform versions. No workflow
change is made in M2.0. [GitHub security guidance](https://docs.github.com/en/actions/reference/security/secure-use)
supports treating untrusted contexts and self-hosted execution as hazards.

Use a 35-minute job ceiling with a 25-minute workload deadline, 2-minute
sanitized diagnostics, 3-minute teardown, 2-minute validation/upload, and
3-minute slack. Each command/poll has its own timeout. Limit candidate runs
to one at a time initially; do not auto-cancel a run after allocation just to
save queue time. All retries are bounded and recorded; no automatic rerun
that hides a failed assertion.

Install traps before allocation and record ownership immediately. Run an
independent `always()` cleanup step even if the test process fails. Delete
only the exact owned cluster, fixture Pods/resources, temporary files and any
owned auxiliary containers; no global prune, no deleting the shared kind
network when unrelated nodes remain. Verify owned node containers gone and
API listener closed. Cleanup failure is non-success even if assertions passed.

**There is no honest unconditional in-process teardown guarantee** after
SIGKILL, runner loss or forced cancellation. Reserve time and attempt cleanup;
if confirmation is missing, cleanup is UNVERIFIED and the run cannot qualify.
Hosted ephemeral VM disposal bounds persistent leakage externally, not proof
that the harness deleted its cluster. Untrusted local runs are unsupported;
reviewed local runs require an owner-controlled watchdog/disposable host and
explicit owned-resource recovery after hard failure. See the
[evidence contract](m2-evidence-contract.md#cleanup-and-finalization).

## Implementation sequence and proposed files

This table began as the M2.0 plan. M2.5–M2.8 rows now point to the implemented
profiles and acceptance reports; failed budget gates still stop execution.

| Milestone | Work and exit criteria | Proposed files introduced/modified |
|---|---|---|
| M2.1 | Offline harness contract, SHA/input guards, dependency inventory; pin unresolved tools/images/chart checksums and review rendered composition | `integration/README.md`, `integration/dependencies.json`, `integration/kind/cluster.yaml`, `integration/cilium/values.yaml`, `integration/kyverno/values.yaml`, `scripts/integration/common.sh`; extend `scripts/tests/` and `scripts/verify-repo.sh` only for offline checks |
| M2.2 | Isolated lifecycle/resource sampling, fail-before-create guards, teardown/ownership negative controls | `scripts/integration/run.sh`, `scripts/integration/cleanup.sh`, `scripts/integration/resources.sh`; qualify one empty cluster only after authorization |
| M2.3 | Cilium install/readiness and bounded app/probe baseline within budgets | `scripts/integration/bootstrap.sh`, `integration/manifests/workload/kustomization.yaml`, `integration/manifests/probes.yaml` |
| M2.4 | Candidate-bound Flux source/application and automatic annotation drift correction | `integration/manifests/flux/`, `scripts/integration/test-flux.sh` |
| M2.5 | Qualified in an owned disposable cluster: Kyverno 11/11 admission and 9/9 signature cases, Flux/API regression, valid evidence and verified cleanup | `integration/harness/m25.py`, `security/policies/`, `integration/locks/receipts/m25/`, `docs/audits/m2-5-acceptance-report.md` |
| M2.6 | Qualified in an owned disposable cluster: NET-01–NET-06 6/6, Cilium endpoint and Hubble denial attribution, Kyverno and Flux/API regression, verified cleanup | `apps/aegis-api/networkpolicy.yaml`, `integration/harness/m26.py`, `docs/audits/m2-6-acceptance-report.md` |
| M2.7 | Retained M2.2–M2.6 evidence replayed offline; copied-record faults rejected; bounded allowlisted archive verified; no new cluster | Existing `integration/contracts/` and `integration/harness/`, `integration/harness/evidence.py`, `integration/tests/test_evidence.py`, `docs/audits/m2-7-acceptance-report.md` |
| M2.8 | Reviewed `workflow_dispatch` on standard `ubuntu-24.04`; exact reviewed-main candidate, integrated ADM/SIG/NET/Flux/API runs, bounded sanitized artifacts and independent cleanup; all nine M1 static jobs retained | `.github/workflows/runtime-integration.yml`, existing harness/evidence integration, `README.md`, `docs/audits/m2-runtime-qualification.md` |

The evidence field contract and basic records are prerequisites from M2.1;
M2.7 hardens them, rather than postponing all evidence until after experiments.
M2.1 may prepare offline files; it does not authorize immediate full cluster
execution or resolve unknown dependency pins by choosing latest.

Explicitly deferred: HA/multi-node production, cloud/Terraform/AWS, Vault,
service mesh, identity infrastructure, credential rotation, branch settings,
automatic rollback, home disaster-recovery automation, repeated latency
benchmarking, Gateway/PKI/OIDC, and image-writing promotion tests.
