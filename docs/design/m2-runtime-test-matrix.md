# M2 planned runtime test matrix

Status: original M2.0 assertion design, not a current run record. Retained local
M2.2–M2.6 outcomes are summarized in the
[M2.7 acceptance report](../audits/m2-7-acceptance-report.md). Hosted M2.8
results are in the [runtime qualification report](../audits/m2-runtime-qualification.md).
[Architecture](m2-integration-ci-design.md)
defines the reduced topology; [evidence](m2-evidence-contract.md) defines qualification.

## Common oracle

For every case, record input fixture digest, exact source revision, API operation,
observed resource generation/UID, expected condition, actual condition, bounded
duration and sanitized response. An exit status alone is never the oracle.
Require API reachability, controller/webhook readiness and a matching legitimate
positive control before treating a denial as enforcement. Timeouts, RBAC errors,
invalid manifests, DNS/TLS errors, absent CRDs and registry failures cannot count
as policy denials. Where an API response lacks machine-readable policy detail,
retain bounded sanitized stderr and require the named policy/rule plus specific
failure category, with a contemporaneous allowed control.

The original 20 static fixtures remain mandatory and unchanged. They do not model
all admission routing, old/new comparisons or resource operations documented in
[ADR 0008](../decisions/0008-kyverno-image-tag-parsed-matching.md). Do not schedule
privileged/unsigned test images: prohibited CREATE cases use server dry run;
actual updates use only benign immutable images in this disposable cluster.

## Lifecycle, revision and workload assertions

| ID | Stimulus / expected assertion | Required evidence / deadline |
|---|---|---|
| ENV-01 | Refuse existing/protected cluster name, default kubeconfig, missing explicit context, wrong API/UID, or dirty candidate before allocation | Guard rejection and zero created resources; offline guards before M2.2 |
| ENV-02 | Create one uniquely owned node; CNI, DNS, API ready | Ownership ledger, node/namespace UIDs, Cilium and CoreDNS readiness; startup <=12 min |
| FLUX-01 | Fetch C from anonymous public head-repo HTTPS | Source current observedGeneration, Ready, nonempty artifact digest and revision SHA C; <=180s after source creation |
| FLUX-02 | Reconcile candidate integration workload path | Kustomization Ready/current observedGeneration, lastAppliedRevision C, correct inventory, Deployment available, /readyz and /api/v1/info success; <=180s after source ready |
| FLUX-03 | Change Git-owned Deployment metadata annotation to a sentinel; observe it then wait for normal periodic reconcile | Recorded mutation and visible drift, restored desired annotation and current revision C within 120s; no forced reconcile in measured case |
| APP-01 | Run known-good app with existing Deployment/Service settings | Ready pod, expected spec image index digest, version/commit info and deterministic work response; no latency benchmark |
| CLEAN-01 | Success/failure/timeout/cancellation cleanup | Exact ownership-checked deletion; node absence, API port closed, temporary identities removed; <=180s; missing confirmation is UNVERIFIED |

For APP-01, a runtime imageID can be the platform-child digest while Git pins the
multi-architecture index. Map the index to its selected child using verified OCI
metadata; do not declare mismatch merely because those strings differ. Record
the spec index, resolved platform/child and observed imageID separately.

## Kyverno boundaries at the baseline

Privileged-container policy matches Pods with three system namespace exclusions:
kube-system, kube-public and kube-node-lease. Its pattern checks regular, init and
ephemeral containers. The latest-tag policy shares those exclusions, evaluates
CREATE/UPDATE, uses parsed image fields and `allowExistingViolations: false`.
Specific tags are accepted even though tags can move; that is not mandatory
digest enforcement. Both policies leave DELETE routing to be qualified.

Signature policy: namespace aegis-api AND label app=aegis-api; images matching
`ghcr.io/nhatminh06/aegis-api*`; required signature, verifyDigest true,
mutateDigest false; GitHub OIDC issuer; anchored release.yml numeric-semver-tag
subject; one attestor and Rekor URL. Namespace/label/image exclusions are
**expected coverage boundaries**, not universal security. Candidate policy
changes are tested as candidate behavior; do not rewrite the production rules
to make cases green. Review any intended changed expectations separately.

## Admission cases

All fixtures are namespaced, benign and uniquely named; begin with a valid
nonprivileged Pod without the signature-policy workload label unless explicitly
testing it. Fix image references other than the dimension under test.

| ID | Operation / variation | Expected observation | External signature access |
|---|---|---|---|
| ADM-01 | CREATE valid nonprivileged immutable generic image | Allowed by actual webhook path; real Pod also becomes Ready | No; normal image pull still needed |
| ADM-02 | CREATE privileged regular container | Denied by disallow-privileged-containers/privileged-containers | No |
| ADM-03 | CREATE privileged init container | Same named-rule denial | No |
| ADM-04 | UPDATE real benign Pod ephemeralcontainers with privileged fixture | Named-rule denial; rejected container absent from persisted spec | No |
| ADM-05 | CREATE explicit :latest | Denied by disallow-latest-tag/require-pinned-image | No |
| ADM-06 | CREATE no tag/digest; repeat registry:port/name form | Named-rule denial, not registry-port-as-tag false acceptance | No |
| ADM-07 | CREATE valid tag and valid digest-only reference | Both allowed; do not claim tag immutability | No |
| ADM-08 | CREATE init container :latest or implicit latest | Named-rule denial for each | No |
| ADM-09 | UPDATE ephemeralcontainers :latest/implicit latest on compliant real Pod; then bounded benign pinned ephemeral container | Prohibited variants denied, pinned variant persisted/starts; real subresource behavior, not a static-only result | No |
| ADM-10 | UPDATE ordinary field/image on a compliant real fixture, then DELETE it | Legitimate update and deletion work; guard against deny-rule UPDATE bypass and DELETE-blocking regressions | No |
| ADM-11 | Server dry-run system-namespace variants | Explicit exclusions observed; never actually run privileged fixtures in system namespaces | No |
| SIG-01 | CREATE aegis-api/app=aegis-api with current known-good v0.1.5 index | Allowed by real configured signer policy, then app becomes Ready | GHCR and Sigstore trust material/Rekor as required |
| SIG-02 | Same match, independently verified existing image with no acceptable signature | Specific no-signature denial; unreachable registry is BLOCKED, not denial PASS | Yes |
| SIG-03 | Same match, image with signature only from unrelated workflow identity | Specific signer/subject mismatch denial; prove real wrong signer exists before test | Yes |
| SIG-04 | Historical unsigned child of signed index | Exact referenced-child signature-binding denial, only after fixture revalidation | Yes |
| SIG-05 | Wrong namespace with app=aegis-api; same namespace missing/changed app label | Out-of-scope admitted dry run, given other policies satisfied; explicitly report boundary | No signature expected; registry pull not attempted |
| SIG-06 | Matching Pod but benign image from another reference | Out-of-pattern admitted dry run; not universal signature enforcement | No signature expected |
| SIG-07 | Existing immutable public sibling image whose name begins aegis-api, if one exists | Pattern is broader than exact repo name; verify match with suitable real fixture, otherwise BLOCKED; no invented registry object | Yes if matched |
| SIG-08 | Authenticated signature checks for containers/init/ephemeral on real API operation where supported | Discover webhook resources/autogen; classify each container type/operation independently, no inference from latest-tag policy | Yes |
| SIG-09 | CREATE/UPDATE Deployment and its generated Pod | Inspect autogen rules and actual admission routes; named policy acceptance/denial, actual Pod success for valid case | Yes |

SIG-08 and SIG-09 must not promise denial merely from a Pod match in YAML.
Capture installed webhook operation/resource selectors and generated rules.
If a case reveals a real gap, record FAIL/coverage gap; do not silently exclude
it, broaden policy scope, or call it qualified. Expected namespace/label/image
exclusions in SIG-05/06 are distinct from an unexpected admission bypass.

## Signing fixture integrity and external outages

Baseline real signed index:
`sha256:71404813fa3521ebbb1ff25ae2e8ab67613ab40f6939612c9af775db3c044e77`.
The historical script instead hard-codes v0.1.2
`sha256:7e025135b6bbcfd8f895808472539674966a46f8c044424b6664e57297845b0f`.
Neither current signature availability nor compatibility was revalidated in M2.0.

Historical v0.1.0 `sha256:63571b7666b670a56e622f446c0a704f47f724c0ad53ea4f137537b948002c00`
is labeled unsigned in the script, but the lab README says a wrong-signer
signature remains attached. It cannot deterministically prove both absence of
signatures and wrong-signer rejection. A former platform-child candidate is
`sha256:239a0065e1694b98ed4c8b96964ffd26057da412c5b0cda1d15003f19a1ec4ce`;
its current metadata also needs inspection before use.

M2.5 must create a fixture ledger recording immutable content digest, architecture,
registry manifest existence, signature/bundle hashes, issuer/subject, attestation
format, retrieval time and expected denial category. Content immutability does
not make registry-attached signature sets immutable. If no truly unsigned public
fixture remains, SIG-02 is BLOCKED; never invent a digest and count HTTP 404 as
signature denial. Do not mutate the public registry to manufacture a case.

Compare two modes:

| Mode | Benefit | Limit / decision |
|---|---|---|
| Existing public immutable content with recorded real release/wrong-signer metadata | Exercises unchanged real keyless policy, no signing credentials or writes | Selected required lane; GHCR/Sigstore availability, metadata mutation and format compatibility are prerequisites |
| Ephemeral local key pairs and local test registry, derivative test policy | Repeatable key/digest rejection, no personal credentials | Supplemental only; does not verify real GitHub release identity, needs extra image/adapter/budget; deferred unless fixtures prove inadequate |
| Generate a new GitHub OIDC identity/sign/push in CI | Real keyless path | Would need OIDC/publication authority and change workflow privilege model; not selected |

Classify dependency checks: valid app/signer fails due network/HTTP/TLS/429 =>
BLOCKED, record bounded retry; invalid signature under healthy dependencies =>
assert specific denial; unexpected allow => FAIL. Certificate validity at current
wall clock is not the only keyless validity check: preserved signing-time bundle
and trust-root behavior matter. Do not infer failure solely from old short-lived
certificate dates. No cryptographic verification was performed during M2.0.

## Cilium network experiment

Use actual aegis-api backend/Service, unmodified production ingress policy,
and synthetic clients. Allowed client is in observability with
`app.kubernetes.io/name: prometheus`; denied client is in m2-denied. A second
denied variant has the right pod label but wrong namespace, and another uses
the allowed namespace with the wrong label. No actual Prometheus is deployed.

| ID | Sequence | Mandatory oracle |
|---|---|---|
| NET-01 | Before applying ingress policy, probe backend from both clients | Each Ready, DNS resolves, EndpointSlice backend correct, HTTP 200 and valid app body on ClusterIP:80 and PodIP:8080; 3/3 bounded requests each |
| NET-02 | Apply exact candidate networkpolicy.yaml and wait for Cilium realization | Policy hash, generation, backend Cilium identity/endpoint and ingress enforcement state; no unrelated additive allow policy |
| NET-03 | Allowed probe after policy | 3/3 valid responses on both routes, proving live backend/network |
| NET-04 | Denied client/label/namespace variants | Request genuinely executes inside a Ready client; DNS already proven; timeout without HTTP success in 3 probes per route, while paired permitted probes remain 3/3 good |
| NET-05 | Remove policy in disposable experiment, wait for realization, repeat denied path | Connectivity restored, then restore exact candidate policy and reassert NET-03/04; change is recorded and does not affect existing clusters |
| NET-06 | Missing client/backend/DNS/command and unrelated refusal controls | Non-success prerequisite/result; never counted as NET-04 PASS |

Use per-command connect timeout 2s, total 5s and bounded realization polling
<=60s. Connection refusal, kubectl exec failure, curl not installed, DNS errors,
missing endpoint and Pending/ImagePullBackOff are infrastructure/test failures,
not isolation proof. Match backend identity and tuple (client, backend IP, port,
protocol, time) in available Cilium observations. Capture sanitized realized
policy/endpoint state and node-local drop/verdict samples or counter deltas;
do not accept policy YAML alone. If observation cannot identify the expected
flow, transport assertions may pass but the required evidence case is BLOCKED.

Hubble Relay/UI and Prometheus are **not required**. Node-local Cilium/Hubble
CLI or monitor output from the pinned agent is sufficient once qualified;
Relay is an optional diagnostic extension with its own budget. Lack of a
general relay must not be confused with lack of network evidence. This tests
L3/L4 ingress in single-node kind, not Gateway reserved:ingress, L7, egress,
network security against node-root, or real Authentik flows.

## Failure-injection meta-tests (future implementation only)

Each injected child execution must return deterministic **non-success** and
record its reason. A parent meta-test can PASS only when that expected failure
was observed and artifact assertions agree; it must not hide a real qualification
failure or mark the injected runtime behavior healthy.

| ID | Controlled fault | Required child outcome |
|---|---|---|
| NEG-01 | Expected C differs from observed source revision | FAIL, revision mismatch; never accept Ready alone |
| NEG-02 | Unfetchable pinned commit / source unavailable | BLOCKED, source prerequisite; no fallback to main |
| NEG-03 | Invalid integration Kustomization or suspended reconciler | FAIL, reconciliation assertion/timeout; no workload-ready substitution |
| NEG-04 | Policy absent or not Ready | FAIL, policy installation prerequisite; do not run a fake deny PASS |
| NEG-05 | Prohibited workload admitted | FAIL, unexpected admission; dry run only |
| NEG-06 | Legitimate workload denied | FAIL under healthy dependencies; BLOCKED if registry outage established |
| NEG-07 | Deliberately permissive additive network policy | FAIL, denied client connects; report actual union behavior |
| NEG-08 | Backend never ready or client command missing | FAIL, readiness/probe prerequisite; not isolation PASS |
| NEG-09 | Omit/truncate/hash-corrupt one required evidence file | FAIL final validation; safe copied artifacts only |
| NEG-10 | Exceed an assertion deadline | FAIL timeout; cleanup still attempted with reserved budget |
| NEG-11 | Teardown adapter reports success while an owned test resource remains | FAIL cleanup verification; no global cleanup |
| NEG-12 | Cancel during provisioning / hard kill | Non-success workflow; cleanup PASS only with proof, otherwise UNVERIFIED; hosted disposal separate |
| NEG-13 | Published status says PASS but required case is absent/NOT_RUN | FAIL evidence aggregation |
| NEG-14 | Available memory/disk below preflight floor | BLOCKED before creation, zero allocated resources |
| NEG-15 | Kubeconfig/context/UID points outside the owned cluster | FAIL before mutation; no diagnostic fallback into that cluster |
| NEG-16 | Sanitizer detects token/kubeconfig/private-path payload | FAIL upload gate; quarantine only, never print/upload raw value |

NEG-12 cannot create an unconditional cleanup guarantee; deliberately destructive
hard-kill qualification belongs on an ephemeral hosted runner/disposable host,
not the operator's personal Docker host. All policy and network faults are
confined to the one named disposable cluster. At M2.0, every runtime row was
NOT_RUN; the later hosted outcomes are recorded in the
[M2.8 acceptance report](../audits/m2-runtime-qualification.md).
