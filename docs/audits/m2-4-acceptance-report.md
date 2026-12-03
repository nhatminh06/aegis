# M2.4 Flux GitOps acceptance

Decision: **M2_4_PASS**. Qualified locally on 2026-12-03.

A separate clean-cluster formal run completed all scenarios and validated its
retained evidence. It used the successful development workflow, not development
observations as qualification evidence.

## Results

| Scenario | Exact fetched and applied Git commit | Reconciliation latency | Application result |
| --- | --- | --- | --- |
| Deployment | `4c14b996208ab77956efc764d864d91c3115ef6d` | 4033 ms | DNS, service HTTP, direct pod HTTP, readiness, version and work passed |
| Update | `b5f55cc746f8b3e22fcf1547b1f7296bb3224ecd` | 52661 ms | DNS, service HTTP, direct pod HTTP, readiness, version and work passed |
| Rollback | `c058266566f794800fa1155de4b7eacc58f36c7f` | 56343 ms | DNS, service HTTP, direct pod HTTP, readiness, version and work passed |

Both source-controller 1.9.5 and kustomize-controller 1.9.5 became ready with
matching digest-pinned Linux/amd64 images. Aegis API was deployed by Flux from
an isolated read-only Git source; no imperative application apply occurred.
The controlled update changed the Service port from 80 to 8081. Rollback used a
new commit restoring the original desired tree and port 80.

Actual annotation divergence was observed and corrected by automatic
reconciliation in **2817 ms**. No manual reconciliation was
triggered. Rollback recovery, including subsequent readiness and connectivity
checks, took **68691 ms**. Reconciliation latency includes
Git polling and ConfigMap source-volume propagation, so it is not a controller-only
benchmark. These are one-run measurements, not performance guarantees.

Sampled incremental peaks were **1,292,341,248 bytes memory** and
**1,147,252,736 bytes disk**. Sampling uses native host availability and filesystem
free-space deltas; peaks are not guaranteed maxima or exclusive allocation.
Fresh admission, runtime resource limits, explicit contexts, ownership checks,
bounded execution and cleanup controls were inherited from the qualified lifecycle.

Cleanup passed, repeated independent recovery passed, and independent exact-name
Docker node/network queries returned no resources. The API listener was closed,
owned volumes were absent and scratch was removed. No operational cluster,
unrelated Docker resource, historical ledger or evidence was modified.

## Identity and retained evidence

- Baseline main: `24d158f3c9ea5a15935afed946e3c930019799e4`;
  tree `69f07c906293e2bfc288d5df0855ab8c7024a1d5`.
- Formal run: `82dbb6346b9edf21f85aa0e297786e0f`.
- Frozen pre-publication candidate SHA-256: `65d16e019d31b60371c2fc8fec7c1a2d271458eee547b46861bbce4776d16539`.
- Frozen harness SHA-256: `77b9fe573d9f33bb2063e1c5bfec980760b51b51dfb098d4c9342deb0417cd65`.
- Formal lock SHA-256: `90cf71cf40775fed361baa1440421054011a6036410dc5122db9f357b9b542c0`.
- Formal archive SHA-256: `7003dee67821dcf343485d07b22205b8c7f6c561a75fd4f16f9e2f2a8ef79784`.
- Canonical static log SHA-256: `77ff8b052a7da02307261d869509da0d4dcf5033c561014e1dfc81cf76f23151`.

Private evidence stays under shared Git metadata at
`m2-4-formal/82dbb6346b9edf21f85aa0e297786e0f/`, including the run record,
source/commit/tree receipts, responses, command records, resource samples,
cleanup observations and bounded archive. The local candidate was frozen before
publication; README, this report and an exact scanner false-positive receipt
are updated after qualification. The
implementation, dependency pins and harness match the qualified snapshot.

## Transport diagnosis and development

The original run `5128b2798dd0d29b5345f9cbc4af5339` failed before qualification.
Kernel logs established the exact cause: UFW dropped TCP SYN packets from
`172.23.0.2` to the host Git listener `172.23.0.1:42571`. No firewall rule or fetch
timeout was relaxed. Its ledger and evidence remain preserved.

The separately authorized additional development run
`3817dcfe3812a71ec2543fbb14971ce9` passed all scenarios and verified cleanup.
Actual pre-cluster HTTP clone probes caught the pinned image's missing HTTP
applet. The corrected transport uses its existing Perl runtime for an
upload-pack-only HTTP endpoint. In-cluster probes verified Kubernetes DNS,
routing, anonymous HTTP Git and the exact initial revision before Flux fetched.
The repository is projected read-only, with Git reading the real atomic ConfigMap
snapshot because Git rejects a symlink-projected HEAD. Ordinary defects were
corrected within the same owned cluster; failed development attempts remain in
separate retained history.

The test URL is
`http://git-fixture.flux-system.svc.cluster.local:8080/repo.git`.
It needs no authentication and uses no TLS: only public test data is served inside
the isolated cluster, with no host ingress, service-account token, write endpoint,
SSH service or Git credential. The harness writes only its private local test source.

## Verification and scope

The complete canonical static verifier passed, including 222 integration tests,
repository correctness, policy fixtures, manifest schemas, secret scanning,
Trivy, Renovate and workflow checks. Independent frozen-candidate review passed.
Initial static findings were corrected before formal qualification: controller
resources are explicitly enumerated, untouched upstream provenance is excluded
from deployment scanning, and the required namespace-scoped test Service-write
permission has one rule-and-file-specific documented Trivy exception.

Only source-controller and kustomize-controller are installed from the retained
[Flux 2.9.5 release](https://github.com/fluxcd/flux2/releases/tag/v2.9.5).
The test namespace permissions cannot manage cluster resources or operational
namespaces. Cilium 1.20.5, existing Aegis API and synthetic-client behavior are
preserved. No Helm controller, Git-writing automation, operational deployment or
M2.5 work is introduced. Hosted Gitleaks initially flagged the public SHA-256 for the reconciler
ServiceAccount inventory entry; its multiline match extracts the adjacent
application Namespace manifest digest in the committed composition inventory. Its bytes were
verified against the manifest. The original commit-specific exception stopped
matching after squash merge. `.gitleaks.toml` extends all default rules and exempts
only `generic-api-key` findings where both the exact inventory path and exact
public digest match. This remains stable across squash merges and does not exempt
other values or paths. The canonical Gitleaks stage passed with no runtime
implementation change.

Hosted CI and mergeability are checked on the published
PR head; the branch is not automatically merged.
