# M2.5 Kyverno runtime acceptance

Formal qualification: **PASS** for the owned disposable integration profile. Formal run
`01940ce7a8b644d69d55fbeef4d83143` completed on 2026-12-05. This does not
claim enforcement in an operational cluster.

## Qualified result

| Gate | Formal result |
| --- | --- |
| Admission | ADM-01–ADM-11: **11/11 PASS** |
| Signature | SIG-01–SIG-09: **9/9 PASS** |
| Kyverno | Pinned 1.20.0, chart 3.10.0, locked Helm 3.21.0; controller, webhook and three migrated policies ready |
| Flux/API | Exact fetched and applied Git revisions; Service DNS and HTTP, direct Pod HTTP, readiness and expected responses passed at deployment, update and rollback |
| Receipts and evidence | Full runtime command receipts validated; base and M2.5 evidence both PASS |
| Cleanup | Owned node, network, volumes, API listener and scratch absent; independent Docker/host check passed |

The initial Git revision was `904158d0546c25f935a020c68a5844a488a44570`;
the update used `e655b5b7a2bd9a822fe97c6bdb3cd89e3d365d11` and the rollback
used `c460e082bfe6f6187c903b02fe67b4d3d00c1400`. The Service port changed
80 → 8081 → 80. Reconciliation took 2,946 ms, 71,012 ms and 49,642 ms for
those stages. Automatic drift correction took **6,754 ms**; rollback recovery
including readiness and connectivity took **61,192 ms**. A subsequent drift
check under the installed policies recovered in **5,502 ms**. No manual
reconciliation was used.

Sampled incremental peaks were **1,685,299,200 bytes memory** and
**1,220,317,184 bytes disk** at five-second intervals. These are observed
availability deltas, not guaranteed maxima or exclusive allocations. The
M2.5 resource contract requires 2 GiB measured physical memory at admission,
4 CPUs, 12 GiB free disk, and continuous emergency monitoring. Swap does not
count. Sustained memory below 2 GiB or incremental use above 8 GiB for 30
seconds, OOM, node pressure, missing monitoring and existing disk/time limits
remain stop conditions. Earlier milestone resource contracts are unchanged.

The tests cover privileged regular, init and ephemeral containers; explicit
and implicit latest tags; pinned positive controls; allowed update/deletion;
excluded system namespaces; signed, unsigned, wrong-signer and historical
image digests; namespace/label exclusions; init and ephemeral images; and
generated Deployment Pods. Prohibited privileged workloads were assessed by
server-side dry run and were never started. Denials required the named policy
and cause; DNS, registry, RBAC, API and timeout failures were excluded.
Coverage is limited to these policies, selectors, fixtures, pinned images and
the disposable cluster. It does not assert all Kubernetes admission paths or
future images are covered.

## Source and verification

- Frozen executable candidate: commit `63f69534bc4c08ee35d2d19f127bdf27a9b66007`;
  tree `db08f9d2d7fc943f3ee1c8a86e7348fe5847b2e9`;
  candidate SHA-256 `fc5dd0f7b26858e245d5bb502c1eb363b21f225255db3dbf15339c2b4b9582c9`.
- Harness SHA-256: `150a3ce5cd3910c51109f297a91b6a3bfe0b4af37c18f2fd3f31a312f05e3bab`.
  Dependency lock SHA-256: `909ef1fb49d61e195acfd4dfa9cd64f0bb642a36ca694c15c5fe368f40c5cb96`.
- Locked Helm 3.21.0 rendered 5,855,671 exact bytes with SHA-256
  `2ea3ad6fcb8a86eb34b74d1fe6403533fd51e26d28fc3a3655708b2bc5d4ccef`.
- Canonical static verification passed 238 integration tests, repository and
  manifest checks, security scanning and workflow checks. Static log SHA-256:
  `7030e9a7f3ee09d0db75a6e6541f6d2a34b6d7e46812786b8b8ac34abe80658e`.
  Independent correctness/security review found no material blocker.
- After qualification, publication changed this report, README, the milestone
  table, and trailing spaces in five static text transcripts under
  `integration/locks/receipts/m25/`: `kyverno-1200-draft-signed-control.txt`,
  `kyverno-1200-draft-unsigned-control.txt`,
  `kyverno-1200-migration-expectations.txt`,
  `migrated-policy-expectations.txt`, and
  `replacement-policy-expectations.txt`. The transcripts are neither runtime
  inputs nor digest-bound dependency receipts. A Git blob comparison against
  the frozen commit confirms every other file is unchanged, including all
  executable inputs and dependency locks.

Private raw evidence, including admission responses, resource samples, command
receipts and cleanup observations, is retained outside the published tree.
Only this sanitized summary is published. Earlier failed runs and independent cleanup records
remain separate and unchanged. Two additional clusters were used under the
five-cluster consolidated authorization; the first failed before policy
application and was independently cleaned, and the second passed.
