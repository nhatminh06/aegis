# M2.2 lifecycle acceptance

Decision: **M2.2 runtime lifecycle qualified** on 2026-12-02. This report
supersedes the status in earlier, time-specific blocked and handoff reports.

The source candidate for the two direct recovery experiments had SHA-256 fingerprint
`847524c8fea8ad77b0455975a007ada19a80b56da742918ec2313677ff5481b3`
and baseline commit `78ef7e032d9dd218cddf226bb9ce52919969b231`.
This report and the README status update were added after runtime qualification;
they do not change the lifecycle harness. The publication commit has a distinct
repository fingerprint.

| Gate | Result | Evidence basis |
|---|---|---|
| Nominal lifecycle | PASS | Retrospective validation of retained native observations from an earlier source candidate, source hashes, archive, and receipt; no experiment rerun |
| Readiness failure | PASS | Direct native controlled failure, expected recovery, final evidence, owned teardown and absence |
| Controlled interruption | PASS | Direct native signal experiment, expected recovery, final evidence, owned teardown and absence |
| Repeated cleanup | PASS | Ownership-checked recovery remains complete on repeat |
| Static verifier | PASS | Qualified source candidate |
| Integration tests | 207 passed | Qualified source candidate |
| Correctness tests | 5 passed | Qualified source candidate |
| Kyverno expectations | 20/20 | Qualified source candidate |

The nominal execution used an earlier candidate fingerprint; its retained
observations were retrospectively validated under the final evidence contract.
The two control run envelopes correctly record `FAIL` for their injected
workload failure; their `expected_recovery_verified` fields are true. A workload
failure was the expected stimulus, not a failed recovery gate. Their cleanup
states are `CLEANED`, with independent owned-resource absence checks. The
nominal source records and both earlier failed attempts remain preserved in
private local metadata. The private journals, configurations, archives, machine
paths, and detailed observations are intentionally excluded from Git.

This milestone qualifies the local disposable Kubernetes lifecycle and its
evidence handling. Cilium, application behavior, GitOps, hosted runtime CI, and
live Flux reconciliation remain unverified here.
