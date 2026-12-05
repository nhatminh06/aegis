# M2.6 Cilium network isolation acceptance

Formal qualification: **PASS** in owned disposable cluster `3deee599f6214ad8b27937aa4dd27623` on 2026-12-05. This establishes the selected Aegis API ingress boundary in the integration profile, not operational cluster enforcement.

| Gate | Formal result |
| --- | --- |
| Network | NET-01–NET-06: **6/6 PASS**; baseline, allowed Prometheus-shaped client, denied clients, policy removal and reapplication, and negative controls |
| Cilium | Endpoint identity and realized ingress policy observed; fresh matching Hubble `POLICY_DENIED` drops attributed to each denied client |
| Kyverno | ADM-01–ADM-11 **11/11 PASS**; SIG-01–SIG-09 **9/9 PASS** |
| Flux/API | Exact Git revisions fetched and applied; deployment, Git update, drift correction and rollback; Service and Pod connectivity checked |
| Receipts | Full runtime command receipts validated; base, M2.5 and M2.6 results PASS |
| Cleanup | Owned node, network, volumes, scratch and API listener absent; independent check PASS |

Policy realization took **1,883 ms**. Connectivity after removing the policy returned in **8,225 ms**; isolation after reapplication returned in **47,577 ms**. Flux deployment, update and rollback reconciliations took **2,897 ms**, **62,149 ms** and **49,640 ms**. Automatic drift correction took **6,712 ms** without manual reconciliation; rollback readiness and connectivity took **62,518 ms**. These are observed run timings.

Five-second resource samples recorded incremental peaks of **1,917,968,384 bytes memory** and **1,222,868,992 bytes disk**. These are sampled deltas, not guaranteed maxima or exclusive allocations. The M2.5 monitored 2 GiB physical memory admission floor, 4 CPUs, 12 GiB free disk, emergency protections and immutable dependency verification remained in effect. The cluster completed within the 35-minute attempt limit.

The network policy selects `app=aegis-api` in namespace `aegis-api` and permits TCP 8080 ingress from pods with `app.kubernetes.io/name=prometheus` in namespace `observability`. The test uses a Prometheus-shaped probe, not a full Prometheus deployment. It tests Service and Pod IP paths, Cilium identities and fresh Hubble drops. It does not claim egress isolation, all namespaces or ports, or any Authentik/database policy.

Qualified executable candidate: commit `c2e790be78165d9532bd22a52d114dc623397258`, tree `f7bb976ea94fa8f47bcec92c5e089be349cd53c4`, fingerprint `9ee72cdce88ae0d4c0f03253dec71d8bd16141d5f60485356c7dee9c8fa8597d`. The pinned Kyverno 1.20.0/chart 3.10.0 and Helm 3.21.0 render, existing dependency locks and policy fixtures were unchanged. Canonical static verification passed **240 tests** and repository checks; log SHA-256 `4bba0d4c3843b7ae7257efab99739ca22d2ad3269403ca2656f0150fc65d6d33`. Independent review found no material blocker.

Private raw receipts, samples, Hubble flows and failed attempt records remain outside the published tree. This report contains only sanitized observations. The first formal attempt passed the network cases but failed while writing an over-2-MiB lifecycle receipt; it was cleaned and independently verified absent. The qualified retry retained exact receipt bytes under the existing 20-MiB compressed evidence limit.

After qualification, publication changed only this report, README and the existing milestone table. A Git path comparison against the qualified commit confirms all executable inputs, policies, fixtures and dependency locks remain byte-identical.
