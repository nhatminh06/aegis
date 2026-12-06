# Aegis: five-to-ten-minute evidence demo

This walkthrough uses public GitHub pages, the repository and retained sanitized evidence. It needs **no Kubernetes access, credentials or new cluster**. Open the [current architecture diagram](architecture/README.md), [hosted qualification report](audits/m2-runtime-qualification.md), [run 1](https://github.com/nhatminh06/aegis/actions/runs/47626798378) and [run 2](https://github.com/nhatminh06/aegis/actions/runs/47627770945) in separate tabs.

| Time | Show | Explain and verify |
| --- | --- | --- |
| 0–1 min | [README overview](../README.md) and [architecture](architecture/README.md) | Aegis tests GitOps and security controls across disposable `dev-kind`, persistent `home-k3s`, and a smaller hosted integration cluster. These are separate scopes. |
| 1–2 min | Both successful hosted workflow pages | The reviewed workflow used exact candidate and harness commit `2073543a05cd7cfa13783586f624837bf463feac`. Both jobs completed; the second is a fresh run on the same executable inputs. |
| 2–4 min | [Qualification table](audits/m2-runtime-qualification.md) | Point to ADM 11/11, SIG 9/9 and NET 6/6 in **each** run. ADM/SIG cover signed, unsigned and wrong-signer images plus privileged and tag policies. A named policy and reason were required; generic API or network failure was never a denial. |
| 4–5 min | [Network controls](audits/m2-runtime-qualification.md) and [M2.6 report](audits/m2-6-acceptance-report.md) | Show authorized traffic, denied label/namespace combinations, Cilium endpoint realization and fresh Hubble `POLICY_DENIED` tuples. Policy removal restored connectivity; reapplication restored isolation. |
| 5–6 min | [Flux/API result](audits/m2-runtime-qualification.md) | Three generated Git revisions drove deployment, port update and rollback. Annotation drift corrected automatically in 8.7s and 9.9s. Rollback recovery took 64.3s and 82.9s. The revisions belong to an isolated read-only in-cluster fixture derived from the candidate, not public Git history. |
| 6–7 min | [Evidence and cleanup](audits/m2-runtime-qualification.md) | 4,593 and 4,663 receipts were validated. Both jobs exported allowlisted archives, uploaded them, then the archives were downloaded, safely extracted and independently revalidated. Owned nodes, networks, volumes, API listeners and scratch were absent after cleanup. |
| 7–8 min | [Signed-but-bad release](runbooks/aegis-api-bad-release.md) and [identity recovery](runbooks/home-k3s-authentik.md) | Signing confirms provenance, not performance. Git rebuilds desired infrastructure, not lost database rows; the historical identity recovery needed an encrypted backup. These are separate earlier lab experiments. |
| 8–10 min | [Decisions](decisions/) and [limits](../README.md#limitations) | Discuss why home-k3s uses nginx after a Cilium Gateway datapath failure, why image promotion is manual there, and why two hosted runs are observations rather than production benchmarks. |

## Recheck the durable public evidence

The repository retains the exact [initial](evidence/m2-8/initial-sanitized.tar.gz) and [reproducibility](evidence/m2-8/reproducibility-sanitized.tar.gz) sanitized archives after independent review. Their SHA-256 hashes are `e0a07c33792bfe46d1496e234dab75287bdfd9606be30b1acb3ca7d64715ae52` and `ef2c0c9509bcd41ec27b8870e2d4243fe1898148ea0468f27e1dd764c149784e`. The original GitHub Actions artifacts have seven-day retention and may expire. Private raw hosted records were validated inside the jobs but were not durably retained.

An operator can run the repository's existing `integration.harness.evidence.verify_archive` against a downloaded archive; its extractor rejects unsafe paths, unexpected members and checksum mismatches. The [M2.8 report](audits/m2-runtime-qualification.md) records the corresponding GitHub artifact ZIP IDs, digests and measured results.

## Optional fresh reproducibility run

A new hosted runtime run is a new experiment. Only an authorized repository operator should manually dispatch [runtime-integration.yml](../.github/workflows/runtime-integration.yml) from reviewed `main`, supplying that exact full commit SHA as `candidate_sha`. The workflow requires a standard GitHub-hosted `ubuntu-24.04` runner with at least four available CPUs, 2 GiB measured available physical memory and 12 GiB free disk. It has a 35-minute ceiling, continuous resource monitoring, ownership-checked cleanup and sanitized-only upload. Do not use an operational cluster or personal credentials for this demo.
