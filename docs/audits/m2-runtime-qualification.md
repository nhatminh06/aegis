# M2.8 GitHub-hosted runtime qualification

Decision: **M2.8 hosted runtime PASS**, subject to this documentation-only publication PR's exact-head checks and mergeability. Two independent standard GitHub-hosted `ubuntu-24.04` jobs passed the complete integrated scenario on the same frozen executable candidate. This qualifies the disposable integration profile, not an operational cluster.

Qualified candidate and trusted harness: commit `2073543a05cd7cfa13783586f624837bf463feac`, tree `0dbbea7bde4e7455ce54acc9098fc5307d8205ba`, candidate fingerprint `9fa00b86fe6d54f62981d7b2cfc5e275362ac608e8c03a8c2385ea0ca521cea1`, dependency-lock SHA-256 `909ef1fb49d61e195acfd4dfa9cd64f0bb642a36ca694c15c5fe368f40c5cb96`. The reviewed `workflow_dispatch` required its full `candidate_sha` to equal the immutable `main` workflow SHA and used separate clean harness and candidate checkouts. It had `contents: read` only, pinned actions, and no persistent checkout credentials.

| Observation | [Run 47626798378](https://github.com/nhatminh06/aegis/actions/runs/47626798378) | [Run 47627770945](https://github.com/nhatminh06/aegis/actions/runs/47627770945) |
| --- | ---: | ---: |
| GitHub workflow/job conclusion | success / success | success / success |
| Job duration | 10m28s | 11m40s |
| Run attempt / private run ID | 1 / `f1bff72d1b384eb6b751980c8d4307fb` | 1 / `331f9bd31de04b16b49f50a10b0990f7` |
| ADM / SIG / NET | 11/11, 9/9, 6/6 PASS | 11/11, 9/9, 6/6 PASS |
| Validated command receipts | 4,593 | 4,663 |
| Policy realization | 4,026 ms | 4,741 ms |
| Connectivity after policy removal | 8,582 ms | 9,609 ms |
| Isolation after policy reapplication | 49,308 ms | 49,199 ms |
| Automatic drift correction | 8,700 ms | 9,919 ms |
| Rollback recovery | 64,252 ms | 82,856 ms |
| Sampled incremental memory peak | 1,723,432,960 bytes | 1,708,675,072 bytes |
| Sampled incremental disk peak | 3,647,971,328 bytes | 3,651,133,440 bytes |
| Available memory / free disk at admission | 15,473,033,216 / 94,347,816,960 bytes | 15,761,711,104 / 90,908,319,744 bytes |
| Sanitized archive bytes / SHA-256 | 66,497 / `e0a07c33792bfe46d1496e234dab75287bdfd9606be30b1acb3ca7d64715ae52` | 68,437 / `ef2c0c9509bcd41ec27b8870e2d4243fe1898148ea0468f27e1dd764c149784e` |
| GitHub artifact ID / uploaded bytes | `15977829814` / 67,188 | `15978024335` / 69,128 |
| GitHub artifact digest | `sha256:3e6d26c2b20b3f16803a22cc531e8929c3db72424a46aed323c3fec20655b138` | `sha256:fe2db1d4dd9dc7d46f2a802b540cf8030cf92f80ed46c84b27491599505cdfbe` |

Both jobs ran on image version `20261129.29.1`, Docker 28.0.4, four logical CPUs and Linux/amd64. Run 1 reported kernel `7.0.0-1018-aws`; run 2 reported `7.0.0-1020-azure`. The runner label is not an immutable image. Resource values are five-second sampled observations, not guaranteed instantaneous maxima. The 2 GiB measured available-memory floor, 4 CPU/12 GiB disk admission gates, 8 GiB incremental-memory and 9 GiB disk emergency limits, OOM/node-pressure checks and 35-minute ceiling remained active.

The in-job validator required the complete lifecycle, Kyverno admission/signature, Cilium NET, Flux and Aegis API matrix, policy-denial attribution, exact Git revisions, Service/PodIP connectivity, negative controls, Git-driven update, automatic drift correction, rollback, and command receipts. The downloaded public archives were independently checked with the existing canonical safe extractor and `verify_archive`; both had the exact member inventory, canonical JSON, byte lengths and SHA-256 values. Each run had one expected nonzero initial missing-image inspection; all other projected commands succeeded. Owned node, network, volumes, API listener and scratch were absent after ownership-checked cleanup, and the separate absence step passed. Neither run reused historical local observations.

The Flux source is an isolated, anonymous, read-only in-cluster Git HTTP fixture populated from this candidate's pinned manifests. Only the local harness can write its bare repository. Its three generated revisions are separate from the public candidate commit and test controlled deployment, update and rollback; they do not represent production Git transport. Run 1 revisions were `93696763f87fa4b4b1217e989e2973550d8d1a5c`, `d1bb34e22420ac30956ccdfdfde0d11c46033d85`, `c7f2dd13d7934c0b739f65586699edb56c20b215`; run 2 used distinct generated revisions. The network policy covers TCP 8080 ingress to `app=aegis-api` from the Prometheus-shaped client in `observability`, with Service and PodIP probes and Cilium/Hubble denial evidence. It does not claim egress, every namespace/port, a full Prometheus deployment, or operational cluster enforcement.

Kyverno coverage includes privileged regular/init/ephemeral containers, explicit and implicit latest tags, pinned positive controls, excluded system namespaces, and signed, unsigned, wrong-signer and historical image digests for the selected Aegis API workload. Prohibited privileged objects were checked by server-side dry run and never started. Named policy/cause attribution was required; transport or API failures could not count as denials. The result is limited to these selectors, fixtures, policies and pinned images, not every admission path or future image.

Four of five authorized hosted attempts were consumed. [Attempt 1](https://github.com/nhatminh06/aegis/actions/runs/47625232311) failed during early acquisition before cluster creation, with cleanup and independent absence verified. [Attempt 2](https://github.com/nhatminh06/aegis/actions/runs/47626001433) identified Docker `image-identity` exit 125: Docker 28.0.4 API 1.48 does not support `image inspect --platform` (API 1.49). The reviewed correction retained the digest-pinned platform pull, exact image identity and architecture checks, and added a preallocation compatibility probe. Both failed attempts remain failed; their sanitized status artifacts were uploaded. One authorized attempt remains unused.

Private raw records were validated inside each hosted job and deleted with the disposable runner. No approved durable private raw-evidence channel was available, so this report does not claim one. Only the allowlisted archives and status files were uploaded, with seven-day artifact retention. Their hashes, run IDs and measured summaries here preserve the longer-lived public claim. The two runs establish repeatability of case outcomes and cleanup on the same executable inputs; their timing and resource samples are observations, not deterministic performance promises.

The qualified executable source passed the canonical static verifier, including 252 integration tests, all 20 Kyverno semantic fixture expectations, Actionlint and repository security checks; [exact-head hosted static CI](https://github.com/nhatminh06/aegis/actions/runs/47626330811) passed all nine existing M1 jobs. Independent correctness and security review found no material blocker. This report, README and the existing design text are publication documentation only. A path comparison against the qualified commit confirmed all executable inputs, policies, fixtures and dependency locks remain byte-identical. The publication commit has a different whole-tree fingerprint because it includes these documentation changes; it is not a new runtime candidate.
