# MoJ policy files and replay selection

The two JSON files document different stages of the study. Both are preserved byte for byte.

| File | Role |
| --- | --- |
| [Recovered plan](preregistered_policy_original_recovered.json) | The original administrative policy combined SSH (TCP 22) and RDP (TCP 3389). The plan called for the fully resolved ingress environment with the most semantic revisions. |
| [Policy definitions used by the replay](preregistered_policy.json) | This file separates the RDP and SSH policies. Its digest is the one recorded in [the Stage B traces](moj_stageB_traces.json). |
| [Repository screening ledger](screening_ledger.json) | Records the separate screening of the Kubernetes, Ona runner, Arch Linux and Wikimedia candidate repositories summarized in Appendix D.1. |

The four timed histories in Section 6.4 use the four RDP boxes. The authors did not rank all environments by semantic revision count. The four cases therefore describe selected histories. The separate SSH screen in Appendix D.1 used a plaintext check. These timings do not measure the combined eight-box policy. The four-policy signature reuse experiment is a separate test.

Each checksum file matches its corresponding policy JSON. The digests identify file contents only and cannot establish when a plan was registered.

From this directory, run `sha256sum -c preregistered_policy.sha256 preregistered_policy_original_recovered.sha256` on a checkout with the original line endings. The [reproduction guide](../docs/history.md#section-64) explains how to check the archived proof records.
