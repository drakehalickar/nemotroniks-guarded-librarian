# Research results and limits (English)

All five modules are runnable, original standalone experiments. The publication's fixtures are generated locally and inert. The results below were taken from a fresh copy of this publication (not the development directories). 69/69 unittest tests passed; all five synthetic benchmarks, two timing controls and guarded-cycle audit completed. Measurement platform: Windows, Python 3.12, CPU/SQLite FTS5. Tests are not evidence of real-world security.

| Module | Tests | Fresh reproduction |
|---|---:|---|
| Autonomous librarian | 14/14 | 100 synthetic input files, 94 accepted and 6 rejected; 10 exact copies don't create independent content; resumed 54 queued jobs. 80/80 structured queries. After revision, 95 arrivals/85 snapshots/155 sections; 75 pending, 10 conflict, 0 verified. |
| Knowledge cycle | 15/15 | 100 synthetic inputs, 74/74 expected query outcomes: 28 source-policy-confirmed values, 46 correct non-definitive outcomes, 0 false trust; history/revocation/stale review. |
| Trust guard | 15/15 | 18 development cases, 220 fresh heldout: synthetic risk hits 60/120→120/120; false holds 0→10/80, unknown 20/20 both. Precision 100%→92.31%; recall 50%→100%. |
| Guarded knowledge cycle | 15/15 | 27 independent synthetic bundles, 33 files; ungated staging accepted 31, guarded accepted 12 from 10 bundles. All 8 risk and 5 unknown bundles held; 4/14 neutral bundles falsely held. Audit 27/27 outcomes and 47/47 SQLite integrity checks; 10 exact source-verified answers. |
| Guard learning | 10/10 | 13 train, 22 validation, 300 fresh heldout, 150 artificial risk/120 clean/30 unknown. 60→150 hits, 0→10 false holds, precision 100%→93.75%, recall 40%→100%; legacy 60/60, unknown 30/30 both. |

## What the experiments demonstrate

- A durable independent librarian can resume after an interrupted transaction, preserve content-addressed originals and provenance, retain conflicting versions, and return explicit candidates without treating them as true.
- A separate external policy can validate exact source/hash/key/group and refuse ambiguous, pending, revoked or stale values. A source-policy-verified statement is not objective truth.
- The synthetic guard binds review to exact bytes, group membership, dependencies and rule version. An altered timestamp does not preserve trust. Controlled data-only transfer feeds the same reviewed bytes into staging. A fresh read-only query checks current scope and evidence; no outcome grants execution.
- An inert CSV experiment simulates returned errors. Candidate associations are induced by co-occurrence and contrastive counts on external simulated reviewer labels; a single incident is insufficient. Three declared independent support groups, negative controls, validation and explicit version approval gate promotion. An incidental second correlation was rejected on validation (4 false holds, 75% precision). Version history and rollback are retained.
- The benchmark intentionally uses fixed artificial labels, not an independent real-world dataset. The reviewer is simulated; actual source independence is not demonstrated. Zero false trust refers only to tested typed facts and policies. No real malware, prompt injection, threat intelligence, model execution, system installation, or security bypass was used.

## Resource measurements

See results/*.json for measured aggregate and sanitized per-case outcomes. Disk and CPU measurements are on small generated files, not a million-document corpus. Guarded ingestion performs additional work per accepted bundle; total duration may be less only because holds skip downstream parsing. Trust-guard cold/warm readings are not a speed comparison: use randomized warmed timings and the in-memory paired forced-deep control. On the fresh run, warm median approx 0.231→0.230ms; paired CPU-only total 71.92ms for prefilter+review vs 76.77ms forced-deep on 1,100 pairs, near-identical medians, identical outcomes. Learning CPU-only parser/rule control 1,500 pairs, 14.54→15.73ms total. Real review costs are not captured by these microbenchmarks.

A previous separate local experiment additionally ingested three already-public MIT documents through the librarian and five public documents through the guarded cycle (Nemotroniks Fractal Search, pinned commit 1ae7dbd328f50d36123b551d41efceea628b995f). Five of five public documents were accepted and returned lexical fragments; no arbitrary fact was promoted. The guarded run had 32 bundles/38 files and 32/32 checked outcomes. Those document bytes are not distributed in this package; the reproduced results above exclude them.

## Reproduce

Run from a fresh copy: python run_all.py --output ../new-test-output. Per-module benchmarks and CLI tests create controlled fixtures, databases and artifacts in the chosen output, and do not modify another project. Files under results/ are sanitized measured summaries (not live databases and not unfiltered logs). The SHA-256 manifest documents the publication snapshot, not a security attestation. 


## Community follow-up: authenticated local conflict-resolution prototype
The earlier public version kept conflicts as conflict and had no operator-resolution mechanism. This update adds a separate resolved status, bound to exact current evidence references, key, scope, review and guard-policy digest; dissent remains visible. A superseding record requires its ancestors' exact evidence and authorization to stay active. A revoked parent or missing/changed evidence fails closed; an older head is not silently resurrected. The baseline was not vulnerable to replay of a feature it did not possess.

An opt-in local HMAC-SHA256 authority verifies the full operator scope-policy envelope and each explicit record (key ID, authorized scope, epoch, policy digest, monotonic sequence, payload MAC). Independent HMAC anchor and binding outside the archive DBs plus authenticated ledger resist replay and archive-only rollback while their trusted state remains intact. Invalid MAC, revoked/out-of-scope key, stale sequence, conflicting same sequence, missing ancestor or altered/removed ledger entry refuse. An older valid envelope and restoration of all three archive DBs were rejected with the intact anchor; current envelope over old ledger also refused. The authority mode never grants execution and does not establish objective truth.

This is shared-secret authentication with standard-library HMAC and SHA-256, *not* Ed25519 or an asymmetric/public signature. The verifier knows the secret and can sign. Key store, anchor and binding are trusted operator files; compromise, administrator interference, coordinated rollback of all of them together with the databases, external raw concurrent mutation and real independent identity verification are outside the guarantee. The usual unsigned policy for ordinary non-resolution staging stays available only in never-enrolled scopes. No real threat validation or security certification, no OS changes, no deployment.

Fresh update validation: 95/95 tests (14 librarian + 15 knowledge cycle + 15 trust guard + 41 guarded cycle + 10 guard learning). All five synthetic benchmarks, both timing controls, guarded audit and the real CLI authority trace passed. The extra 26 guarded tests cover replay, exact evidence, supersession, authority authentication, revocation, ledger/anchor/binding and rollback. Inert ephemeral keys stay in temporary tests; no secrets or unfiltered operator records are distributed. See results/update_authority.json and update_validation.json. Run python run_all.py --output ../new-output, or from guarded_cycle run python benchmark_authority.py --output trace.json. Public prior results above are historical and unchanged.
