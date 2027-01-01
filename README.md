# Nemotroniks Guarded Librarian
Experimental, offline CPU research toolkit for bounded document intake, provenance-gated knowledge retrieval, synthetic document triage, and feedback-driven association learning. **Not an antivirus, malware scanner, injection detector, sandbox, or evidence of real-world security.** Every fixture uses inert abstract data or neutral marker tokens. No document is executed, and no review grants execution authority.

## Components
| Directory | Purpose |
|---|---|
| librarian | Durable intake, SHA-256 snapshots, SQLite FTS5, candidate facts and conflicts |
| knowledge_cycle | Independent operator policy, typed lookup, provenance closure, revision and revocation |
| trust_guard | Bounded synthetic marker review, bundle context fingerprint and controlled rule adaptation |
| guarded_cycle | Exact reviewed snapshot handed to librarian; isolated scoped search and verified-only answers |
| guard_learning | Novel inert CSV fixtures, external hash-bound feedback, contrastive candidate generation and versioned rollback |

Each directory is standalone; duplicated files are intentionally self-contained snapshots of the corresponding experiment. Python 3.12+ with SQLite FTS5, standard library only. Tested on Windows; no Windows installation or security configuration changes. The scripts are also intended to be portable, but other OSes are not claimed tested. No runtime network, model download, background service, credential or deployment.

## Reproduce
From repository root:
    python run_all.py --output ../nemotroniks-test-output

Runs all five unittest suites and all five synthetic benchmarks, plus timing and the guarded-cycle audit. The output directory must not exist and can be outside the checkout. Generated fixtures, SQLite files and raw logs belong there, not in the repository. Run a single component from its directory:
    cd guarded_cycle
    python -m unittest -v
    python benchmark.py --run example-run
    python audit_run.py --run example-run

For manual CLI commands, see each component's README. All benchmark inputs are generated locally, none are downloaded. The publication benchmarks use synthetic fixtures only; earlier private-lab historical metrics that also tested already-public MIT documents are identified separately in the report and those document bytes are not bundled. Historical metrics are not generalized to real text or real safety.

## Trust boundary and limitations
- Marker matches and learned associations are artificial test labels. Misses and false positives are deliberately measured. Unknown and quarantine hold data rather than granting permission.
- A reviewed snapshot permits only bounded parsing. Verified knowledge means a typed statement meets an external operator's explicit source/hash/group policy; it is not objective truth. In-document labels do not confer authority. Conflicts and revisions can invalidate results.
- The operator owns the policy and feedback channel, and must establish actual source independence and trust. Hash and context records detect ordinary content changes but are not digital signatures or a sandbox against an administrator or hostile concurrent writer.
- The learning lab simulates a separate reviewer using predetermined labels. It is not evidence of autonomous AI security learning. One incident cannot automatically promote a rule; development, validation, heldout data and version approval are separate.
- No live system integration is included. Do not use this toolkit to approve execution or protect production systems.

See REPORT.en.md / REPORT.ru.md and results/summary.json for scope, reproducibility and measured results. MIT license; all component code is original experimental Nemotroniks work.

## Guarded cycle resolution-authority prototype (update)
The guarded_cycle example now supports a separate explicit conflict-resolution mode. Previously a conflict merely stayed conflict; there was no resolution replay API. A resolved outcome chooses an operator-authorized value while keeping dissent; it is not objective truth. The current exact evidence set and review scope/hash bind the head, and supersession ancestors must retain their evidence. The local HMAC-SHA256 layer authenticates a scope-policy envelope and each record with an authorized key, epoch, sequence, and context. A separate authenticated monotonic anchor, scope binding, and ledger reject stale/replayed decisions and archive-only rollback while the anchor remains intact.

HMAC uses a shared secret, not Ed25519/public signatures. The trusted verifier can also sign; key compromise or coordinated rollback of archive + anchor + binding + trust root remains outside the guarantee. This applies only to explicitly enrolled scopes. Ordinary unsigned staging in never-enrolled scopes retains its earlier semantics. All output stays data-only: execution_allowed is never true. No Windows installation, production deployment, antivirus or security certification. Reproduce the ephemeral synthetic authority trace with run_all.py or:
    cd guarded_cycle
    python benchmark_authority.py --output authority-trace.json
No keys are included; the benchmark creates temporary synthetic keys, never exports them. See REPORT.en.md and guarded_cycle/README.md.
