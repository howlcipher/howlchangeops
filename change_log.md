# Change Log

## Unreleased

* Behavior change (G3, races): `execute` now decides whether a receipt exists with `Lstat` and refuses with `RECEIPT_UNREADABLE` whenever an entry was observed but could not then be read as a regular file, including a permission-denied file and an entry that vanished between the check and the read; only an initial "does not exist" allows execution. The receipt is now written without following or replacing anything at its path (exclusive temporary file plus `link(2)`); a link planted there is never written through. If the action ran but the receipt cannot be written, `execute` exits 1 with status `failed` and code `RECEIPT_WRITE_FAILED` instead of silently continuing, and in text mode prints an explicit stderr diagnostic (what ran, how it verified, whether replay protection still holds, why, what to do). When an entry already exists at the receipt path the advice is to inspect it and not remove it, because it is what blocks a replay (the action may have run twice if another execute ran concurrently). The temporary receipt is created with a random name and the umask-honouring mode 0644, and the published entry is verified against the open descriptor. Successful audit entries no longer carry a `receipt_error` field.
* Fix (G9, double removal): each temporary proposal is now removed exactly once, by a single deferred call in a shared helper used by `execute`, `rollback`, `dogfood` and `plan`. The earlier explicit-plus-deferred pair removed the same pathname twice, which could delete a file another process created at that name in between.
* Behavior change (G3, partial): `execute` now refuses with `RECEIPT_UNREADABLE` when anything exists at the receipt path that is not a readable regular file (unreadable file, directory, or a symlink, live or dangling), instead of skipping replay protection and re-running the policy.
* Fix (G9, and a concurrency hazard): the temporary proposal handed to HowlFrame was written to a fixed name in the shared state directory, so two concurrent `execute`, `rollback`, `dogfood` or `plan` runs could replace or delete each other's file (one run acting on a verdict computed for the other's proposal). Each run now writes a uniquely named file with `os.CreateTemp` (`tmp_proposal-*.json` and similar), evaluates exactly that file and removes exactly that file, right after the policy returns (so a denied or failed evaluation leaves nothing) with a deferred removal for panics. If the file cannot be created or written the command fails with `PROPOSAL_WRITE_FAILED` before the policy runs; a failed removal only writes a warning to stderr. SIGKILL, SIGINT, SIGTERM or power loss mid-command can still leave a uniquely named file, which is safe to delete. Files at the old fixed names are no longer read or touched.
* Behavior change (G8): `rollback` now verifies the decision digest like `approve` and `execute` and refuses an edited decision with `DECISION_MODIFIED`. Previously an edited decision was accepted. The digest is unkeyed, so this detects accidental or naive edits, not a deliberate local attacker.
* Behavior change (G1): `approve` and `execute` now refuse with `APPROVAL_KEY_MISSING` when the approval key file is empty or whitespace-only. Previously an empty file was accepted as an HMAC key, so anyone could mint valid approvals. Anyone using a blank key file must provision a real key.
* Add `docs/deployment_boundary.md` (deployment prerequisites, refusal paths mapped to code and tests, recorded gaps) and `TestDeploymentBoundary*` regression tests that drive the built CLI against isolated fixtures: approve/execute/rollback/evaluate refusals, real-policy branch, action, self-approval and stale local/remote evidence gates, and `authority sign` confirmation refusals. No behavior change. Fixtures clear inherited `GIT_*` variables, install a placeholder policy so fake-runtime logs are meaningful, snapshot state byte-for-byte, and build with a cleaned environment, detect re-pointed tags, require fake `gh` calls to be read-only, and pin newly recorded gaps (unreadable-receipt replay bypass, rollback without digest verification).
* Register canonical HowlProject placement and verify it in CI.
* Restore unconditional Model B execution refusal despite caller-selected ledger
  environment variables. Refuse all real lower-level `authority execute` actions
  until independently authenticated protected deployment exists; preserve and
  explicitly label pure synthetic protocol tests. Regressions reproduce the
  former environment bypass and cover all three real adapter actions.
* Correct protected-authority documentation: provisioning/signing CLIs and real
  Git adapters exist in source but do not establish independent identity or
  custody; `--yes` is never authentication.


* Add explicit trusted-repository python-stdlib validation with positive unittest discovery, independent in-memory tracked-source compilation, bounded output and deadlines, POSIX group cancellation, and truthful failed evidence. Windows fails closed; Go evidence fields and authority policy remain compatible.
* Add Python profile regressions for nonpackage imports, stdlib shadowing, empty/missing/failing tests, syntax and unsafe-source failures, deadlines, retained output digests, no bytecode writes, and public failure behavior.

* Reject unsupported and empty validation profiles with an actionable configuration error and nonzero exit in both validate and dogfood. Do not create fresh evidence or continue proposing on that failure.
* Load the authority policy beside the resolved executable, including symlinked installations and source builds. Preserve the legacy sidecar filename without allowing caller working directory policies to shadow an installation.
* Add public command regressions for validation failure, preserved prior evidence, installed sidecar selection, executable symlinks, and missing installed policy.

Validation now rejects invalid repository paths or missing committed HEAD before
gathering evidence, avoiding a panic and preventing invalid fresh evidence.

Reject dirty validation starts and changed HEAD or working tree after checks.
Keep actual results but fail snapshot binding when checks change the repository.
Reject previously dirty cached envelopes so restored trees cannot reuse results
from uncommitted source. Add public dirty-restore and test-mutation regressions.

## Mission007 remediation

F3 preparation: pure Ed25519 exact-binding verifier, strict claims/expiry validation and explicit model_b fail-closed approval/execution mode until protected deployment. Legacy records/results label cooperative guarantee; new guarantee is HMAC-bound. This does not complete Model B authentication or replay enforcement.

* Add a source-only protected-executor interface and durable SQLite replay ledger,
  with exact signed operation binding, reserve-before-effects, current enrollment
  rechecks, bounded receipts and uncertain-crash refusal. Synthetic multi-process
  tests cover persistence and duplicate prevention. Legacy explicit Model B CLI
  remains unavailable; no owner authentication, credentials or real action adapter
  is deployed. Authority storage requires CGO/POSIX protected paths.
