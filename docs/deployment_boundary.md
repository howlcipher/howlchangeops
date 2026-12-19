# Deployment boundary: prerequisites, refusals, and gaps

This page records what HowlChangeOps refuses to do, where the refusal lives in
the code, and which test proves it. Every claim cites `file:line` (against the
tree this page was written on) or a test name. It documents the boundary as it
exists. It does not claim a protected deployment: independently authenticated
owner approval, credential custody and a protected executor are not deployed
(see [Gaps](#gaps) and `README.md`, "Model B deployment status").

Task record: `verify_deployment_boundary`.

## Supported deployment prerequisites

| Prerequisite | Requirement | Evidence |
| --- | --- | --- |
| Go toolchain (source builds) | Go 1.21 or newer; CI builds with 1.21 | `go.mod:3`, `.github/workflows/ci.yml:23` |
| C toolchain (protected authority storage) | `CGO_ENABLED=1` with a C compiler. Without cgo, authority storage refuses at runtime | `internal/authority/sqlite_nocgo.go`, `TestWithoutCGORefusesAuthorityStorage`, `.github/workflows/release.yml:101` |
| Platform | linux/amd64 is the only verified release platform. Authority storage refuses on Windows. `python-stdlib` validation refuses on Windows | `.github/workflows/release.yml:67-72`, `internal/authority/paths_windows.go`, `adapter/main.go:535` |
| HowlFrame | HowlFrame 0.1.x, on `PATH` or named by `HOWLFRAME_BIN`. Another version is refused, and so is a `--version` that reports an `HFBC format:` other than `1`; output with no format line is accepted | `adapter/main.go:31-70`, `adapter/main.go:801-808`, `TestHowlFrameCompatibility_*` (`adapter/main_test.go`, `adapter/interop_test.go:70-83`) |
| Compiled policy | `howlchangeops.hfbc` (or legacy `changeops.hfbc`) must sit beside the resolved executable. A policy in the working directory is never used; a missing policy fails evaluation | `adapter/main.go:610-630`, `TestPolicyBesideResolvedExecutablePublicCommand` (`adapter/validation_policy_test.go:71`) |
| Git | `git` on `PATH`; validated repositories need a committed HEAD and a clean working tree | `adapter/main.go:538-545`, `TestValidationPublicMissingRepositoryFailsActionably` |
| Python profile only | `python3` and `git` on `PATH`; trusted repository tests; no sandbox | `adapter/python_validation.go:96`, `TestPython*` |
| GitHub (optional) | `gh` on `PATH` only when a repo has a `github.com` `origin`; remote evidence is skipped otherwise | `adapter/main.go:368-390` |
| Configuration | A set `HOWLCHANGEOPS_CONFIG` (or `CHANGEOPS_CONFIG`) is used alone and disables every fallback (`adapter/interop.go:122-127`); otherwise the first readable of `$XDG_CONFIG_HOME/howlchangeops/howlchangeops-config.json` (default `~/.config/howlchangeops/`), then `config/howlchangeops-config.json`, then `config/changeops-config.json` in the working directory. No configuration means `CONFIG_UNAVAILABLE` | `adapter/interop.go:121-137`, `adapter/main.go:784`, `TestConfigCandidatesPreferExplicitThenXDG`, `TestJSONEnvelopesWithoutConfiguration` |
| Per-repo configuration | `path`, `allowed_branches`, `allowed_actions`, `validation_profile` (`go` or `python-stdlib`; anything else is refused) | `adapter/main.go:97-107`, `adapter/main.go:533`, `TestUnsupportedProfilePublicCommands` |
| Credentials: approval key | A readable, non-blank file named by `HOWLCHANGEOPS_APPROVAL_KEY_FILE` (or `CHANGEOPS_APPROVAL_KEY_FILE`), outside the repository. Without it, or with an empty or whitespace-only file, `approve` and `execute` are refused | `adapter/main.go:464-481`, `adapter/main.go:1250`, `adapter/main.go:1359`, `TestDeploymentBoundaryApproveRefusals`, `TestDeploymentBoundaryExecuteRefusals` |
| Credentials: GitHub | Whatever `gh` is already authenticated with; HowlChangeOps stores none | `adapter/main.go:361-366` |
| State directory | `HOWLCHANGEOPS_BASE` (or `CHANGEOPS_BASE`), else an existing `.howlchangeops`, else an existing legacy `.changeops`, in the working directory (`adapter/main.go:229-236`). On a fresh install the default `.howlchangeops` is created by `initDirs` (`adapter/main.go:221`, `:243-246`). Holds decisions, approvals, receipts and history | `adapter/main.go:228-247` |
| Host trust | The binary, policy, configuration, key file and state directory must not be writable by the proposer. This is an assumption, not an enforced check | `docs/threat_model.md`, [Gaps](#gaps) G2, G3 |

## Refusal paths

"Refusal" means the command stops with exit code 1 and the status and error
code shown (visible with `--json`). This is distinct from a policy verdict:
`evaluate` that completes with a policy `DENY` exits 0 with status `denied`,
verdict `DENY` and no error, and persists no decision (`adapter/main.go:1056`,
`adapter/interop.go` `verdictStatus`); `execute` that receives a non-`ALLOW`
verdict exits 1 (`adapter/main.go:1220-1236`). Tests named `TestDeploymentBoundary*` live in
`adapter/deployment_boundary_test.go`. They run the built CLI against fixtures
under `t.TempDir()` only (temporary git repository, config, state, home and key;
fake `HowlFrame` or fake `gh` scripts; no network, no real credentials). Tests
that use the real policy build it from `src/howlchangeops.howl` into the test
directory and need `howlframe` named by `HOWLFRAME_BIN`, on `PATH`, or in `~/.local/bin`.

Fixture isolation: every git and CLI subprocess runs with all inherited `GIT_*`
variables removed, git config pinned to `/dev/null`, and
`GIT_CEILING_DIRECTORIES` set to the fixture root (`cleanEnv`);
`TestDeploymentBoundaryFixtureIgnoresInheritedGitEnvironment` points `GIT_DIR`,
`GIT_WORK_TREE` and related variables at a decoy repository and asserts it is
unchanged. Fixtures that use the fake HowlFrame install a placeholder
`howlchangeops.hfbc` beside the executable, so the fake would be invoked if the
policy were attempted; an empty invocation log therefore proves it was not.
Refusal tests snapshot the sha256 of every decision, approval and receipt plus
the tag list before the command and require them byte-identical afterwards.
Fixtures skip on Windows (POSIX `sh` fake scripts).

Isolation, stated exactly: fixture state, git repositories, `HOME`,
`XDG_CONFIG_HOME`, configuration, keys and fake scripts all live under
`t.TempDir()` (git subprocesses also get empty temporary `HOME` and
`XDG_CONFIG_HOME`, so a global git ignore or config cannot apply). Writes
outside it are deliberate and limited to Go's own files: the shared Go build
cache and module cache, and Go's local telemetry counters under the real user
config directory, which the `go env` cache lookups may update (`GOTELEMETRY`
cannot be overridden from the environment). The boundary tests build the CLI
(and the real policy, via `howlframe build`) with `boundaryBuildEnv`: all `GIT_*`
variables removed, `GOFLAGS=-buildvcs=false` (any inherited `GOFLAGS` is
dropped), `GOPROXY=off`, a throwaway `HOME` and `XDG_CONFIG_HOME` with
`GOENV=off`, and `GOCACHE` / `GOMODCACHE` pointing at the caller's real caches
(read with `go env` under the real `HOME`, with `GIT_*` and `GOFLAGS` removed),
because a cold cache would be too heavy for the host. Each fixture's `validate`
runs with the fixture's own environment (`boundaryFixture.env`): the fixture
`HOME` and config, the shared caches, `GOPROXY=off`, `GOTOOLCHAIN=local` and an
empty `GOFLAGS`.
The shared `buildChangeOpsBinary` helper used by other tests is unchanged.
Refusal tests record each tag as `refname objectname`, so a tag replaced under
the same name is detected, and the stale-remote test logs every fake `gh` argv
and requires each to be one of the expected read-only calls.

### Startup and model gates

| Documented claim | Code | Test |
| --- | --- | --- |
| No configuration: `CONFIG_UNAVAILABLE` | `adapter/main.go:784` | `TestJSONEnvelopesWithoutConfiguration` (`adapter/interop_test.go:171`) |
| Unknown `authorization_model` is blocked, no downgrade | `adapter/main.go:790-792` | `TestModelBUnavailableFailsClosedBeforeLegacyPaths` (`adapter/authorization_mode_test.go:12`) |
| `model_b` blocks `approve` and `execute` regardless of env (`INDEPENDENT_AUTHORIZATION_UNAVAILABLE`) | `adapter/main.go:793-799` | same test, including a caller-selected `HOWLCHANGEOPS_AUTHORITY_LEDGER` |
| Incompatible or missing HowlFrame blocks plan, dogfood, evaluate, execute (`HOWLFRAME_INCOMPATIBLE`) | `adapter/main.go:801-808` | `TestHowlFrameCompatibility_*`, `TestJSONEnvelopesWithoutConfiguration` (accepts this code) |
| Missing installed policy fails evaluation; cwd policy cannot shadow | `adapter/main.go:610-630`, `adapter/main.go:636-643` | `TestPolicyBesideResolvedExecutablePublicCommand` |

### Proposal input (`evaluate`)

| Documented claim | Code | Test |
| --- | --- | --- |
| Action names with shell metacharacters or non-identifier characters are denied (`INVALID_ACTION`) before any policy run | `adapter/main.go:285-298`, `adapter/main.go:998-1000` | `TestDeploymentBoundaryEvaluateInputRefusals/invalid_action_*`; shell scenario "Command Injection" in `tests/adversarial_test.sh` |
| Repository ids with traversal, separators or odd characters, and unconfigured repos, are refused (`UNKNOWN_REPOSITORY`) even if the config happens to map the id | `adapter/main.go:270-283`, `adapter/main.go:1002-1009` | `TestDeploymentBoundaryEvaluateInputRefusals/invalid_repo_*` |
| Unparsable proposal is refused (`INVALID_INPUT`) | `adapter/main.go:994-996` | `TestDeploymentBoundaryEvaluateInputRefusals/unparsable_proposal` |
| Validation profile must be `go` or `python-stdlib`; no evidence is created otherwise | `adapter/main.go:532-534` | `TestUnsupportedProfilePublicCommands` |
| Validation requires a committed, clean repository; changes during checks fail validation | `adapter/main.go:536-545` | `TestValidationPublicMissingRepositoryFailsActionably`, `TestPublicValidationSnapshotIdentity`, `TestPython*` |

### Policy gates (compiled `.howl`, real policy)

| Documented claim | Code | Test |
| --- | --- | --- |
| Branch must be in `allowed_branches` | `src/howlchangeops.howl:118-121` | `TestDeploymentBoundaryRealPolicyGates/branch_not_in_allowed_branches` |
| Action must be in `allowed_actions` | `src/howlchangeops.howl:113-116` | `.../action_not_in_allowed_actions` |
| Missing or failing evidence is denied | `src/howlchangeops.howl:132`, `:162` | `.../unvalidated_evidence`, `.../dirty_working_tree` |
| Intent is not authority: `approved`, `approval`, `decision` fields in the proposal are ignored; the verdict stays `REQUIRE_APPROVAL` | `src/howlchangeops.howl:72` (`approved` comes only from adapter arguments), `adapter/main.go:662` | `.../proposal_cannot_self-approve`; shell scenario 3 in `tests/integration_test.sh` |
| Release candidate without a valid approval is not executed | `src/howlchangeops.howl:140-148`, `adapter/main.go:1220-1236` | `.../execute_without_approval_is_not_ALLOW` |
| Local drift after approval: `STALE_EVIDENCE` | `src/howlchangeops.howl:157` | `.../stale_local_evidence_after_approval` |
| Remote drift after approval: `STALE_REMOTE_EVIDENCE` | `src/howlchangeops.howl:152` | `.../stale_remote_evidence_after_approval` (fake `gh`) |

### Approval (`approve`)

| Documented claim | Code | Test |
| --- | --- | --- |
| Unknown decision refused (`DECISION_NOT_FOUND`) | `adapter/main.go:1077` | `TestDeploymentBoundaryApproveRefusals/unknown_decision` |
| Edited decision refused (`DECISION_MODIFIED`) | `adapter/main.go:1081-1083` | `.../modified_decision` |
| No usable approval key (unset, unreadable, empty or whitespace-only): refused, nothing written (`APPROVAL_KEY_MISSING`) | `adapter/main.go:1250-1252` (`getApprovalKey`, `:464`) | `.../approval_key_not_configured`, `.../approval_key_file_unreadable`, `.../approval_key_file_empty`, `.../approval_key_file_whitespace_only` |
| No terminal and no `--owner-confirmed`: refused (`OWNER_CONFIRMATION_REQUIRED`) | `adapter/main.go:1095-1098` | `.../no_terminal_and_no_owner-confirmed_flag` |
| Approval records the confirmation kind and the guarantee `cooperative_confirmation_only`, both HMAC-signed | `adapter/main.go:1105-1123` | `TestConfirmationIsSigned`, `TestAuthorizationGuaranteeIsSigned` (`adapter/approval_owner_test.go`) |

### Execution (`execute`)

| Documented claim | Code | Test |
| --- | --- | --- |
| Unknown decision refused (`DECISION_NOT_FOUND`) | `adapter/main.go:1153` | `TestDeploymentBoundaryExecuteRefusals/unknown_decision` |
| Edited decision refused (`DECISION_MODIFIED`) | `adapter/main.go:1157-1159` | `.../modified_decision` |
| Replay refused once a readable receipt exists, whatever its verdict (`ALREADY_EXECUTED`); anything at the receipt path that is not a readable regular file (unreadable file, directory, symlink live or dangling) is refused too (`RECEIPT_UNREADABLE`) | `adapter/main.go:1331-1349` (`readExistingReceipt`, `:382`) | `.../replay_after_passed_receipt`, `.../replay_after_failed_receipt`, `.../replay_after_unparsable_receipt`, `TestDeploymentBoundaryExecuteRefusesUnreadableReceipt`, `TestDeploymentBoundaryExecuteRefusesDanglingReceiptSymlink`, `TestDeploymentBoundaryExecuteRefusesLiveReceiptSymlink`; shell replay scenario in `tests/adversarial_test.sh` |
| Decision for a repo absent from the trusted config refused (`UNKNOWN_REPOSITORY`) | `adapter/main.go:1179-1182` | `.../repository_not_in_trusted_configuration` |
| No usable approval key (as for `approve`): refused (`APPROVAL_KEY_MISSING`) | `adapter/main.go:1359-1361` (`getApprovalKey`, `:464`) | `.../approval_key_not_configured`, `.../approval_key_file_empty`, `.../approval_key_file_whitespace_only` |
| Forged or edited approval refused (`APPROVAL_INVALID`) | `adapter/main.go:1197-1206` | `.../approval_signature_forged`, `.../approval_edited_after_signing`; shell scenarios 1 and 2 in `tests/adversarial_test.sh` |
| Approval bound to a different decision digest refused (`APPROVAL_INVALID`) | `adapter/main.go:1197` | `.../validly_signed_approval_bound_to_a_different_decision_digest` |
| Expired approval refused (`APPROVAL_EXPIRED`) | `adapter/main.go:1199-1203` | `.../approval_expired` |
| Every refusal above leaves no tag, receipt or extra approval, and never reaches the policy | n/a | `assertNoSideEffects` in each test |
| Policy `DENY` / `REQUIRE_APPROVAL` stops execution before any git or `gh` mutation | `adapter/main.go:1220-1236` | policy-gate tests above |

### Rollback

| Documented claim | Code | Test |
| --- | --- | --- |
| Unknown decision refused | `adapter/main.go:1404` | `TestDeploymentBoundaryRollbackRefusals/unknown_decision` |
| Only executed decisions (`ROLLBACK_NOT_APPLICABLE`) | `adapter/main.go:1414-1416` | `.../decision_never_executed` |
| Only decisions whose execution verified `PASS` | `adapter/main.go:1419-1421` | `.../execution_did_not_verify` |
| Edited decision refused (`DECISION_MODIFIED`), same check as `approve` and `execute`, before any tag lookup | `adapter/main.go` (`rollback`, after the decision is parsed) | `TestDeploymentBoundaryRollbackRefusesModifiedDecision` |
| Only `create_release_candidate` decisions | `adapter/main.go:1423-1425` | `.../only_release_candidates_can_be_rolled_back` |
| Only when the candidate tag exists | `adapter/main.go:1438-1440` | `.../candidate_tag_absent` |

### Protected authority (`authority ...`)

| Documented claim | Code | Test |
| --- | --- | --- |
| `authority execute` refuses every real action before touching ledger, approval or git; only `synthetic_action` runs, labelled `synthetic_protocol_only` | `adapter/authority.go:283-288` (`synthetic_action` check at `:286`) | `TestAuthorityCLIProtectedActionsUnavailable` (`adapter/authorization_mode_test.go:55`), `TestModelBCriterion*` (`adapter/model_b_acceptance_test.go`) |
| `authority sign` without a terminal or `--yes` is refused; `--deny` refuses; `--yes` is caller confirmation, not authentication | `adapter/authority.go:197-199`, `adapter/authority.go:216-218` | `TestDeploymentBoundaryAuthoritySignRefusals`; README "Model B deployment status" |
| Forged, expired, replayed, tampered, unavailable-authority approvals refused by the ledger/executor | `internal/authority/executor.go`, `internal/authority/ledger.go`, `internal/approval/verify.go` | `internal/authority/*_test.go`, `internal/approval/verify_test.go`, `TestModelBCriterion1` to `9` |
| Ledger refuses unsafe paths, missing/corrupt storage, no-cgo, Windows | `internal/authority/ledger.go`, `internal/authority/paths_*.go`, `internal/authority/sqlite_nocgo.go` | `internal/authority/storage_test.go`, `TestWithoutCGORefusesAuthorityStorage` |

## Closed gaps

Fixed under task record `close_approval_and_rollback_gaps`. Line numbers
elsewhere on this page predate these fixes and may be off by a few lines.

* **G1. Empty approval key accepted (fixed).** `getApprovalKey` now treats an
  empty or whitespace-only key file as no key, so `approve` and `execute` refuse
  with `APPROVAL_KEY_MISSING` (the code already used when the key is missing or
  unreadable) and write nothing. No minimum length is enforced, because neither
  the code nor the docs specify one. Tests:
  `TestDeploymentBoundaryApproveRefusals/approval_key_file_empty` and
  `.../approval_key_file_whitespace_only`, and the same two names under
  `TestDeploymentBoundaryExecuteRefusals`. The key is read only by `approve`
  and `execute`; `authority sign` does not use this loader.

* **G8. Rollback did not verify the decision digest (fixed).** `rollback` now
  compares `dec.Digest` with `computeDecisionDigest` and refuses with
  `DECISION_MODIFIED` (status `denied`) before the receipt check, tag lookup or
  rollback proposal. Test: `TestDeploymentBoundaryRollbackRefusesModifiedDecision`
  (edits `Evidence.Revision`, creates a tag named for the edited revision, and
  asserts no state change, no policy run and no tag removed). The digest is an
  unkeyed SHA-256, so anyone who can write the decision file can recompute it:
  the check detects accidental or naive edits under the trusted-local-state
  assumption (G2, G3), not a deliberate local attacker. It does not make the
  `rev[:7]` slicing in G6 safe.

* **G9. Denied or failed `execute` left `tmp_proposal.json` (fixed).**
  `os.Exit(1)` and `die` skip deferred functions, so the deferred removal never
  ran. In addition, the proposal handed to HowlFrame lived at a fixed name in
  the shared state directory, so two concurrent runs could replace each other's
  file before HowlFrame read it (one run acting on a verdict computed for the
  other's proposal) and one run's cleanup could delete the other's file. Both
  are fixed. `execute`, `rollback`, `dogfood` and `plan` now write the proposal
  with `os.CreateTemp` to a unique name (`tmp_proposal-*.json`,
  `tmp_rollback_proposal-*.json`, `tmp_dogfood_proposal-*.json`,
  `tmp_plan-*.json`; created exclusively, mode 0600, no link following), pass
  that exact path to HowlFrame and remove exactly that path right after the
  policy returns (before any `die` or `os.Exit`). The removal is a single
  `defer` inside `runWithTempProposal`, which covers the normal return and a
  panic and runs before the caller handles the result; there is no second
  removal by pathname, so a file another process later creates at that name is
  never deleted. `rollback` also gathers evidence before creating its file
  (extra protection, since `gatherEvidence` can panic, G6). What is guaranteed:
  a run only ever removes the file it created, and that file is removed on
  every normal, `die`/`os.Exit` and panic path after it is created. If the
  removal fails (other than "not found") a warning is written to stderr and the
  command result is unchanged. If the file cannot be created or written, the
  command fails with `PROPOSAL_WRITE_FAILED` (status `failed`) before the policy
  runs. Not guaranteed: a SIGKILL, SIGINT, SIGTERM (there is no signal handler)
  or power loss between creation and removal leaves a uniquely named file in
  the state directory; nothing reads or reuses it, and it is safe to delete.
  Entries at the old fixed names (`tmp_proposal.json` and the others) are
  neither read, replaced nor removed. Tests: the `execute without approval is
  not ALLOW` subtest of `TestDeploymentBoundaryRealPolicyGates`,
  `TestDeploymentBoundaryEvaluationErrorLeavesNoTempProposal` (the fake policy
  logs the proposal's contents, and the test requires this command's action and
  repo, so a stale or foreign file fails; state unchanged),
  `TestDeploymentBoundaryTempProposalIgnoresOldFixedNames` (regular file,
  directory and symlink planted at the old names survive untouched and are not
  evaluated), `TestDeploymentBoundaryRollbackPanicLeavesNoTempProposal`,
  `TestDeploymentBoundaryProposalWriteFailureRefusesBeforePolicy` (read-only
  state directory; skipped as root) and `TestTempProposalCleanupNeverDiscardsErrors`
  (source guard: the only removal call in `main.go` is inside `removeTemp`,
  which warns on failure, and there is exactly one deferred proposal removal)
  and `TestRunWithTempProposalRemovesExactlyOnce` (one removal on return and
  one on panic, file present during evaluation). `dogfood` and `plan` share the helper but have no
  test of their own.

* **G3 (part). Unreadable receipt bypassed replay protection, and the receipt
  write followed links (fixed).** The guard was
  `if recData, err := os.ReadFile(receiptFile); err == nil`, so a receipt that
  existed but could not be read (a directory, a permission-denied file, a
  dangling symlink) skipped the check, and the receipt write (`os.WriteFile`)
  followed a link planted at that path. Now:
  * `readExistingReceipt` decides existence with `Lstat`. Anything observed at
    the path that cannot then be read as a regular file, including an entry
    that vanished between the `Lstat` and the read, is refused with
    `RECEIPT_UNREADABLE` (status `denied`) before the policy runs. Only an
    initial `Lstat` of "does not exist" allows execution. A live symlink is
    refused too.
  * `writeReceiptNoFollow` writes the receipt to an exclusively created
    temporary file in the receipts directory and hard-links it to the final
    name. `link(2)` fails for any existing entry (including a symlink, live or
    dangling), so nothing is written through a link and an existing receipt is
    never overwritten; the temporary name is always removed. If the action ran
    but the receipt cannot be written, `execute` exits 1 with status `failed`
    and code `RECEIPT_WRITE_FAILED`. The advice depends on the cause: if an
    entry already exists at the path (`EEXIST`, for example a concurrent
    execute's genuine receipt) replay protection still holds and the operator
    is told to inspect it and not to remove it (the action may have run twice);
    if nothing was linked, no receipt exists, replay protection is lost for that
    decision, and the advice is to check the repository state and record the
    outcome by hand without deleting other entries. The temporary file is
    created with a random name, `O_EXCL` and mode 0644 subject to the umask, kept
    open across the link, and the published entry is checked with `os.SameFile`
    against that descriptor; a mismatch is reported (`RECEIPT_WRITE_FAILED`) and
    the entry is left alone, and the audit entry records the error (successful audit entries carry no
    `receipt_error` field). In text mode, where there is no result envelope,
    a diagnostic on stderr says what ran, how it verified, whether replay
    protection still holds, why, and what to do (see above); the reply also includes the
    action's own error when it failed too.
    A prior receipt never needs replacing: `execute` refuses every existing
    receipt, whatever its verdict, with `ALREADY_EXECUTED`.
  Tests: `TestDeploymentBoundaryExecuteRefusesUnreadableReceipt` (directory),
  `...DanglingReceiptSymlink`, `...LiveReceiptSymlink`,
  `...PermissionDeniedReceipt` (mode 000; skipped as root),
  `TestReadExistingReceiptFailsClosedAfterObservation` (the vanish race, through
  an injected reader, because a real race cannot be forced deterministically),
  `TestDeploymentBoundaryReceiptWriteDoesNotFollowPlantedLink` (a fake policy
  plants a link after the replay check; target untouched) and
  `TestDeploymentBoundaryReceiptWrittenOnSuccess`,
  `TestDeploymentBoundaryReceiptWriteFailureIsLoudInTextMode` (stderr captured
  separately; existing-entry advice), `...JSONMessageExistingEntry`,
  `...NothingLinked` (read-only receipts directory; skipped as root),
  `TestWriteReceiptNoFollowDetectsSwappedTemp` and
  `TestWriteReceiptNoFollowHonoursUmask`. Deleting a receipt still
  permits re-execution, which remains the host-trust assumption under G3 below.

## Gaps

These are documented observations that remain open.

* **G2. No protected deployment.** Independent owner authentication, credential
  custody, a protected executor and durable replay protection are not deployed
  (`README.md`, "Model B deployment status"; `docs/security/protected-authority.md`).
  The legacy `approve`/`execute` path is cooperative: a same-account agent can
  read the key file and mint approvals. The refusals above bound honest or
  prompt-injected callers, not a same-UID attacker.
* **G3. Local state is trusted, not protected.** Replay protection in the legacy
  path is the presence of `receipts/<id>.json` in the state directory;
  deleting it permits a second execution. Configuration, policy and key files
  are not permission-checked. `docs/threat_model.md` states these as host-trust
  assumptions; no code enforces them. (The narrower bypass, a receipt that
  exists but cannot be read, is closed; see Closed gaps.)
* **G4. `executeModelB` is unreachable.** `adapter/authority.go:361` is called
  only from `adapter/main.go:1326-1327`, which the `model_b` gate at
  `adapter/main.go:963-970` pre-empts. This matches the documented unconditional
  refusal, but the function is dead code with no test; a future change that
  removes the gate would expose it. `TestModelBUnavailableFailsClosedBeforeLegacyPaths`
  is the only guard.
* **G5. Shell integration tests are not isolated.** `tests/integration_test.sh`,
  `tests/adversarial_test.sh` and `tests/authority_bypass_test.sh` run only in CI,
  write `config/howlchangeops-config.json` and build artifacts into the checkout,
  and (integration) use `/tmp/mock_remote_head`. The `TestDeploymentBoundary*`
  tests above cover most of the same refusals without those side effects. They do
  not reproduce the integration script's "policy file removed before executing an
  approved decision" scenario (`tests/integration_test.sh:159-174`). The scripts
  were not changed.
* **G6. Short-revision slicing.** `rev[:7]` is applied without a length guard in
  `gatherRemoteEvidence` (`adapter/main.go:396`, reachable when the repo has a
  GitHub `origin`), in `gatherEvidence` (`adapter/main.go:476`) and in `rollback`
  (`adapter/main.go:1432`, from the decision's `Evidence.Revision`, now
  checked by the unkeyed digest; see G8). `gitCommand` returns combined stdout and stderr and
  `gatherEvidence` ignores the error (`adapter/main.go:342-346`), so a repository
  without a usable HEAD normally yields a long git diagnostic, not a short
  revision. A panic requires the captured output to be shorter than 7
  characters, for example a hand-edited decision with a short
  `Evidence.Revision` at `:1432`. The execute path (`adapter/main.go:1246`)
  slices the live `rev-parse` result, not the decision. Not exercised by a test;
  recorded only. The short-revision panic remains unfixed: `rollback` now creates
  its temporary proposal only after `gatherEvidence`, and `execute` and
  `dogfood` keep a deferred removal, so a panic no longer leaves a temp file
  (`TestDeploymentBoundaryRollbackPanicLeavesNoTempProposal`).
* **G7. Release archives are linux/amd64 only.** Windows and macOS builds are
  intentionally not published (`.github/workflows/release.yml:67-72`), so there
  is no supported deployment prerequisite set for them.
* **G10. `rollback` words an unreadable receipt as "not executed".** `rollback`
  treats any error reading `receipts/<id>.json` as `ROLLBACK_NOT_APPLICABLE`
  ("has not been executed"), including a receipt that exists but cannot be
  read, whereas `execute` now reports `RECEIPT_UNREADABLE`. Both fail closed;
  only the message differs. Not changed.
