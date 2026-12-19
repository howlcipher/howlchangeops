package main

// Deployment-boundary refusal tests (task verify_deployment_boundary).
//
// Every test drives the real built CLI against an isolated fixture: a temporary
// git repository, configuration, state directory, home directory and approval
// key, all under t.TempDir(). No network and no real credentials. The only
// writes outside the test temporary directory are to the shared Go build cache
// and module cache (GOCACHE, GOMODCACHE), which are deliberately the caller's
// real caches because a cold cache would be too heavy for the host; every
// subprocess runs with GIT_* removed and GOPROXY=off. HowlFrame is faked (a script that answers
// --version and records any `run`) for refusals that must happen before the
// policy runs, and the real compiled policy is used for the policy gates.
// docs/deployment_boundary.md maps each documented refusal to these tests.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"howlchangeops/internal/approval"
	"howlchangeops/internal/authority"
)

type boundaryFixture struct {
	t            *testing.T
	bin          string
	hfBin        string // HOWLFRAME_BIN for this fixture
	hfLog        string // file the fake HowlFrame appends to on `run`
	root         string
	work         string
	home         string
	state        string
	repo         string
	cfg          string
	key          string
	hasKey       bool
	unrelatedTag string            // object id of the unrelated tag in rollback fixtures
	before       map[string]string // snapshot taken immediately before the last command
	extra        []string          // additional environment (for example a fake gh on PATH)
}

// cleanEnv returns the process environment without any GIT_* variable (repo
// overrides such as GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_COMMON_DIR,
// GIT_CONFIG_PARAMETERS ...) so a caller's git context can never leak into, or
// be modified by, a fixture. Git is then pinned to ceiling and to no global or
// system configuration.
func cleanEnv(ceiling string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.SplitN(kv, "=", 2)[0], "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CEILING_DIRECTORIES="+ceiling)
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=Test User", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	// HOME and XDG_CONFIG_HOME point at empty temp dirs so a global
	// $XDG_CONFIG_HOME/git/ignore or ~/.gitconfig cannot affect the fixture.
	h := t.TempDir()
	cmd.Env = append(cleanEnv(filepath.Dir(dir)), "HOME="+h, "XDG_CONFIG_HOME="+filepath.Join(h, ".config"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newBoundaryFixture builds an isolated fixture. When realPolicyBin is empty a
// fake HowlFrame is used that records (and refuses) any policy run.
func newBoundaryFixture(t *testing.T, bin, realHowlFrame string, cfgMutate func(*Config)) *boundaryFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("boundary fixtures use POSIX sh scripts for the fake howlframe and gh")
	}
	root := t.TempDir()
	f := &boundaryFixture{t: t, bin: bin, root: root, work: filepath.Join(root, "work"), home: filepath.Join(root, "home"), state: filepath.Join(root, "state"), repo: filepath.Join(root, "repo")}
	for _, d := range []string{f.work, f.home, f.state, f.repo} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, f.repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(f.repo, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.repo, "go.mod"), []byte("module testrepo\n\ngo 1.21\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// `go build ./...` in a single-main-package module writes ./testrepo.
	if err := os.WriteFile(filepath.Join(f.repo, ".gitignore"), []byte("testrepo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, f.repo, "add", ".")
	gitIn(t, f.repo, "commit", "-m", "fixture")

	if realHowlFrame != "" {
		f.hfBin = realHowlFrame
	} else {
		f.hfLog = filepath.Join(root, "howlframe-run.log")
		f.hfBin = filepath.Join(root, "fake_howlframe")
		script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'HowlFrame 0.1.0'; echo 'HFBC format: 1'; exit 0; fi\necho \"$@\" >> '" + f.hfLog + "'\nif [ -s \"$5\" ]; then printf 'PROPOSAL_BODY %s\\n' \"$(cat \"$5\")\" >> '" + f.hfLog + "'; else echo \"PROPOSAL_MISSING $5\" >> '" + f.hfLog + "'; fi\nexit 1\n"
		if err := os.WriteFile(f.hfBin, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := Config{Repos: map[string]ConfigRepo{"testrepo": {Path: f.repo, AllowedBranches: []string{"main"}, ValidationProfile: "go", AllowedActions: []string{"create_release_candidate", "record_release_ready"}}}}
	if cfgMutate != nil {
		cfgMutate(&cfg)
	}
	f.cfg = filepath.Join(root, "howlchangeops-config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg, data, 0600); err != nil {
		t.Fatal(err)
	}
	f.withKey()
	return f
}

func (f *boundaryFixture) withKey() {
	f.t.Helper()
	f.key = filepath.Join(filepath.Dir(f.work), "approval.key")
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.key, b, 0600); err != nil {
		f.t.Fatal(err)
	}
	f.hasKey = true
}

func (f *boundaryFixture) keyBytes() []byte {
	b, err := os.ReadFile(f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *boundaryFixture) env() []string {
	var env []string
	for _, kv := range cleanEnv(f.root) {
		name := strings.SplitN(kv, "=", 2)[0]
		if strings.HasPrefix(name, "HOWLCHANGEOPS_") || strings.HasPrefix(name, "CHANGEOPS_") || name == "HOWLFRAME_BIN" || name == "HOME" || name == "XDG_CONFIG_HOME" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+f.home,
		"XDG_CONFIG_HOME="+filepath.Join(f.home, ".config"),
		"HOWLCHANGEOPS_CONFIG="+f.cfg,
		"HOWLCHANGEOPS_BASE="+f.state,
		"HOWLFRAME_BIN="+f.hfBin,
		"GOCACHE="+goEnvValue(f.t, "GOCACHE"), "GOMODCACHE="+goEnvValue(f.t, "GOMODCACHE"),
		"GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=",
	)
	if f.hasKey {
		env = append(env, "HOWLCHANGEOPS_APPROVAL_KEY_FILE="+f.key)
	}
	return append(env, f.extra...)
}

// run executes the CLI with --json and returns the parsed envelope. exit is the
// process exit code.
func (f *boundaryFixture) run(args ...string) (res *result, exit int) {
	f.t.Helper()
	f.before = f.snap()
	cmd := exec.Command(f.bin, append(args, "--json")...)
	cmd.Dir = f.work
	cmd.Env = f.env()
	out, err := cmd.Output()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		exit = ee.ExitCode()
	default:
		f.t.Fatalf("run %v: %v", args, err)
	}
	r, perr := parseResultEnvelope(out)
	if perr != nil {
		f.t.Fatalf("run %v: no result envelope: %v (exit %d)", args, perr, exit)
	}
	return r, exit
}

// runText runs a command that has no --json mode and returns its combined output.
func (f *boundaryFixture) runText(args ...string) (string, int) {
	f.t.Helper()
	f.before = f.snap()
	cmd := exec.Command(f.bin, args...)
	cmd.Dir = f.work
	cmd.Env = f.env()
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return string(out), 0
}

// runSplit runs a command in text mode and returns stdout and stderr separately.
func (f *boundaryFixture) runSplit(args ...string) (stdout, stderr string, exit int) {
	f.t.Helper()
	f.before = f.snap()
	cmd := exec.Command(f.bin, args...)
	cmd.Dir = f.work
	cmd.Env = f.env()
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil {
		f.t.Fatal(err)
	}
	return so.String(), se.String(), exit
}

func (f *boundaryFixture) expectRefusal(res *result, exit int, status, code string) {
	f.t.Helper()
	if exit != 1 {
		f.t.Fatalf("exit = %d, want 1 (result %+v)", exit, res)
	}
	if res.Status != status || res.Error == nil || res.Error.Code != code {
		f.t.Fatalf("got status=%q error=%+v; want %s/%s", res.Status, res.Error, status, code)
	}
}

func expectMessage(t *testing.T, res *result, substr string) {
	t.Helper()
	if res.Error == nil || !strings.Contains(res.Error.Message, substr) {
		t.Fatalf("refusal message %+v does not mention %q", res.Error, substr)
	}
}

// snap records the sha256 of every decision, approval and receipt file plus the
// repository's tags, so a refused command that overwrites, adds or removes any
// of them is detected (a bare directory count cannot see an overwrite).
func (f *boundaryFixture) snap() map[string]string {
	f.t.Helper()
	m := map[string]string{}
	for _, d := range []string{"decisions", "approvals", "receipts"} {
		dir := filepath.Join(f.state, d)
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			f.t.Fatal(err)
		}
		for _, e := range entries {
			sum := "directory"
			if e.Type()&os.ModeSymlink != 0 {
				target, err := os.Readlink(filepath.Join(dir, e.Name()))
				if err != nil {
					f.t.Fatal(err)
				}
				sum = "symlink to " + target
			} else if !e.IsDir() {
				data, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if errors.Is(err, os.ErrPermission) {
					info, ierr := e.Info()
					if ierr != nil {
						f.t.Fatal(ierr)
					}
					sum = "unreadable " + info.Mode().String()
				} else if err != nil {
					f.t.Fatal(err)
				} else {
					h := sha256.Sum256(data)
					sum = hex.EncodeToString(h[:])
				}
			}
			m[d+"/"+e.Name()] = sum
		}
	}
	m["git tags"] = gitIn(f.t, f.repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/tags")
	return m
}

func diffSnap(before, after map[string]string) string {
	var diffs []string
	for k, v := range after {
		if bv, ok := before[k]; !ok {
			diffs = append(diffs, "added "+k)
		} else if bv != v {
			diffs = append(diffs, "changed "+k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			diffs = append(diffs, "removed "+k)
		}
	}
	sort.Strings(diffs)
	return strings.Join(diffs, ", ")
}

// tempEntries lists tmp_* entries in the state directory.
func (f *boundaryFixture) tempEntries() []string {
	f.t.Helper()
	entries, err := os.ReadDir(f.state)
	if err != nil {
		f.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tmp_") {
			names = append(names, e.Name())
		}
	}
	return names
}

// assertEvaluatedProposal requires the fake policy to have read a proposal whose
// action and repo are this command's, so a stale or foreign file would fail.
func (f *boundaryFixture) assertEvaluatedProposal(action, repo string) {
	f.t.Helper()
	log, _ := os.ReadFile(f.hfLog)
	if strings.Contains(string(log), "PROPOSAL_MISSING") {
		f.t.Fatalf("proposal missing or empty when the policy ran: %q", log)
	}
	var body string
	for _, line := range strings.Split(string(log), "\n") {
		if strings.HasPrefix(line, "PROPOSAL_BODY ") {
			body = strings.TrimPrefix(line, "PROPOSAL_BODY ")
		}
	}
	var p Proposal
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		f.t.Fatalf("policy did not read a proposal (log %q): %v", log, err)
	}
	if p.Action != action || p.Repo != repo {
		f.t.Fatalf("policy evaluated %+v, want action %q repo %q", p, action, repo)
	}
}

// assertStateUnchanged fails if the last command changed any decision, approval,
// receipt or tag (byte-for-byte). It does not look at the policy invocation log.
func (f *boundaryFixture) assertStateUnchanged() {
	f.t.Helper()
	if f.before == nil {
		f.t.Fatal("assertStateUnchanged without a preceding command")
	}
	if d := diffSnap(f.before, f.snap()); d != "" {
		f.t.Fatalf("refused command changed state: %s", d)
	}
}

// assertNoSideEffects fails if the last command changed any decision, approval,
// receipt or tag (byte-for-byte), or ran the HowlFrame runtime. The fake
// HowlFrame is installed with a placeholder policy artifact, so it would have
// been called had evaluation been attempted.
func (f *boundaryFixture) assertNoSideEffects() {
	f.t.Helper()
	f.assertStateUnchanged()
	if f.hfLog != "" {
		if data, err := os.ReadFile(f.hfLog); err == nil && len(data) > 0 {
			f.t.Fatalf("policy ran although the refusal precedes it: %s", data)
		}
	}
}

func (f *boundaryFixture) assertNoRecords() {
	f.t.Helper()
	for _, d := range []string{"decisions", "approvals", "receipts"} {
		entries, err := os.ReadDir(filepath.Join(f.state, d))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			f.t.Fatal(err)
		}
		if len(entries) != 0 {
			f.t.Fatalf("%s is not empty: %d entries", d, len(entries))
		}
	}
	if tags := gitIn(f.t, f.repo, "tag", "-l"); tags != "" {
		f.t.Fatalf("tags exist: %q", tags)
	}
}

func (f *boundaryFixture) writeDecision(id, action, repo string) Decision {
	f.t.Helper()
	dec := Decision{ID: id, Proposal: Proposal{Action: action, Repo: repo, Reason: "fixture"}, Result: "REQUIRE_APPROVAL", Reason: "approval required"}
	dec.Evidence.Revision = gitIn(f.t, f.repo, "rev-parse", "HEAD")
	dec.Digest = computeDecisionDigest(dec)
	f.putDecision(dec)
	return dec
}

func (f *boundaryFixture) putDecision(dec Decision) {
	f.t.Helper()
	dir := filepath.Join(f.state, "decisions")
	if err := os.MkdirAll(dir, 0755); err != nil {
		f.t.Fatal(err)
	}
	data, _ := json.Marshal(dec)
	if err := os.WriteFile(filepath.Join(dir, dec.ID+".json"), data, 0644); err != nil {
		f.t.Fatal(err)
	}
}

// putApproval writes a signed approval. All times derive from one fixed
// instant; pre edits the claims before signing, post edits the file contents
// after signing (to model tampering).
func (f *boundaryFixture) putApproval(dec Decision, pre func(a *Approval, now time.Time), post func(a *Approval)) {
	f.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	app := Approval{Schema: "howlchangeops.approval/v1", ApprovalID: "app-fixture", DecisionID: dec.ID, DecisionDigest: dec.Digest, Repo: dec.Proposal.Repo, Action: dec.Proposal.Action, Revision: dec.Evidence.Revision, Approver: "fixture", Confirmation: "owner_relayed", IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), Nonce: "1"}
	if pre != nil {
		pre(&app, now)
	}
	app.Signature = signApproval(app, f.keyBytes())
	if post != nil {
		post(&app)
	}
	dir := filepath.Join(f.state, "approvals")
	if err := os.MkdirAll(dir, 0755); err != nil {
		f.t.Fatal(err)
	}
	data, _ := json.Marshal(app)
	if err := os.WriteFile(filepath.Join(dir, dec.ID+".json"), data, 0644); err != nil {
		f.t.Fatal(err)
	}
}

// boundaryBuildEnv is the build environment for the boundary tests: no GIT_*
// variables (so the caller's repository state cannot reach the build), VCS
// stamping off, no module downloads, and no inherited GOFLAGS. GOCACHE and
// GOMODCACHE deliberately keep pointing at the caller's real caches, because a
// cold cache would be too heavy for the host; the build therefore reads and
// writes the shared Go build cache but nothing else outside the test directory.
func boundaryBuildEnv(t *testing.T) []string {
	t.Helper()
	var env []string
	for _, kv := range os.Environ() {
		name := strings.SplitN(kv, "=", 2)[0]
		if strings.HasPrefix(name, "GIT_") || name == "GOFLAGS" || name == "GOCACHE" || name == "GOMODCACHE" || name == "GOPROXY" ||
			name == "HOME" || name == "XDG_CONFIG_HOME" || name == "GOENV" {
			continue
		}
		env = append(env, kv)
	}
	// Resolve the shared cache paths with the real HOME first, then give the build
	// a throwaway HOME and config dir with Go's env file disabled, so it reads no
	// personal Go configuration. The `go env` lookups themselves run with the real
	// HOME and may update Go's local telemetry counters there (GOTELEMETRY cannot
	// be overridden from the environment).
	gocache, gomodcache := goEnvValue(t, "GOCACHE"), goEnvValue(t, "GOMODCACHE")
	home := t.TempDir()
	return append(env, "GOFLAGS=-buildvcs=false", "GOPROXY=off", "GOCACHE="+gocache, "GOMODCACHE="+gomodcache,
		"HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "GOENV=off")
}

// goEnvValue asks go (run with GIT_* and GOFLAGS removed) for a path setting.
func goEnvValue(t *testing.T, name string) string {
	t.Helper()
	cmd := exec.Command("go", "env", name)
	for _, kv := range os.Environ() {
		n := strings.SplitN(kv, "=", 2)[0]
		if strings.HasPrefix(n, "GIT_") || n == "GOFLAGS" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go env %s: %v", name, err)
	}
	return strings.TrimSpace(string(out))
}

// buildBoundaryBinary builds the CLI for the boundary tests with
// boundaryBuildEnv. The shared buildChangeOpsBinary helper is unchanged.
func buildBoundaryBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "howlchangeops")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = "."
	cmd.Env = boundaryBuildEnv(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build howlchangeops: %v\n%s", err, out)
	}
	return binPath
}

// buildFakePolicyBinary builds the CLI and installs a placeholder policy
// artifact where the CLI resolves it (beside the executable). With a fake
// HowlFrame, any attempt to evaluate the policy then reaches the fake and is
// recorded, so an empty invocation log proves the policy was never attempted.
func buildFakePolicyBinary(t *testing.T) string {
	t.Helper()
	bin := buildBoundaryBinary(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(bin), "howlchangeops.hfbc"), []byte("placeholder policy artifact\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestDeploymentBoundaryApproveRefusals(t *testing.T) {
	bin := buildFakePolicyBinary(t)

	t.Run("unknown decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		res, exit := f.run("approve", "decision-missing", "--owner-confirmed")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects()
	})
	t.Run("modified decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-mod", "create_release_candidate", "testrepo")
		dec.Proposal.Action = "record_release_ready" // digest no longer matches
		f.putDecision(dec)
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "denied", "DECISION_MODIFIED")
		f.assertNoSideEffects()
	})
	t.Run("approval key not configured", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		f.hasKey = false
		dec := f.writeDecision("decision-nokey", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects()
	})
	t.Run("approval key file unreadable", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		f.key = filepath.Join(f.home, "does-not-exist.key")
		dec := f.writeDecision("decision-badkey", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects()
	})
	for name, content := range map[string]string{"empty": "", "whitespace only": " \n\t\r\n"} {
		content := content
		t.Run("approval key file "+name, func(t *testing.T) {
			f := newBoundaryFixture(t, bin, "", nil)
			if err := os.WriteFile(f.key, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			dec := f.writeDecision("decision-blankkey", "create_release_candidate", "testrepo")
			res, exit := f.run("approve", dec.ID, "--owner-confirmed")
			f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
			f.assertNoSideEffects()
		})
	}
	t.Run("no terminal and no owner-confirmed flag", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-noterm", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID) // stdin is not a terminal
		f.expectRefusal(res, exit, "blocked", "OWNER_CONFIRMATION_REQUIRED")
		f.assertNoSideEffects()
	})
}

func TestDeploymentBoundaryExecuteRefusals(t *testing.T) {
	bin := buildFakePolicyBinary(t)

	t.Run("unknown decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		res, exit := f.run("execute", "decision-missing")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects()
	})
	t.Run("modified decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-mod", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, nil)
		dec.Proposal.Repo = "otherrepo"
		f.putDecision(dec)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "DECISION_MODIFIED")
		f.assertNoSideEffects()
	})
	for name, body := range map[string]string{"passed": `{"verification":"PASS"}`, "failed": `{"verification":"FAIL","rollback_status":"NOT_NEEDED"}`, "unparsable": `not json`} {
		body := body
		t.Run("replay after "+name+" receipt", func(t *testing.T) {
			f := newBoundaryFixture(t, bin, "", nil)
			dec := f.writeDecision("decision-replay", "create_release_candidate", "testrepo")
			f.putApproval(dec, nil, nil)
			if err := os.MkdirAll(filepath.Join(f.state, "receipts"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.state, "receipts", dec.ID+".json"), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			res, exit := f.run("execute", dec.ID)
			f.expectRefusal(res, exit, "denied", "ALREADY_EXECUTED")
			f.assertNoSideEffects()
		})
	}
	t.Run("repository not in trusted configuration", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-unknown-repo", "create_release_candidate", "notconfigured")
		f.putApproval(dec, nil, nil)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "failed", "UNKNOWN_REPOSITORY")
		f.assertNoSideEffects()
	})
	t.Run("approval key not configured", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-nokey", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, nil)
		f.hasKey = false
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects()
	})
	for name, content := range map[string]string{"empty": "", "whitespace only": " \n\t\r\n"} {
		content := content
		t.Run("approval key file "+name, func(t *testing.T) {
			f := newBoundaryFixture(t, bin, "", nil)
			dec := f.writeDecision("decision-blankkey", "create_release_candidate", "testrepo")
			f.putApproval(dec, nil, nil) // validly signed while the key was real
			if err := os.WriteFile(f.key, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			res, exit := f.run("execute", dec.ID)
			f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
			f.assertNoSideEffects()
		})
	}
	t.Run("approval signature forged", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-forged", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, func(a *Approval) { a.Signature = strings.Repeat("0", 64) })
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects()
	})
	t.Run("approval edited after signing", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-edited", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, nil)
		path := filepath.Join(f.state, "approvals", dec.ID+".json")
		data, _ := os.ReadFile(path)
		data = []byte(strings.Replace(string(data), `"create_release_candidate"`, `"record_release_ready"`, 1))
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects()
	})
	t.Run("validly signed approval bound to a different decision digest", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-transfer", "create_release_candidate", "testrepo")
		f.putApproval(dec, func(a *Approval, _ time.Time) { a.DecisionDigest = strings.Repeat("a", 64) }, nil)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects()
	})
	t.Run("approval expired", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-expired", "create_release_candidate", "testrepo")
		f.putApproval(dec, func(a *Approval, now time.Time) { a.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339) }, nil)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_EXPIRED")
		f.assertNoSideEffects()
	})
}

func TestDeploymentBoundaryEvaluateInputRefusals(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	// Each subtest owns its fixture so failures are reported against it. Even a
	// repository id that the trusted configuration happens to map must be
	// refused when it is not a plain identifier (path traversal).
	mk := func(t *testing.T) *boundaryFixture {
		return newBoundaryFixture(t, bin, "", func(c *Config) {
			// every bad id below is mapped, so only identifier validation can refuse it
			for _, id := range []string{"../testrepo", "a/b", `a\b`, "", "bad name"} {
				c.Repos[id] = c.Repos["testrepo"]
			}
		})
	}
	propose := func(t *testing.T, f *boundaryFixture, action, repo string) string {
		path := filepath.Join(f.work, "proposal.json")
		data, _ := json.Marshal(map[string]any{"action": action, "repo": repo, "reason": "fixture"})
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, action := range []string{"create_release_candidate; rm -rf /", "a|b", "$(id)", "`id`", "two words", ""} {
		action := action
		t.Run("invalid action "+action, func(t *testing.T) {
			f := mk(t)
			res, exit := f.run("evaluate", propose(t, f, action, "testrepo"))
			f.expectRefusal(res, exit, "denied", "INVALID_ACTION")
			f.assertNoSideEffects()
		})
	}
	for _, repo := range []string{"../testrepo", "a/b", `a\b`, "", "not_configured", "bad name"} {
		repo := repo
		t.Run("invalid repo "+repo, func(t *testing.T) {
			f := mk(t)
			res, exit := f.run("evaluate", propose(t, f, "create_release_candidate", repo))
			f.expectRefusal(res, exit, "failed", "UNKNOWN_REPOSITORY")
			f.assertNoSideEffects()
		})
	}
	t.Run("unparsable proposal", func(t *testing.T) {
		f := mk(t)
		path := filepath.Join(f.work, "garbage.json")
		if err := os.WriteFile(path, []byte("{not json"), 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("evaluate", path)
		f.expectRefusal(res, exit, "failed", "INVALID_INPUT")
		f.assertNoSideEffects()
	})
}

func TestDeploymentBoundaryRollbackRefusals(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	putReceipt := func(f *boundaryFixture, id, body string) {
		dir := filepath.Join(f.state, "receipts")
		if err := os.MkdirAll(dir, 0755); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(body), 0644); err != nil {
			f.t.Fatal(err)
		}
	}
	// Every rollback fixture holds an unrelated tag that must survive refusal.
	newFixture := func(t *testing.T) *boundaryFixture {
		f := newBoundaryFixture(t, bin, "", nil)
		gitIn(t, f.repo, "tag", "-a", "unrelated/keep", "-m", "unrelated")
		f.unrelatedTag = gitIn(t, f.repo, "rev-parse", "refs/tags/unrelated/keep")
		return f
	}
	keep := func(t *testing.T, f *boundaryFixture) {
		t.Helper()
		if got := gitIn(t, f.repo, "rev-parse", "refs/tags/unrelated/keep"); got != f.unrelatedTag {
			t.Fatalf("unrelated tag was removed or re-pointed: %q, want %q", got, f.unrelatedTag)
		}
	}
	t.Run("unknown decision", func(t *testing.T) {
		f := newFixture(t)
		res, exit := f.run("rollback", "decision-missing")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects()
		keep(t, f)
	})
	t.Run("decision never executed", func(t *testing.T) {
		f := newFixture(t)
		dec := f.writeDecision("decision-unexecuted", "create_release_candidate", "testrepo")
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "has not been executed")
		f.assertNoSideEffects()
		keep(t, f)
	})
	t.Run("execution did not verify", func(t *testing.T) {
		f := newFixture(t)
		dec := f.writeDecision("decision-failed", "create_release_candidate", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"FAIL"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "did not successfully complete")
		f.assertNoSideEffects()
		keep(t, f)
	})
	t.Run("only release candidates can be rolled back", func(t *testing.T) {
		f := newFixture(t)
		dec := f.writeDecision("decision-other-action", "record_release_ready", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"PASS"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "only applies to create_release_candidate")
		f.assertNoSideEffects()
		keep(t, f)
	})
	t.Run("candidate tag absent", func(t *testing.T) {
		f := newFixture(t)
		dec := f.writeDecision("decision-no-tag", "create_release_candidate", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"PASS"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "does not exist")
		f.assertNoSideEffects()
		keep(t, f)
	})
}

// authority sign is a provisioning utility, but its refusals are documented
// ("--yes is caller confirmation, never authentication").
func TestDeploymentBoundaryAuthoritySignRefusals(t *testing.T) {
	bin := buildBoundaryBinary(t)
	dir := t.TempDir()
	params, err := authority.CanonicalParameters([]byte(`{"action":"synthetic_action"}`))
	if err != nil {
		t.Fatal(err)
	}
	req := authority.Request{Binding: approval.Binding{Audience: "fixture/v1", DecisionID: "dec-sign-1", DecisionDigest: strings.Repeat("a", 64), EvidenceDigest: strings.Repeat("b", 64), Target: "fixture", Action: "synthetic_action", Revision: strings.Repeat("1", 40), ParametersDigest: authority.Hash(params)}, Parameters: params}
	reqFile := filepath.Join(dir, "request.json")
	data, _ := json.Marshal(req)
	if err := os.WriteFile(reqFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (*result, int) {
		cmd := exec.Command(bin, append([]string{"authority"}, append(args, "--json")...)...)
		cmd.Dir = dir
		cmd.Env = append(cleanEnv(dir), "HOME="+dir)
		out, err := cmd.Output()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		r, perr := parseResultEnvelope(out)
		if perr != nil {
			t.Fatal(perr)
		}
		return r, code
	}
	envelope := filepath.Join(dir, "envelope.json")
	// The private key file is deliberately absent: both refusals must happen
	// before the key is ever read.
	missingKey := filepath.Join(dir, "no-such.key")

	res, code := run("sign", reqFile, missingKey, "key-1", envelope)
	if code != 1 || res.Status != "blocked" || res.Error == nil || res.Error.Code != "OWNER_CONFIRMATION_REQUIRED" {
		t.Fatalf("sign without terminal or --yes: exit %d %+v", code, res)
	}
	res, code = run("sign", reqFile, missingKey, "key-1", envelope, "--deny")
	if code != 1 || res.Status != "denied" || res.Error == nil || res.Error.Code != "NOT_CONFIRMED" {
		t.Fatalf("sign --deny: exit %d %+v", code, res)
	}
	if _, err := os.Stat(envelope); !os.IsNotExist(err) {
		t.Fatalf("refused signing wrote an envelope: %v", err)
	}
	res, code = run("sign", filepath.Join(dir, "no-request.json"), missingKey, "key-1", "--yes")
	if code != 1 || res.Status != "failed" || res.Error == nil || res.Error.Code != "READ_FAILED" {
		t.Fatalf("sign with unreadable request: exit %d %+v", code, res)
	}
	if _, err := os.Stat(envelope); !os.IsNotExist(err) {
		t.Fatalf("refused signing wrote an envelope: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("refused signing left files in the fixture: %v", entries)
	}
}

func realHowlFrame(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("HOWLFRAME_BIN"); p != "" { // same precedence as getHowlFrameBin
		return p
	}
	if p, err := exec.LookPath("howlframe"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".local", "bin", "howlframe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatal("howlframe not found via HOWLFRAME_BIN, PATH or ~/.local/bin (required by CI and by TestHowlFrameCompatibility_CurrentBinary)")
	return ""
}

// buildPolicyBinary builds the CLI plus the real compiled policy beside it,
// the supported installation layout.
func buildPolicyBinary(t *testing.T, hf string) string {
	t.Helper()
	bin := buildBoundaryBinary(t)
	cmd := exec.Command(hf, "build", filepath.Join("..", "src", "howlchangeops.howl"), "-o", filepath.Join(filepath.Dir(bin), "howlchangeops.hfbc"))
	cmd.Env = boundaryBuildEnv(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("howlframe build: %v: %s", err, out)
	}
	return bin
}

// The real compiled policy enforces the documented gates. Evaluation and
// execution here never reach ALLOW, so nothing is mutated.
func TestDeploymentBoundaryRealPolicyGates(t *testing.T) {
	hf := realHowlFrame(t)
	bin := buildPolicyBinary(t, hf)

	prepare := func(t *testing.T, mutate func(*Config)) *boundaryFixture {
		f := newBoundaryFixture(t, bin, hf, mutate)
		if out, exit := f.runText("validate", "testrepo"); exit != 0 {
			t.Fatalf("validate fixture: exit %d: %s", exit, out)
		}
		return f
	}
	propose := func(t *testing.T, f *boundaryFixture, extra map[string]any) string {
		body := map[string]any{"action": "create_release_candidate", "repo": "testrepo", "reason": "fixture"}
		for k, v := range extra {
			body[k] = v
		}
		path := filepath.Join(f.work, "proposal.json")
		data, _ := json.Marshal(body)
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// A policy DENY from evaluate is a completed evaluation: exit 0, status
	// denied, verdict DENY, no error, and nothing persisted.
	assertDenied := func(t *testing.T, f *boundaryFixture, res *result, exit int, reason string) {
		t.Helper()
		if exit != 0 || res.Status != "denied" || res.Error != nil || res.Data["verdict"] != "DENY" {
			t.Fatalf("want exit 0, status denied, verdict DENY, no error; got exit %d %+v err=%+v", exit, res, res.Error)
		}
		if got, _ := res.Data["reason"].(string); !strings.Contains(got, reason) {
			t.Fatalf("reason %q does not contain %q", got, reason)
		}
		if saved, _ := res.Data["decision_saved"].(bool); saved {
			t.Fatal("a denied evaluation saved a decision")
		}
		f.assertNoRecords()
	}

	t.Run("branch not in allowed_branches", func(t *testing.T) {
		f := prepare(t, func(c *Config) {
			r := c.Repos["testrepo"]
			r.AllowedBranches = []string{"release"}
			c.Repos["testrepo"] = r
		})
		res, exit := f.run("evaluate", propose(t, f, nil))
		assertDenied(t, f, res, exit, "branch not permitted")
	})
	t.Run("action not in allowed_actions", func(t *testing.T) {
		f := prepare(t, func(c *Config) {
			r := c.Repos["testrepo"]
			r.AllowedActions = []string{"record_release_ready"}
			c.Repos["testrepo"] = r
		})
		res, exit := f.run("evaluate", propose(t, f, nil))
		assertDenied(t, f, res, exit, "action not permitted")
	})
	t.Run("unvalidated evidence", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, hf, nil) // no validate run
		res, exit := f.run("evaluate", propose(t, f, nil))
		assertDenied(t, f, res, exit, "evidence is missing or failing")
	})
	t.Run("dirty working tree", func(t *testing.T) {
		f := prepare(t, nil)
		if err := os.WriteFile(filepath.Join(f.repo, "main.go"), []byte("package main\n\nfunc main() { _ = 1 }\n"), 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("evaluate", propose(t, f, nil))
		assertDenied(t, f, res, exit, "evidence is missing or failing")
	})
	t.Run("proposal cannot self-approve", func(t *testing.T) {
		f := prepare(t, nil)
		res, exit := f.run("evaluate", propose(t, f, map[string]any{"approved": true, "approval": "granted", "decision": "ALLOW"}))
		if exit != 0 || res.Status != "awaiting_human" || res.Data["verdict"] != "REQUIRE_APPROVAL" {
			t.Fatalf("proposal fields influenced the verdict: exit %d %+v", exit, res)
		}
		// Only the pending decision exists: no approval, receipt or tag.
		for dir, want := range map[string]int{"decisions": 1, "approvals": 0, "receipts": 0} {
			entries, _ := os.ReadDir(filepath.Join(f.state, dir))
			if len(entries) != want {
				t.Fatalf("%s has %d entries, want %d", dir, len(entries), want)
			}
		}
		if tags := gitIn(t, f.repo, "tag", "-l"); tags != "" {
			t.Fatalf("tags created: %q", tags)
		}
	})
	t.Run("execute without approval is not ALLOW", func(t *testing.T) {
		f := prepare(t, nil)
		res, _ := f.run("evaluate", propose(t, f, nil))
		id, _ := res.Data["decision_id"].(string)
		res, exit := f.run("execute", id)
		f.expectRefusal(res, exit, "awaiting_human", "DENIED")
		f.assertNoSideEffects()
		// Gap G9 (fixed): the denial must not leave the temporary proposal behind.
		if left := f.tempEntries(); len(left) != 0 {
			t.Fatalf("temp proposal left behind after a denied execute: %v", left)
		}
	})
	t.Run("stale local evidence after approval", func(t *testing.T) {
		f := prepare(t, nil)
		res, _ := f.run("evaluate", propose(t, f, nil))
		id, _ := res.Data["decision_id"].(string)
		if res, exit := f.run("approve", id, "--owner-confirmed"); exit != 0 {
			t.Fatalf("approve: %d %+v", exit, res)
		}
		if err := os.WriteFile(filepath.Join(f.repo, "new.txt"), []byte("drift\n"), 0644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, f.repo, "add", ".")
		gitIn(t, f.repo, "commit", "-m", "drift after approval")
		res, exit := f.run("execute", id)
		f.expectRefusal(res, exit, "denied", "STALE_EVIDENCE")
		f.assertNoSideEffects()
	})
	t.Run("stale remote evidence after approval", func(t *testing.T) {
		// A fake gh answers GitHub API calls from a file; nothing leaves the host.
		f := newBoundaryFixture(t, bin, hf, nil)
		head := gitIn(t, f.repo, "rev-parse", "HEAD")
		headFile := filepath.Join(f.home, "remote_head")
		if err := os.WriteFile(headFile, []byte(head+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		ghDir := filepath.Join(f.home, "fakebin")
		if err := os.MkdirAll(ghDir, 0755); err != nil {
			t.Fatal(err)
		}
		ghLog := filepath.Join(f.home, "gh.log")
		gh := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + ghLog + "'\ncase \"$*\" in\n*/status*) echo success;;\n*commits/*) cat '" + headFile + "';;\n*) exit 1;;\nesac\n"
		if err := os.WriteFile(filepath.Join(ghDir, "gh"), []byte(gh), 0755); err != nil {
			t.Fatal(err)
		}
		f.extra = []string{"PATH=" + ghDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		gitIn(t, f.repo, "remote", "add", "origin", "https://github.com/example/testrepo.git")
		if out, exit := f.runText("validate", "testrepo"); exit != 0 {
			t.Fatalf("validate: %d %s", exit, out)
		}
		res, _ := f.run("evaluate", propose(t, f, nil))
		id, _ := res.Data["decision_id"].(string)
		if res.Data["verdict"] != "REQUIRE_APPROVAL" {
			t.Fatalf("setup: %+v", res)
		}
		if res, exit := f.run("approve", id, "--owner-confirmed"); exit != 0 {
			t.Fatalf("approve: %d %+v", exit, res)
		}
		if err := os.WriteFile(headFile, []byte(strings.Repeat("2", 40)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("execute", id)
		f.expectRefusal(res, exit, "denied", "STALE_REMOTE_EVIDENCE")
		f.assertNoSideEffects()
		// Every gh invocation, across validate, evaluate, approve and execute,
		// must be one of the expected read-only calls; nothing mutating ran.
		logged, err := os.ReadFile(ghLog)
		if err != nil || len(logged) == 0 {
			t.Fatalf("fake gh was never invoked: %v", err)
		}
		readOnly := regexp.MustCompile(`^(api repos/example/testrepo/commits/main( --jq \.sha)?|api repos/example/testrepo/commits/main/status --jq \.state|release view (howlchangeops|changeops)/rc-[0-9a-f]{7})$`)
		for _, line := range strings.Split(strings.TrimSpace(string(logged)), "\n") {
			if !readOnly.MatchString(line) {
				t.Fatalf("unexpected gh invocation (not an expected read-only call): %q", line)
			}
		}
	})
}

// A receipt that exists but cannot be read (here: a directory) must not bypass
// replay protection (gap G3, fixed): execute fails closed before the policy.
func TestDeploymentBoundaryExecuteRefusesUnreadableReceipt(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-unreadable-receipt", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	if err := os.MkdirAll(filepath.Join(f.state, "receipts", dec.ID+".json"), 0755); err != nil {
		t.Fatal(err)
	}
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "denied", "RECEIPT_UNREADABLE")
	f.assertNoSideEffects()
}

// A dangling symlink at the receipt path reads as "not exist" but the receipt
// write would later follow it, so it must refuse too (gap G3).
func TestDeploymentBoundaryExecuteRefusesDanglingReceiptSymlink(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-dangling-receipt", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	if err := os.MkdirAll(filepath.Join(f.state, "receipts"), 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.root, "elsewhere", "receipt-target.json")
	if err := os.Symlink(target, filepath.Join(f.state, "receipts", dec.ID+".json")); err != nil {
		t.Fatal(err)
	}
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "denied", "RECEIPT_UNREADABLE")
	f.assertNoSideEffects()
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link target was created: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(target)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link target directory was created: %v", err)
	}
}

// A regular receipt file that cannot be read (mode 000) fails closed (gap G3).
func TestDeploymentBoundaryExecuteRefusesPermissionDeniedReceipt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions do not bind root")
	}
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-denied-receipt", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	if err := os.MkdirAll(filepath.Join(f.state, "receipts"), 0755); err != nil {
		t.Fatal(err)
	}
	rp := filepath.Join(f.state, "receipts", dec.ID+".json")
	if err := os.WriteFile(rp, []byte(`{"verification":"PASS"}`), 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(rp, 0644) })
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "denied", "RECEIPT_UNREADABLE")
	f.assertNoSideEffects()
}

// Once an entry has been observed at the receipt path, a later read failure of
// any kind, including "not exist" because it vanished in between, must not be
// treated as "no receipt". Only an initial Lstat of not-exist allows execution.
func TestReadExistingReceiptFailsClosedAfterObservation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	if _, exists, err := readExistingReceipt(path, os.ReadFile); exists || err != nil {
		t.Fatalf("absent receipt: exists=%v err=%v", exists, err)
	}
	if err := os.WriteFile(path, []byte(`{"verification":"PASS"}`), 0644); err != nil {
		t.Fatal(err)
	}
	vanished := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	if _, exists, err := readExistingReceipt(path, vanished); !exists || err == nil {
		t.Fatalf("receipt that vanished after Lstat: exists=%v err=%v, want an error", exists, err)
	}
	denied := func(string) ([]byte, error) { return nil, os.ErrPermission }
	if _, exists, err := readExistingReceipt(path, denied); !exists || err == nil {
		t.Fatalf("unreadable receipt: exists=%v err=%v, want an error", exists, err)
	}
	if data, exists, err := readExistingReceipt(path, os.ReadFile); !exists || err != nil || len(data) == 0 {
		t.Fatalf("readable receipt: %q exists=%v err=%v", data, exists, err)
	}
}

// plantedLinkFixture returns a fixture whose fake policy returns ALLOW and plants
// a symlink at the receipt path after the replay check but before the receipt
// write, with the git identity the action needs to create its annotated tag.
func plantedLinkFixture(t *testing.T) (f *boundaryFixture, dec Decision, receipts, target string) {
	t.Helper()
	bin := buildFakePolicyBinary(t)
	f = newBoundaryFixture(t, bin, "", nil)
	dec = f.writeDecision("decision-planted-link", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	f.extra = []string{"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@example.com"}
	receipts = filepath.Join(f.state, "receipts")
	if err := os.MkdirAll(receipts, 0755); err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(f.root, "victim-receipt.json")
	if err := os.WriteFile(target, []byte("victim"), 0644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'HowlFrame 0.1.0'; echo 'HFBC format: 1'; exit 0; fi\nln -s '" + target + "' '" + filepath.Join(receipts, dec.ID+".json") + "'\necho '{\"decision\":\"ALLOW\",\"reason\":\"test\"}'\n"
	if err := os.WriteFile(f.hfBin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return
}

// The receipt is written without following or replacing anything at its path
// (gap G3). The action runs and verifies, the write refuses, and the link target
// is untouched.
func TestDeploymentBoundaryReceiptWriteDoesNotFollowPlantedLink(t *testing.T) {
	f, dec, receipts, target := plantedLinkFixture(t)
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "failed", "RECEIPT_WRITE_FAILED")
	// The action itself succeeded before the receipt failure.
	if res.Data["verification"] != "PASS" {
		t.Fatalf("action did not verify before the receipt failure: %+v", res.Data)
	}
	rev := gitIn(t, f.repo, "rev-parse", "HEAD")
	if tags := gitIn(t, f.repo, "tag", "-l", "howlchangeops/rc-"+rev[:7]); tags == "" {
		t.Fatal("expected release candidate tag was not created")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "victim" {
		t.Fatalf("link target was written through: %q %v", b, err)
	}
	if fi, err := os.Lstat(filepath.Join(receipts, dec.ID+".json")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("planted link was replaced: %v", err)
	}
	for _, e := range mustReadDir(t, receipts) {
		if strings.HasPrefix(e, ".receipt-") {
			t.Fatalf("temporary receipt left behind: %s", e)
		}
	}
}

// In text (non-JSON) mode a RECEIPT_WRITE_FAILED must not be silent, on stderr.
// When an entry already exists at the receipt path (EEXIST, here a planted link,
// in life a concurrent execute's genuine receipt) replay protection is still in
// force, so the operator must be told to inspect it and NOT to remove it.
func TestDeploymentBoundaryReceiptWriteFailureIsLoudInTextMode(t *testing.T) {
	f, dec, _, _ := plantedLinkFixture(t)
	stdout, stderr, exit := f.runSplit("execute", dec.ID)
	if exit != 1 {
		t.Fatalf("exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", exit, stdout, stderr)
	}
	for _, want := range []string{"RECEIPT_WRITE_FAILED", "create_release_candidate", "verification: PASS", "already exists", "replay protection remains in force", "Do NOT remove it", "run twice"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	for _, bad := range []string{"replay protection is lost", "remove whatever"} {
		if strings.Contains(stderr, bad) {
			t.Fatalf("stderr wrongly says %q for an existing entry:\n%s", bad, stderr)
		}
	}
	if strings.Contains(stdout, "RECEIPT_WRITE_FAILED") {
		t.Fatalf("warning leaked to stdout:\n%s", stdout)
	}
}

// JSON mode carries the same distinction in the error message.
func TestDeploymentBoundaryReceiptWriteFailureJSONMessageExistingEntry(t *testing.T) {
	f, dec, _, _ := plantedLinkFixture(t)
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "failed", "RECEIPT_WRITE_FAILED")
	expectMessage(t, res, "already exists")
	if strings.Contains(res.Error.Message, "replay protection is lost") {
		t.Fatalf("message wrongly says replay protection is lost: %s", res.Error.Message)
	}
}

// Nothing was linked (the receipts directory became unwritable after the replay
// check): no receipt exists, so replay protection really is lost, and the
// recovery advice must not involve deleting other entries.
func TestDeploymentBoundaryReceiptWriteFailureNothingLinked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not bind root")
	}
	f, dec, receipts, _ := plantedLinkFixture(t)
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'HowlFrame 0.1.0'; echo 'HFBC format: 1'; exit 0; fi\nchmod 555 '" + receipts + "'\necho '{\"decision\":\"ALLOW\",\"reason\":\"test\"}'\n"
	if err := os.WriteFile(f.hfBin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(receipts, 0755) })
	_, stderr, exit := f.runSplit("execute", dec.ID)
	if exit != 1 {
		t.Fatalf("exit = %d, want 1\n%s", exit, stderr)
	}
	for _, want := range []string{"RECEIPT_WRITE_FAILED", "NO RECEIPT WAS WRITTEN", "replay protection is lost", "verification: PASS"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	for _, bad := range []string{"remove whatever", "Do NOT remove it", "already exists"} {
		if strings.Contains(stderr, bad) {
			t.Fatalf("stderr wrongly contains %q:\n%s", bad, stderr)
		}
	}
}

// writeReceiptNoFollow publishes the file it wrote, not whatever a replaced
// temporary pathname resolves to. A swap between close and link is detected
// (SameFile against the open descriptor), reported as a failure, and the
// published entry is left alone.
func TestWriteReceiptNoFollowDetectsSwappedTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	orig := beforeReceiptLink
	beforeReceiptLink = func(tmp string) {
		if err := os.Remove(tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmp, []byte("attacker"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeReceiptLink = orig })
	err := writeReceiptNoFollow(path, []byte("genuine"))
	if !errors.Is(err, errReceiptNotOurs) {
		t.Fatalf("err = %v, want errReceiptNotOurs", err)
	}
	if b, rerr := os.ReadFile(path); rerr != nil || string(b) != "attacker" {
		t.Fatalf("published entry was disturbed or removed: %q %v", b, rerr)
	}
	for _, n := range mustReadDir(t, dir) {
		if strings.HasPrefix(n, ".receipt-") {
			t.Fatalf("temporary name left behind: %s", n)
		}
	}
}

func mustReadDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A successful execute writes the receipt through the same path; it must
// still exist, be a regular file and parse.
func TestDeploymentBoundaryReceiptWrittenOnSuccess(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-receipt-ok", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	// The action creates an annotated tag, which needs a git identity.
	f.extra = []string{"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@example.com"}
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'HowlFrame 0.1.0'; echo 'HFBC format: 1'; exit 0; fi\necho '{\"decision\":\"ALLOW\",\"reason\":\"test\"}'\n"
	if err := os.WriteFile(f.hfBin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	res, exit := f.run("execute", dec.ID)
	if exit != 0 {
		t.Fatalf("execute: %d %+v", exit, res)
	}
	rp := filepath.Join(f.state, "receipts", dec.ID+".json")
	fi, err := os.Lstat(rp)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("receipt missing or not regular: %v", err)
	}
	var rec ExecutionReceipt
	b, _ := os.ReadFile(rp)
	if json.Unmarshal(b, &rec) != nil || rec.Verification != "PASS" {
		t.Fatalf("bad receipt: %s", b)
	}
	for _, n := range mustReadDir(t, filepath.Dir(rp)) {
		if strings.HasPrefix(n, ".receipt-") {
			t.Fatalf("temporary receipt left behind: %s", n)
		}
	}
}

// Each temporary proposal is removed exactly once, whether the evaluation
// returns or panics, and the file exists while the evaluation runs. A second
// removal by pathname could delete a file another process created at that name.
func TestRunWithTempProposalRemovesExactlyOnce(t *testing.T) {
	var removed []string
	orig := removeTempFile
	removeTempFile = func(p string) error { removed = append(removed, p); return os.Remove(p) }
	t.Cleanup(func() { removeTempFile = orig })
	dir := t.TempDir()

	var seen string
	_, err := runWithTempProposal(dir, "tmp_x-*.json", []byte(`{"a":1}`), func(path string) (map[string]interface{}, error) {
		seen = path
		if b, err := os.ReadFile(path); err != nil || string(b) != `{"a":1}` {
			t.Fatalf("proposal not readable during evaluation: %q %v", b, err)
		}
		return nil, errors.New("evaluation failed")
	})
	if err == nil {
		t.Fatal("expected the evaluation error back")
	}
	if len(removed) != 1 || removed[0] != seen {
		t.Fatalf("removals on return: %v, want exactly [%s]", removed, seen)
	}
	if _, err := os.Lstat(seen); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file left behind: %v", err)
	}

	removed = nil
	func() {
		defer func() { _ = recover() }()
		runWithTempProposal(dir, "tmp_x-*.json", []byte(`{}`), func(path string) (map[string]interface{}, error) {
			seen = path
			panic("boom")
		})
	}()
	if len(removed) != 1 || removed[0] != seen {
		t.Fatalf("removals on panic: %v, want exactly [%s]", removed, seen)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

// Rollback verifies the decision digest exactly as approve and execute do
// (gap G8, fixed). An edited decision is refused before any tag lookup, rollback
// proposal, policy run or tag mutation, even when a candidate tag matching the
// edited revision exists.
func TestDeploymentBoundaryRollbackRefusesModifiedDecision(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-rollback-edited", "create_release_candidate", "testrepo")
	stored := dec.Digest
	dec.Evidence.Revision = strings.Repeat("c", 40) // covered by the digest; valid length
	if computeDecisionDigest(dec) == stored {
		t.Fatal("fixture error: edit does not change the decision digest")
	}
	f.putDecision(dec) // stored digest is now stale
	// A tag named for the edited revision, so an unverified rollback would
	// proceed past the tag check.
	gitIn(t, f.repo, "tag", "howlchangeops/rc-"+strings.Repeat("c", 7))
	gitIn(t, f.repo, "tag", "-a", "unrelated/keep", "-m", "unrelated")
	dir := filepath.Join(f.state, "receipts")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, dec.ID+".json"), []byte(`{"verification":"PASS"}`), 0644); err != nil {
		t.Fatal(err)
	}
	res, exit := f.run("rollback", dec.ID)
	f.expectRefusal(res, exit, "denied", "DECISION_MODIFIED")
	f.assertNoSideEffects() // no new decision, approval, receipt or tag change; policy never ran
	if got := gitIn(t, f.repo, "tag", "-l"); !strings.Contains(got, "howlchangeops/rc-"+strings.Repeat("c", 7)) || !strings.Contains(got, "unrelated/keep") {
		t.Fatalf("tags were deleted: %q", got)
	}
}

// A failed policy evaluation exits through die(), which skips deferred
// cleanup; the temporary proposal file must still be removed (G9, same root
// cause in execute and rollback), but only after the policy has read it. The
// fake policy logs the proposal's contents at evaluation time, so premature
// removal, or evaluating some other file, fails these tests.
func TestDeploymentBoundaryEvaluationErrorLeavesNoTempProposal(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	t.Run("execute", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-evalerr", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, nil)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "failed", "EVALUATION_ERROR")
		f.assertStateUnchanged()
		if left := f.tempEntries(); len(left) != 0 {
			t.Fatalf("temp files left behind: %v", left)
		}
		f.assertEvaluatedProposal("create_release_candidate", "testrepo")
	})
	t.Run("rollback", func(t *testing.T) {
		f := newRollbackReadyFixture(t, bin)
		res, exit := f.run("rollback", "decision-rb-evalerr")
		f.expectRefusal(res, exit, "failed", "EVALUATION_ERROR")
		f.assertStateUnchanged()
		if left := f.tempEntries(); len(left) != 0 {
			t.Fatalf("temp files left behind: %v", left)
		}
		f.assertEvaluatedProposal("rollback_release_candidate", "testrepo")
	})
}

// newRollbackReadyFixture holds an executed (PASS receipt) release-candidate
// decision whose candidate tag exists, so rollback reaches the policy.
func newRollbackReadyFixture(t *testing.T, bin string) *boundaryFixture {
	t.Helper()
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-rb-evalerr", "create_release_candidate", "testrepo")
	rev := gitIn(t, f.repo, "rev-parse", "HEAD")
	gitIn(t, f.repo, "tag", "howlchangeops/rc-"+rev[:7])
	dir := filepath.Join(f.state, "receipts")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, dec.ID+".json"), []byte(`{"verification":"PASS"}`), 0644); err != nil {
		t.Fatal(err)
	}
	return f
}

// gatherEvidence can panic on a short revision (gap G6, still open). A panic in
// rollback must not leave a temporary proposal behind. The deferred removal is
// what covers panics; creating the file only after evidence is gathered is
// extra protection. A fake git
// reports a 3-character HEAD to force the panic; all other git calls pass through.
func TestDeploymentBoundaryRollbackPanicLeavesNoTempProposal(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newRollbackReadyFixture(t, bin)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}
	dir := filepath.Join(f.home, "fakegit")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = rev-parse ] && [ \"$2\" = HEAD ]; then echo abc; exit 0; fi\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	f.extra = []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")}
	out, exit := f.runText("rollback", "decision-rb-evalerr")
	if exit == 0 || !strings.Contains(out, "panic") {
		t.Fatalf("expected the short-revision panic: exit %d, output %q", exit, out)
	}
	if left := f.tempEntries(); len(left) != 0 {
		t.Fatalf("temp files left behind after a panic: %v", left)
	}
	f.assertStateUnchanged()
}

// Proposals live under unique names (os.CreateTemp), so concurrent runs cannot
// replace or delete each other's file. Entries already sitting at the old fixed
// names (regular file, directory, symlink) must be neither read, followed,
// replaced nor removed: the policy must evaluate this run's own proposal.
func TestDeploymentBoundaryTempProposalIgnoresOldFixedNames(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	kinds := []struct {
		name, temp, action string
		setup              func(t *testing.T) (*boundaryFixture, string)
	}{
		{"execute", "tmp_proposal.json", "create_release_candidate", func(t *testing.T) (*boundaryFixture, string) {
			f := newBoundaryFixture(t, bin, "", nil)
			dec := f.writeDecision("decision-fixed-name", "create_release_candidate", "testrepo")
			f.putApproval(dec, nil, nil)
			return f, dec.ID
		}},
		{"rollback", "tmp_rollback_proposal.json", "rollback_release_candidate", func(t *testing.T) (*boundaryFixture, string) {
			return newRollbackReadyFixture(t, bin), "decision-rb-evalerr"
		}},
	}
	for _, k := range kinds {
		k := k
		for _, shape := range []string{"regular file", "directory", "symlink"} {
			shape := shape
			t.Run(k.name+"/"+shape, func(t *testing.T) {
				f, id := k.setup(t)
				planted := filepath.Join(f.state, k.temp)
				victim := filepath.Join(f.root, "victim.txt")
				foreign := `{"action":"foreign_action","repo":"foreign_repo"}`
				switch shape {
				case "regular file":
					if err := os.WriteFile(planted, []byte(foreign), 0644); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(planted, 0755); err != nil { // empty: os.Remove would delete it
						t.Fatal(err)
					}
				case "symlink":
					if err := os.WriteFile(victim, []byte(foreign), 0644); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(victim, planted); err != nil {
						t.Fatal(err)
					}
				}
				res, exit := f.run(k.name, id)
				f.expectRefusal(res, exit, "failed", "EVALUATION_ERROR") // reached the (failing) fake policy
				f.assertStateUnchanged()
				f.assertEvaluatedProposal(k.action, "testrepo")
				fi, err := os.Lstat(planted)
				if err != nil {
					t.Fatalf("planted %s was removed: %v", shape, err)
				}
				switch shape {
				case "regular file":
					if b, _ := os.ReadFile(planted); string(b) != foreign {
						t.Fatalf("planted file was rewritten: %q", b)
					}
				case "directory":
					if !fi.IsDir() {
						t.Fatal("planted directory was replaced")
					}
				case "symlink":
					if fi.Mode()&os.ModeSymlink == 0 {
						t.Fatal("planted symlink was replaced")
					}
					if b, _ := os.ReadFile(victim); string(b) != foreign {
						t.Fatalf("symlink target was written: %q", b)
					}
				}
				if left := f.tempEntries(); len(left) != 1 || left[0] != k.temp {
					t.Fatalf("unexpected temp entries: %v", left)
				}
			})
		}
	}
}

// If the temporary proposal cannot be created, the command fails before the
// policy runs. A read-only state directory forces the failure; skipped as root,
// where permissions do not apply.
func TestDeploymentBoundaryProposalWriteFailureRefusesBeforePolicy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not bind root")
	}
	bin := buildFakePolicyBinary(t)
	lock := func(t *testing.T, f *boundaryFixture) {
		if err := os.Chmod(f.state, 0555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(f.state, 0755) })
	}
	t.Run("execute", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-writefail", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil, nil)
		lock(t, f)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "failed", "PROPOSAL_WRITE_FAILED")
		f.assertNoSideEffects()
	})
	t.Run("rollback", func(t *testing.T) {
		f := newRollbackReadyFixture(t, bin)
		lock(t, f)
		res, exit := f.run("rollback", "decision-rb-evalerr")
		f.expectRefusal(res, exit, "failed", "PROPOSAL_WRITE_FAILED")
		f.assertNoSideEffects()
	})
}

// Every temporary-file removal must go through removeTemp, which reports a
// failed removal on stderr (a bare os.Remove would discard the error), and each
// temporary proposal has exactly one removal: the defer in runWithTempProposal,
// plus the cleanup of a partial file inside writeTempProposal itself (before any
// path is returned). Source guard, since these are hard to provoke from a test.
func TestTempProposalCleanupNeverDiscardsErrors(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "func removeTemp(")
	if start < 0 {
		t.Fatal("removeTemp not found")
	}
	end := start + strings.Index(text[start:], "\n}\n")
	for _, name := range []string{"os.Remove(", "os.RemoveAll(", "removeTempFile("} {
		for off := 0; ; {
			i := strings.Index(text[off:], name)
			if i < 0 {
				break
			}
			pos := off + i
			if pos < start || pos > end {
				line := 1 + strings.Count(text[:pos], "\n")
				t.Errorf("main.go:%d calls %s outside removeTemp", line, name)
			}
			off = pos + len(name)
		}
	}
	if strings.Contains(text, "os.Chmod(") {
		t.Errorf("main.go chmods a path by name; set the mode on the open file (File.Chmod) so only link(2) acts by pathname")
	}
	if n := strings.Count(text, "removeTempProposal(") - strings.Count(text, "func removeTempProposal("); n != 2 {
		t.Errorf("removeTempProposal has %d call sites, want 2 (writeTempProposal partial-file cleanup and the single defer in runWithTempProposal)", n)
	}
	if n := strings.Count(text, "defer removeTempProposal("); n != 1 {
		t.Errorf("%d deferred temp-proposal removals, want exactly 1", n)
	}
}

// A symlink at the receipt path is refused even when it points at a readable,
// valid receipt: the receipt write must never follow a link (gap G3).
func TestDeploymentBoundaryExecuteRefusesLiveReceiptSymlink(t *testing.T) {
	bin := buildFakePolicyBinary(t)
	f := newBoundaryFixture(t, bin, "", nil)
	dec := f.writeDecision("decision-live-receipt-link", "create_release_candidate", "testrepo")
	f.putApproval(dec, nil, nil)
	if err := os.MkdirAll(filepath.Join(f.state, "receipts"), 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.root, "real-receipt.json")
	body := []byte(`{"verification":"PASS"}`)
	if err := os.WriteFile(target, body, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(f.state, "receipts", dec.ID+".json")); err != nil {
		t.Fatal(err)
	}
	res, exit := f.run("execute", dec.ID)
	f.expectRefusal(res, exit, "denied", "RECEIPT_UNREADABLE")
	f.assertNoSideEffects()
	if b, err := os.ReadFile(target); err != nil || string(b) != string(body) {
		t.Fatalf("link target changed: %q %v", b, err)
	}
}

// A caller's git repository overrides must not leak into the fixtures, and the
// caller's repository must not be touched.
func TestDeploymentBoundaryFixtureIgnoresInheritedGitEnvironment(t *testing.T) {
	bin := buildBoundaryBinary(t)
	decoy := filepath.Join(t.TempDir(), "decoy")
	if err := os.MkdirAll(decoy, 0755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, decoy, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(decoy, "a.txt"), []byte("decoy\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, decoy, "add", ".")
	gitIn(t, decoy, "commit", "-m", "decoy")
	state := func() string {
		return gitIn(t, decoy, "rev-parse", "HEAD") + "|" + gitIn(t, decoy, "status", "--porcelain", "--ignored") + "|" + gitIn(t, decoy, "for-each-ref") + "|" + gitIn(t, decoy, "log", "--oneline")
	}
	before := state()

	t.Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
	t.Setenv("GIT_WORK_TREE", decoy)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(decoy, ".git", "index"))
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(decoy, ".git", "objects"))
	t.Setenv("GIT_COMMON_DIR", filepath.Join(decoy, ".git"))
	t.Setenv("GIT_NAMESPACE", "leak")

	f := newBoundaryFixture(t, bin, "", nil)
	fixtureHead := gitIn(t, f.repo, "rev-parse", "HEAD")
	if out, exit := f.runText("validate", "testrepo"); exit != 0 {
		t.Fatalf("validate: %d %s", exit, out)
	}
	matches, _ := filepath.Glob(filepath.Join(f.state, "evidence_*.json"))
	if len(matches) != 1 {
		t.Fatalf("evidence files: %v", matches)
	}
	data, _ := os.ReadFile(matches[0])
	if !strings.Contains(string(data), fixtureHead) {
		t.Fatalf("evidence is not bound to the fixture revision %s", fixtureHead)
	}
	gitIn(t, f.repo, "tag", "fixture-tag")
	if got := state(); got != before {
		t.Fatalf("the caller's repository changed:\nbefore %s\nafter  %s", before, got)
	}
	if got := gitIn(t, f.repo, "tag", "-l"); got != "fixture-tag" {
		t.Fatalf("fixture tags = %q", got)
	}
}
