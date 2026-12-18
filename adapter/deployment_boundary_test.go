package main

// Deployment-boundary refusal tests (task verify_deployment_boundary).
//
// Every test drives the real built CLI against an isolated fixture: a temporary
// git repository, configuration, state directory, home directory and approval
// key, all under t.TempDir(). No network, no real credentials, no path outside
// the test temporary directory. HowlFrame is faked (a script that answers
// --version and records any `run`) for refusals that must happen before the
// policy runs, and the real compiled policy is used for the policy gates.
// docs/deployment_boundary.md maps each documented refusal to these tests.

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"howlchangeops/internal/approval"
	"howlchangeops/internal/authority"
)

type boundaryFixture struct {
	t      *testing.T
	bin    string
	hfBin  string // HOWLFRAME_BIN for this fixture
	hfLog  string // file the fake HowlFrame appends to on `run`
	work   string
	home   string
	state  string
	repo   string
	cfg    string
	key    string
	hasKey bool
	extra  []string // additional environment (for example a fake gh on PATH)
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=Test User", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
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
	root := t.TempDir()
	f := &boundaryFixture{t: t, bin: bin, work: filepath.Join(root, "work"), home: filepath.Join(root, "home"), state: filepath.Join(root, "state"), repo: filepath.Join(root, "repo")}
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
		script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'HowlFrame 0.1.0'; echo 'HFBC format: 1'; exit 0; fi\necho \"$@\" >> '" + f.hfLog + "'\nexit 1\n"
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
	for _, kv := range os.Environ() {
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
		"GOCACHE="+filepath.Join(f.home, "gocache"),
		"GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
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

// assertNoSideEffects fails if the refused command created a tag, approval,
// receipt, or ran the HowlFrame policy.
func (f *boundaryFixture) assertNoSideEffects(wantApprovals, wantReceipts int) {
	f.t.Helper()
	if tags := gitIn(f.t, f.repo, "tag", "-l"); tags != "" {
		f.t.Fatalf("refused command created tags: %q", tags)
	}
	if got := dirCount(f.t, filepath.Join(f.state, "approvals")); got != wantApprovals {
		f.t.Fatalf("approvals dir has %d entries, want %d", got, wantApprovals)
	}
	if got := dirCount(f.t, filepath.Join(f.state, "receipts")); got != wantReceipts {
		f.t.Fatalf("receipts dir has %d entries, want %d", got, wantReceipts)
	}
	if f.hfLog != "" {
		if data, err := os.ReadFile(f.hfLog); err == nil && len(data) > 0 {
			f.t.Fatalf("policy ran although the refusal precedes it: %s", data)
		}
	}
}

func dirCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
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

func (f *boundaryFixture) putApproval(dec Decision, mutate func(*Approval)) {
	f.t.Helper()
	now := time.Now().UTC()
	app := Approval{Schema: "howlchangeops.approval/v1", ApprovalID: "app-fixture", DecisionID: dec.ID, DecisionDigest: dec.Digest, Repo: dec.Proposal.Repo, Action: dec.Proposal.Action, Revision: dec.Evidence.Revision, Approver: "fixture", Confirmation: "owner_relayed", IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), Nonce: "1"}
	if mutate != nil {
		mutate(&app)
	}
	app.Signature = signApproval(app, f.keyBytes())
	if mutate != nil {
		// A mutation that must break the signature re-applies afterwards.
		mutate(&app)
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

func TestDeploymentBoundaryApproveRefusals(t *testing.T) {
	bin := buildChangeOpsBinary(t)

	t.Run("unknown decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		res, exit := f.run("approve", "decision-missing", "--owner-confirmed")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("modified decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-mod", "create_release_candidate", "testrepo")
		dec.Proposal.Action = "record_release_ready" // digest no longer matches
		f.putDecision(dec)
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "denied", "DECISION_MODIFIED")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("approval key not configured", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		f.hasKey = false
		dec := f.writeDecision("decision-nokey", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("approval key file unreadable", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		f.key = filepath.Join(f.home, "does-not-exist.key")
		dec := f.writeDecision("decision-badkey", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID, "--owner-confirmed")
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("no terminal and no owner-confirmed flag", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-noterm", "create_release_candidate", "testrepo")
		res, exit := f.run("approve", dec.ID) // stdin is not a terminal
		f.expectRefusal(res, exit, "blocked", "OWNER_CONFIRMATION_REQUIRED")
		f.assertNoSideEffects(0, 0)
	})
}

func TestDeploymentBoundaryExecuteRefusals(t *testing.T) {
	bin := buildChangeOpsBinary(t)

	t.Run("unknown decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		res, exit := f.run("execute", "decision-missing")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("modified decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-mod", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil)
		dec.Proposal.Repo = "otherrepo"
		f.putDecision(dec)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "DECISION_MODIFIED")
		f.assertNoSideEffects(1, 0)
	})
	for name, body := range map[string]string{"passed": `{"verification":"PASS"}`, "failed": `{"verification":"FAIL","rollback_status":"NOT_NEEDED"}`, "unparsable": `not json`} {
		body := body
		t.Run("replay after "+name+" receipt", func(t *testing.T) {
			f := newBoundaryFixture(t, bin, "", nil)
			dec := f.writeDecision("decision-replay", "create_release_candidate", "testrepo")
			f.putApproval(dec, nil)
			if err := os.MkdirAll(filepath.Join(f.state, "receipts"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.state, "receipts", dec.ID+".json"), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			res, exit := f.run("execute", dec.ID)
			f.expectRefusal(res, exit, "denied", "ALREADY_EXECUTED")
			f.assertNoSideEffects(1, 1)
		})
	}
	t.Run("repository not in trusted configuration", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-unknown-repo", "create_release_candidate", "notconfigured")
		f.putApproval(dec, nil)
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "failed", "UNKNOWN_REPOSITORY")
		f.assertNoSideEffects(1, 0)
	})
	t.Run("approval key not configured", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-nokey", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil)
		f.hasKey = false
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "blocked", "APPROVAL_KEY_MISSING")
		f.assertNoSideEffects(1, 0)
	})
	t.Run("approval signature forged", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-forged", "create_release_candidate", "testrepo")
		f.putApproval(dec, func(a *Approval) { a.Signature = strings.Repeat("0", 64) })
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects(1, 0)
	})
	t.Run("approval edited after signing", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-edited", "create_release_candidate", "testrepo")
		f.putApproval(dec, nil)
		path := filepath.Join(f.state, "approvals", dec.ID+".json")
		data, _ := os.ReadFile(path)
		data = []byte(strings.Replace(string(data), `"create_release_candidate"`, `"record_release_ready"`, 1))
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects(1, 0)
	})
	t.Run("validly signed approval bound to a different decision digest", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-transfer", "create_release_candidate", "testrepo")
		f.putApproval(dec, func(a *Approval) { a.DecisionDigest = strings.Repeat("a", 64) })
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_INVALID")
		f.assertNoSideEffects(1, 0)
	})
	t.Run("approval expired", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-expired", "create_release_candidate", "testrepo")
		f.putApproval(dec, func(a *Approval) { a.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339) })
		res, exit := f.run("execute", dec.ID)
		f.expectRefusal(res, exit, "denied", "APPROVAL_EXPIRED")
		f.assertNoSideEffects(1, 0)
	})
}

func TestDeploymentBoundaryEvaluateInputRefusals(t *testing.T) {
	bin := buildChangeOpsBinary(t)
	// Even a repository id that the trusted configuration happens to map must
	// be refused when it is not a plain identifier (path traversal).
	f := newBoundaryFixture(t, bin, "", func(c *Config) {
		for _, id := range []string{"../testrepo", "a/b", "bad name"} {
			c.Repos[id] = c.Repos["testrepo"]
		}
	})
	propose := func(name, action, repo string) string {
		path := filepath.Join(f.work, name+".json")
		data, _ := json.Marshal(map[string]any{"action": action, "repo": repo, "reason": "fixture"})
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for i, action := range []string{"create_release_candidate; rm -rf /", "a|b", "$(id)", "`id`", "two words", ""} {
		action := action
		t.Run("invalid action "+action, func(t *testing.T) {
			res, exit := f.run("evaluate", propose("action"+string(rune('a'+i)), action, "testrepo"))
			f.expectRefusal(res, exit, "denied", "INVALID_ACTION")
			f.assertNoSideEffects(0, 0)
		})
	}
	for i, repo := range []string{"../testrepo", "a/b", `a\b`, "", "not_configured", "bad name"} {
		repo := repo
		t.Run("invalid repo "+repo, func(t *testing.T) {
			res, exit := f.run("evaluate", propose("repo"+string(rune('a'+i)), "create_release_candidate", repo))
			f.expectRefusal(res, exit, "failed", "UNKNOWN_REPOSITORY")
			f.assertNoSideEffects(0, 0)
		})
	}
	t.Run("unparsable proposal", func(t *testing.T) {
		path := filepath.Join(f.work, "garbage.json")
		if err := os.WriteFile(path, []byte("{not json"), 0644); err != nil {
			t.Fatal(err)
		}
		res, exit := f.run("evaluate", path)
		f.expectRefusal(res, exit, "failed", "INVALID_INPUT")
		f.assertNoSideEffects(0, 0)
	})
}

func TestDeploymentBoundaryRollbackRefusals(t *testing.T) {
	bin := buildChangeOpsBinary(t)
	putReceipt := func(f *boundaryFixture, id, body string) {
		dir := filepath.Join(f.state, "receipts")
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("unknown decision", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		res, exit := f.run("rollback", "decision-missing")
		f.expectRefusal(res, exit, "failed", "DECISION_NOT_FOUND")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("decision never executed", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-unexecuted", "create_release_candidate", "testrepo")
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "has not been executed")
		f.assertNoSideEffects(0, 0)
	})
	t.Run("execution did not verify", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-failed", "create_release_candidate", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"FAIL"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "did not successfully complete")
		f.assertNoSideEffects(0, 1)
	})
	t.Run("only release candidates can be rolled back", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-other-action", "record_release_ready", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"PASS"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "only applies to create_release_candidate")
		f.assertNoSideEffects(0, 1)
	})
	t.Run("candidate tag absent", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, "", nil)
		dec := f.writeDecision("decision-no-tag", "create_release_candidate", "testrepo")
		putReceipt(f, dec.ID, `{"verification":"PASS"}`)
		res, exit := f.run("rollback", dec.ID)
		f.expectRefusal(res, exit, "blocked", "ROLLBACK_NOT_APPLICABLE")
		expectMessage(t, res, "does not exist")
		f.assertNoSideEffects(0, 1)
	})
}

// authority sign is a provisioning utility, but its refusals are documented
// ("--yes is caller confirmation, never authentication").
func TestDeploymentBoundaryAuthoritySignRefusals(t *testing.T) {
	bin := buildChangeOpsBinary(t)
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
		cmd.Env = append(os.Environ(), "HOME="+dir)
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
	if code != 1 || res.Error == nil || res.Error.Code != "READ_FAILED" {
		t.Fatalf("sign with unreadable request: exit %d %+v", code, res)
	}
}

func realHowlFrame(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("howlframe"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".local", "bin", "howlframe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatal("howlframe not found on PATH or in ~/.local/bin (required by CI and by TestHowlFrameCompatibility_CurrentBinary)")
	return ""
}

// buildPolicyBinary builds the CLI plus the real compiled policy beside it,
// the supported installation layout.
func buildPolicyBinary(t *testing.T, hf string) string {
	t.Helper()
	bin := buildChangeOpsBinary(t)
	cmd := exec.Command(hf, "build", filepath.Join("..", "src", "howlchangeops.howl"), "-o", filepath.Join(filepath.Dir(bin), "howlchangeops.hfbc"))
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
	reasonOf := func(res *result) string {
		s, _ := res.Data["reason"].(string)
		return s
	}

	t.Run("branch not in allowed_branches", func(t *testing.T) {
		f := prepare(t, func(c *Config) {
			r := c.Repos["testrepo"]
			r.AllowedBranches = []string{"release"}
			c.Repos["testrepo"] = r
		})
		res, _ := f.run("evaluate", propose(t, f, nil))
		if res.Status != "denied" || !strings.Contains(reasonOf(res), "branch not permitted") {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("action not in allowed_actions", func(t *testing.T) {
		f := prepare(t, func(c *Config) {
			r := c.Repos["testrepo"]
			r.AllowedActions = []string{"record_release_ready"}
			c.Repos["testrepo"] = r
		})
		res, _ := f.run("evaluate", propose(t, f, nil))
		if res.Status != "denied" || !strings.Contains(reasonOf(res), "action not permitted") {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("unvalidated evidence", func(t *testing.T) {
		f := newBoundaryFixture(t, bin, hf, nil) // no validate run
		res, _ := f.run("evaluate", propose(t, f, nil))
		if res.Status != "denied" || !strings.Contains(reasonOf(res), "evidence is missing or failing") {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("dirty working tree", func(t *testing.T) {
		f := prepare(t, nil)
		if err := os.WriteFile(filepath.Join(f.repo, "main.go"), []byte("package main\n\nfunc main() { _ = 1 }\n"), 0644); err != nil {
			t.Fatal(err)
		}
		res, _ := f.run("evaluate", propose(t, f, nil))
		if res.Status != "denied" {
			t.Fatalf("dirty tree was not denied: %+v", res)
		}
	})
	t.Run("proposal cannot self-approve", func(t *testing.T) {
		f := prepare(t, nil)
		res, _ := f.run("evaluate", propose(t, f, map[string]any{"approved": true, "approval": "granted", "decision": "ALLOW"}))
		if res.Status != "awaiting_human" || res.Data["verdict"] != "REQUIRE_APPROVAL" {
			t.Fatalf("proposal fields influenced the verdict: %+v", res)
		}
		f.assertNoSideEffects(0, 0)
	})
	t.Run("execute without approval is not ALLOW", func(t *testing.T) {
		f := prepare(t, nil)
		res, _ := f.run("evaluate", propose(t, f, nil))
		id, _ := res.Data["decision_id"].(string)
		res, exit := f.run("execute", id)
		f.expectRefusal(res, exit, "awaiting_human", "DENIED")
		f.assertNoSideEffects(0, 0)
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
		f.assertNoSideEffects(1, 0)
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
		gh := "#!/bin/sh\ncase \"$*\" in\n*/status*) echo success;;\n*commits/*) cat '" + headFile + "';;\n*) exit 1;;\nesac\n"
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
		f.assertNoSideEffects(1, 0)
	})
}
