package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func TestCliDirLabel(t *testing.T) {
	cases := map[string][]string{
		"asklumia-service":     {"code://asklumia-service"},
		"example.com-path-x-1": {"https://example.com/path?x=1"},
		"scan":                 {},
		"127.0.0.1:8001":       {"http://127.0.0.1:8001"},
		"app.site.com":         {"https://www.app.site.com"},
	}
	for want, targets := range cases {
		if got := cliDirLabel(targets); got != want {
			t.Errorf("cliDirLabel(%v) = %q, want %q", targets, got, want)
		}
	}
	if got := cliDirLabel([]string{strings.Repeat("a/", 40) + "toolongtarget"}); len(got) > 40 {
		t.Errorf("cliDirLabel did not cap length: %q (%d)", got, len(got))
	}
}

func TestCliCommas(t *testing.T) {
	cases := map[int]string{
		0:          "0",
		7:          "7",
		912:        "912",
		1024:       "1,024",
		44010000:   "44,010,000",
		2147483647: "2,147,483,647",
	}
	for n, want := range cases {
		if got := cliCommas(n); got != want {
			t.Errorf("cliCommas(%d) = %q, want %q", n, got, want)
		}
	}
}

// writeCliCheckpoint fabricates a checkpoint pair in dir the way a real run
// leaves them: execution.json plus an optional terminal outcome and budget.
func writeCliCheckpoint(t *testing.T, dir string, terminal *struct {
	Aborted bool   `json:"aborted"`
	Reason  string `json:"reason,omitempty"`
}, iterations int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"version":    1,
		"scan_id":    "cli-x",
		"agent_id":   "",
		"updated_at": time.Now().UTC(),
		"state":      map[string]any{"iteration": 3},
		"terminal":   terminal,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "execution.json"), raw, 0o600); err != nil {
		t.Fatalf("write execution.json: %v", err)
	}
	if iterations > 0 {
		budget, _ := json.Marshal(map[string]any{
			"version": 1, "scan_id": "cli-x", "iterations": iterations,
			"tool_calls": 12, "tokens": 44010000, "started_at": time.Now().UTC(),
		})
		if err := os.WriteFile(filepath.Join(dir, "execution-budget.json"), budget, 0o600); err != nil {
			t.Fatalf("write budget: %v", err)
		}
	}
}

func TestCliScanContextResumeAndFresh(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	targets := []string{"code://resume-me"}

	// 1. Fresh run with no prior checkpoint: deterministic dir + stable ID.
	sctx := cliScanContext(cfg, targets, false)
	if !strings.HasPrefix(sctx.ID, "cli-resume-me-") {
		t.Fatalf("scan ID %q does not derive from target", sctx.ID)
	}
	if !strings.Contains(sctx.ScanDir, filepath.Join("cli-scans", "resume-me-")) {
		t.Fatalf("scan dir %q not under cli-scans/<slug>-<hash>", sctx.ScanDir)
	}
	resumeDir := sctx.ScanDir
	scanctx.Deactivate(sctx.ID)
	sctx.Close()

	// 2. Interrupted checkpoint (no terminal outcome): same dir must be reused.
	writeCliCheckpoint(t, resumeDir, nil, 42)
	sctx = cliScanContext(cfg, targets, false)
	if sctx.ScanDir != resumeDir {
		t.Fatalf("interrupted scan moved: got %q, want %q", sctx.ScanDir, resumeDir)
	}
	scanctx.Deactivate(sctx.ID)
	sctx.Close()

	// 3. Terminal checkpoint: rerunning must start a NEW folder, not replay.
	term := struct {
		Aborted bool   `json:"aborted"`
		Reason  string `json:"reason,omitempty"`
	}{Aborted: false}
	raw, err := json.Marshal(map[string]any{
		"version": 1, "scan_id": "cli-resume-me-x",
		"agent_id": "", "updated_at": time.Now().UTC(),
		"state": map[string]any{"iteration": 99}, "terminal": term,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(resumeDir, "execution.json"), raw, 0o600); err != nil {
		t.Fatalf("rewrite execution.json: %v", err)
	}
	sctx = cliScanContext(cfg, targets, false)
	if sctx.ScanDir == resumeDir {
		t.Fatal("finished scan was resumed instead of starting fresh")
	}
	scanctx.Deactivate(sctx.ID)
	sctx.Close()

	// 4. --fresh always creates a new timestamped folder.
	sctx = cliScanContext(cfg, targets, true)
	if sctx.ScanDir == resumeDir {
		t.Fatal("--fresh reused the previous folder")
	}
	scanctx.Deactivate(sctx.ID)
	sctx.Close()
}

func TestCliTerminalOutcomeProbe(t *testing.T) {
	dir := t.TempDir()
	if got := cliTerminalOutcome(dir); got != "" {
		t.Fatalf("empty dir = %q, want \"\"", got)
	}
	// Malformed JSON must read as "not terminal", never as finished.
	if err := os.WriteFile(filepath.Join(dir, "execution.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := cliTerminalOutcome(dir); got != "" {
		t.Fatalf("corrupt checkpoint = %q, want \"\"", got)
	}
	writeCliCheckpoint(t, dir, nil, 0)
	if got := cliTerminalOutcome(dir); got != "" {
		t.Fatalf("interrupted checkpoint = %q, want \"\"", got)
	}
	term := struct {
		Aborted bool   `json:"aborted"`
		Reason  string `json:"reason,omitempty"`
	}{Aborted: true, Reason: "provider_wait_exhausted"}
	raw, _ := json.Marshal(map[string]any{
		"version": 1, "scan_id": "cli-x", "terminal": term, "state": map[string]any{},
	})
	if err := os.WriteFile(filepath.Join(dir, "execution.json"), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := cliTerminalOutcome(dir)
	if !strings.Contains(got, "stopped") || !strings.Contains(got, "provider_wait_exhausted") {
		t.Fatalf("aborted terminal = %q, want stopped + reason", got)
	}
	term.Aborted, term.Reason = false, ""
	raw, _ = json.Marshal(map[string]any{
		"version": 1, "scan_id": "cli-x", "terminal": term, "state": map[string]any{},
	})
	if err := os.WriteFile(filepath.Join(dir, "execution.json"), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := cliTerminalOutcome(dir); got != "finished" {
		t.Fatalf("finished terminal = %q, want finished", got)
	}
}

func TestCliResumeDetail(t *testing.T) {
	dir := t.TempDir()
	if got := cliResumeDetail(dir); got != "" {
		t.Fatalf("no budget file = %q, want \"\"", got)
	}
	writeCliCheckpoint(t, dir, nil, 188)
	got := cliResumeDetail(dir)
	if !strings.Contains(got, "iteration 188") || !strings.Contains(got, "44,010,000") {
		t.Fatalf("cliResumeDetail = %q, want iteration + token detail", got)
	}
}
