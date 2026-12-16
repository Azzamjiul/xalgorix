// Package tui provides the interactive terminal UI using Bubbletea + Lipgloss.
package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// ─── Color Palette ────────────────────────────────────────────────────────────

var (
	cyan       = lipgloss.Color("#06b6d4")
	cyanLight  = lipgloss.Color("#22d3ee")
	cyanBright = lipgloss.Color("#67e8f9")
	dimText    = lipgloss.Color("#525252")
	brightText = lipgloss.Color("#fafaf9")
	mutedText  = lipgloss.Color("#a3a3a3")
	red        = lipgloss.Color("#ef4444")
	orange     = lipgloss.Color("#ea580c")
	amber      = lipgloss.Color("#d97706")
	green      = lipgloss.Color("#22c55e")
	blue       = lipgloss.Color("#3b82f6")
)

// ─── Styles ───────────────────────────────────────────────────────────────────

var (
	bannerStyle = lipgloss.NewStyle().Foreground(cyan).Bold(true)
	titleStyle  = lipgloss.NewStyle().Foreground(cyanLight).Bold(true)
	toolStyle   = lipgloss.NewStyle().Foreground(cyanBright)
	errorStyle  = lipgloss.NewStyle().Foreground(red)
	dimStyle    = lipgloss.NewStyle().Foreground(dimText)
	brightStyle = lipgloss.NewStyle().Foreground(brightText)
	statusStyle = lipgloss.NewStyle().Foreground(cyan).Bold(true)
	headerStyle = lipgloss.NewStyle().
			Foreground(brightText).
			Bold(true).
			Padding(0, 1).
			Background(lipgloss.Color("#0e3a4a"))
)

// ─── Banner ───────────────────────────────────────────────────────────────────

const Banner = `
 ██╗  ██╗ █████╗ ██╗      ██████╗  ██████╗ ██████╗ ██╗██╗  ██╗
 ╚██╗██╔╝██╔══██╗██║     ██╔════╝ ██╔═══██╗██╔══██╗██║╚██╗██╔╝
  ╚███╔╝ ███████║██║     ██║  ███╗██║   ██║██████╔╝██║ ╚███╔╝
  ██╔██╗ ██╔══██║██║     ██║   ██║██║   ██║██╔══██╗██║ ██╔██╗
 ██╔╝ ██╗██║  ██║███████╗╚██████╔╝╚██████╔╝██║  ██║██║██╔╝ ██╗
 ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝`

// ─── Messages ─────────────────────────────────────────────────────────────────

type agentEventMsg agent.Event
type tickMsg struct{}
type splashDoneMsg struct{}

// ─── Model ────────────────────────────────────────────────────────────────────

// Model is the Bubbletea model for the TUI.
type Model struct {
	cfg         *config.Config
	targets     []string
	instruction string
	width       int
	height      int

	// State
	showSplash   bool
	splashPhase  int
	chatLog      []string
	vulnCount    int
	toolCount    int
	iterCount    int
	agentRunning bool
	finished     bool

	// Agent
	events chan agent.Event
	ag     *agent.Agent
}

// NewModel creates a new TUI model.
func NewModel(cfg *config.Config, targets []string, instruction string) Model {
	return Model{
		cfg:         cfg,
		targets:     targets,
		instruction: instruction,
		showSplash:  true,
		chatLog:     []string{},
	}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(
		tea.SetWindowTitle("Xalgorix"),
		tick(),
	)
}

func tick() tea.Cmd {
	return tea.Tick(50*time.Millisecond, func(t time.Time) tea.Msg {
		return tickMsg{}
	})
}

// ─── Update ───────────────────────────────────────────────────────────────────

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "ctrl+q":
			if m.ag != nil {
				m.ag.Stop()
			}
			return m, tea.Quit
		case "esc":
			if m.ag != nil && m.agentRunning {
				m.ag.Stop()
				m.agentRunning = false
				m.chatLog = append(m.chatLog, errorStyle.Render("  ⛔ Agent stopped by user"))
			}
		}

	case tickMsg:
		if m.showSplash {
			m.splashPhase++
			if m.splashPhase > 40 { // ~2 seconds
				m.showSplash = false
				return m, tea.Batch(tick(), m.startAgent())
			}
			return m, tick()
		}

		// Poll for agent events
		if m.events != nil {
			for {
				select {
				case evt, ok := <-m.events:
					if !ok {
						m.events = nil
						break
					}
					m.handleEvent(evt)
				default:
					goto done
				}
			}
		done:
		}
		return m, tick()

	case splashDoneMsg:
		m.showSplash = false
		return m, m.startAgent()

	case agentEventMsg:
		m.handleEvent(agent.Event(msg))
		return m, nil
	}

	return m, nil
}

func (m *Model) startAgent() tea.Cmd {
	m.events = make(chan agent.Event, 512)
	// TUI runs without the dashboard listener, so the localGuard's
	// listener-port rule is dormant. Default BindAddr ("127.0.0.1") and
	// Port (0) keep loopback / RFC1918 / link-local rejection active.
	m.ag = agent.NewAgent(m.cfg, "XalgorixAgent", m.events, scopeguard.Config{BindAddr: "127.0.0.1", Port: 0, AllowLocalTargets: m.cfg.AllowLocalTargets})
	m.agentRunning = true

	m.chatLog = append(m.chatLog,
		titleStyle.Render("  ◈ Targets: ")+brightStyle.Render(strings.Join(m.targets, ", ")),
	)
	if m.instruction != "" {
		m.chatLog = append(m.chatLog,
			titleStyle.Render("  ◈ Instructions: ")+dimStyle.Render(m.instruction),
		)
	}
	m.chatLog = append(m.chatLog, "")

	go m.ag.Run(m.targets, m.instruction)
	return nil
}

func (m *Model) handleEvent(evt agent.Event) {
	switch evt.Type {
	case "thinking":
		m.iterCount++
		m.chatLog = append(m.chatLog,
			dimStyle.Render(fmt.Sprintf("  ◈ %s", evt.Content)),
		)

	case "tool_call":
		m.toolCount++
		icon := toolIcon(evt.ToolName)
		line := toolStyle.Render(fmt.Sprintf("  %s %s", icon, evt.ToolName))
		m.chatLog = append(m.chatLog, line)

		for k, v := range evt.ToolArgs {
			if len(v) > 100 {
				v = v[:100] + "..."
			}
			m.chatLog = append(m.chatLog,
				dimStyle.Render(fmt.Sprintf("     %s: %s", k, v)),
			)
		}

	case "tool_result":
		output := evt.ToolResult.Output
		if evt.ToolResult.Error != "" {
			output = "ERROR: " + evt.ToolResult.Error
			m.chatLog = append(m.chatLog, errorStyle.Render("     → "+truncStr(output, 200)))
		} else {
			m.chatLog = append(m.chatLog,
				dimStyle.Render("     → "+truncStr(output, 200)),
			)
		}
		// Real-time vuln display when report_vulnerability succeeds
		if evt.ToolName == "report_vulnerability" && evt.ToolResult.Error == "" {
			if vulnID, ok := metadataString(evt.ToolResult.Metadata, "vuln_id"); ok {
				vulns := reporting.GetVulnerabilities()
				if v, found := findReportedVulnerabilityByID(vulns, vulnID); found {
					m.vulnCount = len(vulns)
					icon := severityIcon(v.Severity)
					sev := severityStyle(v.Severity).Render(strings.ToUpper(v.Severity))
					m.chatLog = append(m.chatLog, "")
					m.chatLog = append(m.chatLog, titleStyle.Render(fmt.Sprintf("  🐛 VULNERABILITY FOUND — %s", icon)))
					m.chatLog = append(m.chatLog, fmt.Sprintf("     %s [%s] %s — %s", icon, v.ID, v.Title, sev))
				}
			}
		}
		m.chatLog = append(m.chatLog, "")

	case "message":
		// Streaming text — append to last line or start new
		cleaned := strings.TrimSpace(evt.Content)
		if cleaned != "" {
			m.chatLog = append(m.chatLog, brightStyle.Render("  "+cleaned))
		}

	case "error":
		m.chatLog = append(m.chatLog, errorStyle.Render("  ⚠ "+evt.Content))

	case "finished":
		m.agentRunning = false
		m.finished = true
		m.chatLog = append(m.chatLog, "")
		m.chatLog = append(m.chatLog, statusStyle.Render("  ✅ Agent finished: "+truncStr(evt.Content, 300)))

		// Show vulnerability summary
		vulns := reporting.GetVulnerabilities()
		m.vulnCount = len(vulns)
		if len(vulns) > 0 {
			m.chatLog = append(m.chatLog, "")
			m.chatLog = append(m.chatLog, titleStyle.Render(fmt.Sprintf("  ═══ Vulnerabilities Found: %d ═══", len(vulns))))
			for _, v := range vulns {
				icon := severityIcon(v.Severity)
				sev := severityStyle(v.Severity).Render(strings.ToUpper(v.Severity))
				m.chatLog = append(m.chatLog, fmt.Sprintf("  %s [%s] %s — %s", icon, v.ID, v.Title, sev))
			}
		}
	}

	// Keep log manageable
	if len(m.chatLog) > 500 {
		m.chatLog = m.chatLog[len(m.chatLog)-500:]
	}
}

// ─── View ─────────────────────────────────────────────────────────────────────

func (m Model) View() string {
	if m.width == 0 {
		return ""
	}

	if m.showSplash {
		return m.renderSplash()
	}

	return m.renderMain()
}

func (m Model) renderSplash() string {
	// Animated splash
	banner := bannerStyle.Render(Banner)

	welcome := brightStyle.Render("Welcome to ") + titleStyle.Render("Xalgorix") + brightStyle.Render("!")
	tagline := dimStyle.Render("Autonomous AI Pentesting Engine")

	// Animated "Starting..." text
	full := "Starting Xalgorix Agent"
	var animText strings.Builder
	for i, ch := range full {
		dist := abs(i - (m.splashPhase % (len(full) + 8)))
		switch {
		case dist <= 1:
			animText.WriteString(brightStyle.Render(string(ch)))
		case dist <= 3:
			animText.WriteString(lipgloss.NewStyle().Foreground(mutedText).Render(string(ch)))
		default:
			animText.WriteString(dimStyle.Render(string(ch)))
		}
	}

	content := lipgloss.JoinVertical(lipgloss.Center,
		banner,
		"",
		welcome,
		tagline,
		"",
		animText.String(),
		"",
		titleStyle.Render("xalgorix.io"),
	)

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, content)
}

func (m Model) renderMain() string {
	// Header bar
	header := headerStyle.Width(m.width).Render(
		fmt.Sprintf(" XALGORIX  │  Tools: %d  │  Vulns: %d  │  Iter: %d  │  %s",
			m.toolCount, m.vulnCount, m.iterCount, m.statusText()),
	)

	// Chat area
	chatHeight := m.height - 4 // header + footer
	if chatHeight < 5 {
		chatHeight = 5
	}

	var visible []string
	if len(m.chatLog) > chatHeight {
		visible = m.chatLog[len(m.chatLog)-chatHeight:]
	} else {
		visible = m.chatLog
	}

	chat := strings.Join(visible, "\n")
	// Pad to fill height
	lines := strings.Count(chat, "\n") + 1
	if lines < chatHeight {
		chat += strings.Repeat("\n", chatHeight-lines)
	}

	// Footer
	var footer string
	if m.finished {
		footer = dimStyle.Render(" Press Ctrl+C to exit")
	} else if m.agentRunning {
		footer = dimStyle.Render(" Press ESC to stop agent  │  Ctrl+C to quit")
	} else {
		footer = dimStyle.Render(" Press Ctrl+C to quit")
	}

	return lipgloss.JoinVertical(lipgloss.Left,
		header,
		chat,
		footer,
	)
}

func (m Model) statusText() string {
	if m.finished {
		return statusStyle.Render("COMPLETED")
	}
	if m.agentRunning {
		return statusStyle.Render("RUNNING")
	}
	return dimStyle.Render("IDLE")
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func toolIcon(name string) string {
	switch {
	case strings.Contains(name, "terminal"):
		return "⚡"
	case strings.Contains(name, "browser"):
		return "🌐"
	case strings.Contains(name, "file") || strings.Contains(name, "str_replace") || strings.Contains(name, "list_files") || strings.Contains(name, "search_files"):
		return "📝"
	case strings.Contains(name, "request") || strings.Contains(name, "proxy"):
		return "🔗"
	case strings.Contains(name, "python"):
		return "🐍"
	case strings.Contains(name, "note"):
		return "📌"
	case strings.Contains(name, "report"):
		return "🐛"
	case strings.Contains(name, "finish"):
		return "✅"
	case strings.Contains(name, "search"):
		return "🔍"
	case strings.Contains(name, "agent"):
		return "🤖"
	default:
		return "🔧"
	}
}

func severityIcon(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "🔴"
	case "high":
		return "🟠"
	case "medium":
		return "🟡"
	case "low":
		return "🟢"
	default:
		return "🔵"
	}
}

func severityStyle(sev string) lipgloss.Style {
	switch strings.ToLower(sev) {
	case "critical":
		return lipgloss.NewStyle().Foreground(red).Bold(true)
	case "high":
		return lipgloss.NewStyle().Foreground(orange).Bold(true)
	case "medium":
		return lipgloss.NewStyle().Foreground(amber).Bold(true)
	case "low":
		return lipgloss.NewStyle().Foreground(green)
	default:
		return lipgloss.NewStyle().Foreground(blue)
	}
}

func truncStr(s string, max int) string {
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ─── CLI Fallback ─────────────────────────────────────────────────────────────

// SplashText builds the splash screen text for non-interactive mode.
func SplashText(version string) string {
	var b strings.Builder
	b.WriteString(Banner)
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("  Welcome to Xalgorix! v%s\n", version))
	b.WriteString("  Autonomous AI Pentesting Engine\n\n")
	return b.String()
}

// FormatEvent formats an agent event for CLI display.
func FormatEvent(evt agent.Event) string {
	switch evt.Type {
	case "thinking":
		return fmt.Sprintf("  ◈ %s\n", evt.Content)
	case "tool_call":
		icon := toolIcon(evt.ToolName)
		var b strings.Builder
		b.WriteString(fmt.Sprintf(" %s %s\n", icon, evt.ToolName))
		for k, v := range evt.ToolArgs {
			if len(v) > 120 {
				v = v[:120] + "..."
			}
			b.WriteString(fmt.Sprintf("   %s: %s\n", k, v))
		}
		return b.String()
	case "tool_result":
		output := evt.ToolResult.Output
		if evt.ToolResult.Error != "" {
			output = "ERROR: " + evt.ToolResult.Error
		}
		if len(output) > 500 {
			output = output[:500] + "..."
		}
		return fmt.Sprintf("   → %s\n", output)
	case "error":
		return fmt.Sprintf("  ⚠ Error: %s\n", evt.Content)
	case "finished":
		return fmt.Sprintf("\n  ✅ Agent finished: %s\n", evt.Content)
	default:
		return ""
	}
}

// FormatVulnSummary formats the final vulnerability summary.
func FormatVulnSummary() string {
	vulns := reporting.GetVulnerabilities()
	if len(vulns) == 0 {
		return "  No vulnerabilities found.\n"
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  ═══ Vulnerabilities Found: %d ═══\n\n", len(vulns)))
	for _, v := range vulns {
		icon := severityIcon(v.Severity)
		b.WriteString(fmt.Sprintf("  %s [%s] %s — %s\n", icon, v.ID, v.Title, strings.ToUpper(v.Severity)))
		if v.Endpoint != "" {
			b.WriteString(fmt.Sprintf("     Endpoint: %s\n", v.Endpoint))
		}
		if v.CVSS > 0 {
			b.WriteString(fmt.Sprintf("     CVSS: %.1f\n", v.CVSS))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// FormatCostNote prints an honest end-of-scan LLM-usage line plus a low-key
// pointer to the hosted service. Self-hosting is free to run, but the tokens the
// agent just spent were billed to the operator's own LLM provider — a cost
// that's otherwise invisible until the provider invoice arrives. Surfacing the
// count makes it visible, and points at the outcome-based hosted alternative.
// Returns "" when there were no tokens to report (e.g. a run that never called
// the model), so it stays silent when there's nothing honest to say.
func FormatCostNote(cfg *config.Config, totalTokens int, costUSD float64) string {
	if totalTokens <= 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  ═══ LLM usage this scan: ~%s tokens ═══\n\n", humanizeTokens(totalTokens)))
	if isLocalProvider(cfg) {
		b.WriteString("  Ran on your local model — no API bill, just your own compute and time.\n")
	} else if costUSD > 0 {
		b.WriteString(fmt.Sprintf("  Your LLM provider reported a charge of $%.4f for those tokens.\n", costUSD))
	} else {
		b.WriteString("  Those tokens were billed to your own LLM provider.\n")
	}
	b.WriteString("  The hosted cloud runs the same exploit-verified scan for 1 credit per\n")
	b.WriteString("  live host — no API keys, no token bills, infra + OOB managed for you:\n")
	b.WriteString("    → https://www.xalgorix.com/hosted-vs-self-hosted\n")
	return b.String()
}

// humanizeTokens renders a token count compactly (2.34M / 812k / 640).
func humanizeTokens(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.0fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// isLocalProvider reports whether the active LLM runs locally (Ollama or a
// loopback endpoint), so the cost note doesn't wrongly claim a provider bill.
func isLocalProvider(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.OllamaCompatible || strings.EqualFold(strings.TrimSpace(cfg.LLMProvider), "ollama") {
		return true
	}
	model := strings.ToLower(cfg.LLM)
	base := strings.ToLower(cfg.APIBase)
	return strings.HasPrefix(model, "ollama/") ||
		strings.Contains(model, "ollama") ||
		strings.Contains(base, "11434") ||
		strings.Contains(base, "localhost") ||
		strings.Contains(base, "127.0.0.1")
}

func metadataString(metadata map[string]any, key string) (string, bool) {
	if metadata == nil {
		return "", false
	}
	value, ok := metadata[key]
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	text = strings.TrimSpace(text)
	return text, text != ""
}

func findReportedVulnerabilityByID(vulns []reporting.Vulnerability, id string) (reporting.Vulnerability, bool) {
	for _, vuln := range vulns {
		if vuln.ID == id {
			return vuln, true
		}
	}
	return reporting.Vulnerability{}, false
}

// RunInteractive starts the interactive Bubbletea TUI.
func RunInteractive(cfg *config.Config, targets []string, instruction string) error {
	m := NewModel(cfg, targets, instruction)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

// RunCLI runs Xalgorix in non-interactive CLI mode. Scan state checkpoints to
// a persistent per-target directory (DataDir/cli-scans/…): rerunning the same
// command resumes an interrupted scan, and --fresh starts a new folder.
func RunCLI(cfg *config.Config, targets []string, instruction string, codeScan string, fresh bool) {
	fmt.Print(SplashText("0.1.0"))

	// Code-first scans make the source the subject. "review" runs without a
	// live target; "provision" builds & runs the source on a loopback port the
	// scope guard allowlists for this run, then DASTs it.
	guard := scopeguard.Config{BindAddr: "127.0.0.1", Port: 0, AllowLocalTargets: cfg.AllowLocalTargets}
	codeMode := agent.CodeScanNone
	switch strings.ToLower(strings.TrimSpace(codeScan)) {
	case "review", "sast", "source":
		codeMode = agent.CodeScanReview
		if len(targets) == 0 {
			targets = []string{"code://" + cliCodeLabel(cfg.SourceRepo)}
		}
		fmt.Printf("  Source review (no live target): %s\n", cfg.SourceRepo)
	case "provision", "run", "dast":
		codeMode = agent.CodeScanProvision
		port := cliPickLoopbackPort()
		guard.AllowLoopbackPorts = []int{port}
		targets = []string{fmt.Sprintf("http://127.0.0.1:%d", port)}
		fmt.Printf("  Provision + DAST from source: %s (target http://127.0.0.1:%d)\n", cfg.SourceRepo, port)
	}
	if codeMode == agent.CodeScanNone {
		fmt.Printf("  Targets: %s\n", strings.Join(targets, ", "))
	}
	if instruction != "" {
		fmt.Printf("  Instructions: %s\n", instruction)
	}
	fmt.Println()

	// Persistent scan context: the CLI previously ran on the empty-dir
	// fallback ("cli-default"), which silently disabled every checkpoint —
	// findings lived only in RAM, so an interrupted run lost everything.
	sctx := cliScanContext(cfg, targets, fresh)
	defer func() {
		sctx.Close()
		scanctx.Deactivate(sctx.ID)
	}()

	events := make(chan agent.Event, 256)
	// CLI mode has no dashboard listener; localGuard defaults keep the
	// loopback / RFC1918 / link-local rejection active without firing
	// the listener-port rule.
	ag := agent.NewAgent(cfg, "XalgorixAgent", events, guard, sctx)
	if codeMode != agent.CodeScanNone {
		ag.SetCodeScanMode(codeMode)
	}

	// Graceful Ctrl+C: Stop() lets the agent loop unwind through its normal
	// per-iteration checkpoint saves instead of dying mid-write under the
	// default signal handler. Rerunning the same command then resumes.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	sigDone := make(chan struct{})
	go func() {
		select {
		case sig := <-sigCh:
			fmt.Printf("\n  ⚠ %v — stopping scan; progress is checkpointed, rerun this command to resume.\n", sig)
			ag.Stop()
		case <-sigDone:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(sigDone)
	}()

	done := make(chan struct{})
	// The terminal "finished" event carries the run's cumulative token total.
	// Capturing it here is race-free: the goroutine writes it before close(done),
	// and RunCLI only reads it after <-done.
	var totalTokens int
	go func() {
		defer close(done)
		for evt := range events {
			fmt.Print(FormatEvent(evt))
			if rootFinished(evt, ag.ID) {
				totalTokens = evt.TotalTokens
				return
			}
		}
	}()

	ag.Run(targets, instruction)
	close(events)
	<-done

	summary := FormatVulnSummary()
	fmt.Print(summary)
	// Leave a readable artifact next to the checkpoints so a finished scan is
	// not trapped in terminal scrollback (findings.json keeps the full detail).
	if err := os.WriteFile(filepath.Join(sctx.ScanDir, "findings-summary.txt"), []byte(summary), 0o600); err != nil {
		fmt.Printf("  (could not write findings-summary.txt: %v)\n", err)
	}
	fmt.Print(FormatCostNote(cfg, totalTokens, ag.ScanCostUSD()))
}

// ─── CLI checkpoint/resume ────────────────────────────────────────────────────────

// cliExecutionProbe reads just enough of an execution checkpoint to decide
// whether the run it belongs to already reached a terminal outcome.
type cliExecutionProbe struct {
	Version  int    `json:"version"`
	ScanID   string `json:"scan_id"`
	Terminal *struct {
		Aborted bool   `json:"aborted"`
		Reason  string `json:"reason,omitempty"`
	} `json:"terminal"`
}

// cliBudgetProbe surfaces the interrupted run's prior spend in resume notices.
type cliBudgetProbe struct {
	Iterations int       `json:"iterations"`
	Tokens     int       `json:"tokens"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// cliDirLabel turns the primary target into a filesystem-friendly folder name.
func cliDirLabel(targets []string) string {
	t := ""
	if len(targets) > 0 {
		t = strings.TrimSpace(targets[0])
	}
	for _, prefix := range []string{"code://", "https://", "http://", "tcp://"} {
		t = strings.TrimPrefix(t, prefix)
	}
	t = strings.TrimPrefix(t, "www.")
	t = strings.TrimPrefix(t, "user:@")
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(t) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '.', r == '-', r == ':':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteRune('-')
				lastDash = true
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "scan"
	}
	return s
}

// cliTerminalOutcome reports "finished"/"stopped (<reason>)" when dir holds an
// execution checkpoint with a terminal outcome, "" otherwise (absent, fresh,
// or interrupted mid-run — those resume).
func cliTerminalOutcome(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "execution.json"))
	if err != nil {
		return ""
	}
	var probe cliExecutionProbe
	if json.Unmarshal(data, &probe) != nil || probe.Version != 1 || probe.Terminal == nil {
		return ""
	}
	if probe.Terminal.Aborted {
		return "stopped (" + probe.Terminal.Reason + ")"
	}
	return "finished"
}

// cliResumeDetail summarizes the checkpoint being resumed, "" when unknown.
func cliResumeDetail(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "execution-budget.json"))
	if err != nil {
		return ""
	}
	var bp cliBudgetProbe
	if json.Unmarshal(data, &bp) != nil || bp.Iterations <= 0 {
		return ""
	}
	detail := fmt.Sprintf(" (iteration %d", bp.Iterations)
	if bp.Tokens > 0 {
		detail += fmt.Sprintf(", %s tokens already billed", cliCommas(bp.Tokens))
	}
	if !bp.UpdatedAt.IsZero() {
		detail += ", last checkpoint " + bp.UpdatedAt.Local().Format("15:04:05")
	}
	return detail + ")"
}

// cliCommas groups digits so token counts stay readable at 44-million scale.
func cliCommas(n int) string {
	s := strconv.Itoa(n)
	start := len(s) % 3
	if start == 0 {
		start = 3
	}
	out := s[:start]
	for start < len(s) {
		out += "," + s[start:start+3]
		start += 3
	}
	return out
}

// newCliScanDir creates a timestamped sibling folder under root for a fresh run.
func newCliScanDir(root, slug string) (string, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	dir := filepath.Join(root, fmt.Sprintf("%s-%s", slug, time.Now().Format("20060102-150405")))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// activateCliScanContext wires dir's durable stores and registers the context,
// mirroring the web session wiring: notes, ledger, token attribution, tool
// archive, terminal/browser work dirs — and Activate() so tools resolve it via
// scanctx.Default() exactly as they would a web session.
func activateCliScanContext(dir, slug string) *scanctx.ScanContext {
	// Stable ID across folders: RestoreExecutionCheckpoint validates the saved
	// ScanID, so a copied/moved folder still resumes under the same identity.
	id := "cli-" + slug
	sctx := scanctx.New(id, dir)
	sctx.Tokens.LoadPersisted()
	notes.SetPersistPathForContext(id, dir)
	if _, err := notes.LoadFromDiskForContext(id); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Printf("  (notes restore failed: %v — continuing with in-memory notes)\n", err)
	}
	sctx.Ledger.SetPersistPath(dir)
	sctx.Ledger.LoadFromDisk()
	sctx.Terminal.SetWorkDir(dir)
	sctx.Browser.SetSessionPath(dir)
	scanctx.Activate(sctx)
	fmt.Printf("  Scan dir: %s\n", dir)
	return sctx
}

// cliScanContext builds the CLI's persistent scan context under
// DataDir/cli-scans/<target-slug>-<hash>. An interrupted scan in that folder
// resumes automatically; a finished one gets a timestamped fresh folder (the
// old findings stay put). fresh forces a new folder.
func cliScanContext(cfg *config.Config, targets []string, fresh bool) *scanctx.ScanContext {
	sum := sha256.Sum256([]byte(strings.Join(targets, "\n")))
	slug := cliDirLabel(targets) + "-" + hex.EncodeToString(sum[:4])
	root := filepath.Join(cfg.DataDir, "cli-scans")
	resumeDir := filepath.Join(root, slug)

	if !fresh {
		switch outcome := cliTerminalOutcome(resumeDir); {
		case outcome == "":
			sctx := activateCliScanContext(resumeDir, slug)
			if _, err := os.Stat(filepath.Join(resumeDir, "execution.json")); err == nil {
				fmt.Printf("  ↩ Resuming interrupted scan%s\n", cliResumeDetail(resumeDir))
			}
			return sctx
		default:
			// Never resume a finished scan: restoring would replay its terminal
			// outcome instead of scanning. Start a sibling folder instead.
			dir, err := newCliScanDir(root, slug)
			if err != nil {
				fmt.Printf("  (could not create fresh scan dir: %v — reusing previous folder, its final summary will replay)\n", err)
				return activateCliScanContext(resumeDir, slug)
			}
			fmt.Printf("  Previous scan already %s — starting a fresh folder; prior findings stay in the old one.\n", outcome)
			return activateCliScanContext(dir, slug)
		}
	}

	dir, err := newCliScanDir(root, slug)
	if err != nil {
		fmt.Printf("  (could not create fresh scan dir: %v — reusing %s)\n", err, resumeDir)
		return activateCliScanContext(resumeDir, slug)
	}
	return activateCliScanContext(dir, slug)
}

// rootFinished reports whether evt ends the CLI run. Subagents forward their own "finished"
// event on the same channel when their lane completes; stopping there hid the rest of the
// root agent's work and reported a subagent's partial token total as the scan's.
func rootFinished(evt agent.Event, rootID string) bool {
	return evt.Type == "finished" && (evt.AgentID == "" || evt.AgentID == rootID)
}

// cliPickLoopbackPort returns a free loopback TCP port for a provision scan.
// Falls back to 8137 if the OS probe fails (the agent will still try to bind).
func cliPickLoopbackPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 8137
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	_ = l.Close()
	if !ok {
		return 8137
	}
	return addr.Port
}

// cliCodeLabel derives a short label from a repo URL/path for the synthesized
// "code://<label>" review target.
func cliCodeLabel(repo string) string {
	r := strings.TrimSuffix(strings.TrimSpace(repo), "/")
	r = strings.TrimSuffix(r, ".git")
	base := filepath.Base(r)
	if base == "" || base == "." || base == "/" {
		return "source"
	}
	return base
}
