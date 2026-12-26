package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Context economy knobs. Long tool-heavy runs re-send the whole history on
// every model call; a live task (aajstore.id) showed 179M prompt tokens for
// 1811 calls, median 46K input per call and worker contexts growing 30K → 62K
// inside one intent because nothing compacted below the 200K default window.
//
// Two levers, both operator-tunable:
//   - ARTEX_WORKING_CONTEXT_K caps the compaction window (default 96K). The
//     harness then micro-compacts old tool-result bodies at 60% of the
//     effective window and auto-compacts near the top instead of waiting for
//     200K.
//   - ARTEX_TOOL_OUTPUT_CHARS caps the head of one tool result delivered to
//     the model (default 12000 chars). Oversize output is still spilled to
//     the task spill directory with a pointer, so nothing is lost.
const (
	workingContextEnv      = "ARTEX_WORKING_CONTEXT_K"
	defaultWorkingContextK = 96

	toolOutputCharsEnv      = "ARTEX_TOOL_OUTPUT_CHARS"
	defaultToolOutputChars  = 12000
	compactionDefaultWindow = 200000

	workerMaxTurnsEnv     = "ARTEX_WORKER_MAX_TURNS"
	defaultWorkerMaxTurns = 60
)

// workerDefaultMaxTurns is the per-run worker turn cap used when the agent's
// configured max_turns is 0 (unlimited): p50 intent is ~19 turns, p90 ~57, so
// 60 only stops runaway intents and lets their wrap-up persist evidence.
func workerDefaultMaxTurns() int {
	raw := strings.TrimSpace(os.Getenv(workerMaxTurnsEnv))
	if raw == "" {
		return defaultWorkerMaxTurns
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "no", "disabled":
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 4 {
		return defaultWorkerMaxTurns
	}
	if n > 500 {
		n = 500
	}
	return n
}

// workingContextCapTokens returns the operator working-context cap in tokens,
// or 0 when the cap is disabled (env "0"/"off").
func workingContextCapTokens() int {
	raw := strings.TrimSpace(os.Getenv(workingContextEnv))
	if raw == "" {
		return defaultWorkingContextK * 1000
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "no", "disabled":
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 32 {
		return defaultWorkingContextK * 1000
	}
	if n > 1000 {
		n = 1000
	}
	return n * 1000
}

// toolOutputCharsCap returns MaxToolOutputChars for the agent options, or 0 to
// keep the SDK default (30000).
func toolOutputCharsCap() int {
	raw := strings.TrimSpace(os.Getenv(toolOutputCharsEnv))
	if raw == "" {
		return defaultToolOutputChars
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "no", "disabled":
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 2000 {
		return defaultToolOutputChars
	}
	if n > 30000 {
		n = 30000
	}
	return n
}

// effectiveCompactionWindow applies the working-context cap to a model window.
func effectiveCompactionWindow(windowTokens int) int {
	if windowTokens <= 0 {
		windowTokens = compactionDefaultWindow
	}
	if capTok := workingContextCapTokens(); capTok > 0 && capTok < windowTokens {
		return capTok
	}
	return windowTokens
}

// contextBudgetBlock is the code-owned prompt guidance for keeping the context
// small without losing evidence. Appended with the triage block.
func contextBudgetBlock() string {
	capK := effectiveCompactionWindow(compactionDefaultWindow) / 1000
	return fmt.Sprintf("\n\n[Context economy — every tool result stays in context on every later call]\n"+
		"- **Query once, read narrow.** Start from compact list/search summaries and fetch the full record (by id) only for the one or two items you need. Never re-fetch a URL or node you already captured in this session.\n"+
		"- **Old tool output is cleared around %dK context.** Anything you need later must be written down: record_fact with the ids, URLs, status codes and numbers — a fact survives compaction, a tool result does not. Oversized tool output is spilled to a file; read the head, not the whole file.\n"+
		"- **Write findings early and once.** One finding per root cause with measured counts (rows, codes, requests); before reporting, check list_findings and extend the existing finding rather than registering a second copy.\n"+
		"- **Stop when the question is settled.** One request per hypothesis; record the negative result and move on instead of re-confirming the same answer in a new tool call.\n"+
		"- **Write telegraphic.** No preamble, no recap of what you already recorded: facts, ids, status codes, numbers, verdicts. Terse output is the expected report style in facts and final summaries.", capK)
}
