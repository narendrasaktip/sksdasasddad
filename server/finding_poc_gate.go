package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// Mechanical PoC gate (S2). The agent writes the script, the harness runs it
// twice with no model involved: plainly it must show the attack and print a
// line starting with POC-CONFIRMED (exit 0); with the single argument "control"
// it must send the nearest legitimate request, apply the same check, and fail
// (non-zero exit, no marker). A script that passes only one run proves nothing.
//
// ponytail: the script runs in the task sandbox (or locally when no sandbox is
// configured, same trust level as the Bash tool). Upgrade path: pin a dedicated
// container/timeout policy if untrusted scripts ever run outside a task.
const (
	pocConfirmedMarker = "POC-CONFIRMED"
	pocRunTimeoutMS    = 90000
	pocOutputLimit     = 4000
	pocScriptMaxBytes  = 64 << 10
	// pocMaxAttempts caps gate retries per finding so an agent cannot loop on a
	// script it cannot make pass; after the cap it must finalize without a script
	// and state why.
	pocMaxAttempts = 2
)

var pocMarkerRe = regexp.MustCompile(`(?m)^\s*POC-CONFIRMED\b`)

// hasPocMarker reports whether the output contains a line starting with the
// marker token.
func hasPocMarker(s string) bool { return pocMarkerRe.MatchString(s) }

// pocTail keeps the last pocOutputLimit bytes of run output for storage.
func pocTail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > pocOutputLimit {
		return "[...] " + s[len(s)-pocOutputLimit:]
	}
	return s
}

type pocGateResult struct {
	Status        string // db.PocStatusProven or db.PocStatusUnproven
	Note          string
	Output        string
	ControlOutput string
}

// buildPocShell builds the shell command that writes the script inside the
// target environment and runs it once with the given argument. The script is
// transported base64-encoded so no quoting of its body can break the command.
func buildPocShell(scriptPath, script, arg string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	invoke := `$interp "` + scriptPath + `"`
	if arg != "" {
		invoke += ` "` + arg + `"`
	}
	return fmt.Sprintf(`p=%q
printf '%%s' '%s' | base64 -d > "$p" || exit 97
chmod +x "$p" || exit 97
interp=$(head -n 1 "$p" | sed -n 's/^#! *//p')
[ -n "$interp" ] || interp=bash
%s
rc=$?
rm -f "$p"
exit $rc
`, scriptPath, b64, invoke)
}

// runPocScriptOnce runs the script once and returns combined output, the exit
// code and whether it timed out.
func runPocScriptOnce(ctx context.Context, scriptPath, script, arg string) (out string, exitCode int, timedOut bool, err error) {
	cmdLine := buildPocShell(scriptPath, script, arg)
	if agent.SandboxRequired() {
		resp, serr := agent.ExecInSandbox(ctx, []string{"bash", "-c", cmdLine}, "", pocRunTimeoutMS, nil)
		if serr != nil {
			if errors.Is(serr, sandbox.ErrTimeout) {
				return resp.Stdout + resp.Stderr, resp.ExitCode, true, nil
			}
			return resp.Stdout + resp.Stderr, resp.ExitCode, false, serr
		}
		out = resp.Stdout
		if resp.Stderr != "" {
			if out != "" && !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			out += resp.Stderr
		}
		return out, resp.ExitCode, resp.TimedOut, nil
	}
	cctx, cancel := context.WithTimeout(ctx, pocRunTimeoutMS*time.Millisecond)
	defer cancel()
	c := exec.CommandContext(cctx, "bash", "-c", cmdLine)
	c.Env = os.Environ()
	var buf bytes.Buffer
	c.Stdout = &buf
	c.Stderr = &buf
	rerr := c.Run()
	out = buf.String()
	if cctx.Err() == context.DeadlineExceeded {
		return out, -1, true, nil
	}
	if rerr != nil {
		var ee *exec.ExitError
		if errors.As(rerr, &ee) {
			return out, ee.ExitCode(), false, nil
		}
		return out, -1, false, rerr
	}
	return out, 0, false, nil
}

// runFindingPocGate executes the script twice (attack + control) and decides
// mechanically. The script path is unique per call so concurrent runs on the
// same finding cannot clobber each other.
func runFindingPocGate(ctx context.Context, script string) pocGateResult {
	script = strings.TrimSpace(script)
	if script == "" {
		return pocGateResult{Status: "unproven", Note: "poc_script is empty"}
	}
	if len(script) > pocScriptMaxBytes {
		return pocGateResult{Status: "unproven", Note: fmt.Sprintf("poc_script exceeds %d bytes", pocScriptMaxBytes)}
	}
	scriptPath := fmt.Sprintf("/tmp/artex-poc-%d-%d.sh", time.Now().UnixNano(), len(script))
	plainOut, code, timedOut, err := runPocScriptOnce(ctx, scriptPath, script, "")
	res := pocGateResult{Status: "unproven", Output: pocTail(plainOut)}
	switch {
	case err != nil:
		res.Note = "plain run could not execute: " + err.Error()
		return res
	case timedOut:
		res.Note = "plain run did not finish in time"
		return res
	case code != 0 || !hasPocMarker(plainOut):
		res.Note = fmt.Sprintf("plain run did not confirm the effect (exit %d, %s)", code, markerNote(plainOut))
		return res
	}
	ctrlOut, ccode, ctimedOut, cerr := runPocScriptOnce(ctx, scriptPath, script, "control")
	res.ControlOutput = pocTail(ctrlOut)
	switch {
	case cerr != nil:
		res.Note = "control run could not execute: " + cerr.Error()
		return res
	case ctimedOut:
		res.Note = "control run did not finish in time"
		return res
	case hasPocMarker(ctrlOut):
		res.Note = "control run also printed " + pocConfirmedMarker + ": the check does not distinguish the vulnerability from the legitimate request"
		return res
	case ccode == 0:
		res.Note = "control run exited 0: it must send the nearest legitimate request, apply the same check and fail"
		return res
	}
	res.Status = "proven"
	return res
}

func markerNote(out string) string {
	if hasPocMarker(out) {
		return "marker present but exit was non-zero"
	}
	return "no " + pocConfirmedMarker + " marker"
}

// runFindingPocGateForFinding stores the gate result on the finding row.
func (s *Server) runFindingPocGateForFinding(ctx context.Context, findingID int64, script string) pocGateResult {
	res := runFindingPocGate(ctx, script)
	status := res.Status
	if status == "" {
		status = "unproven"
	}
	if err := s.m.pg.SetFindingPocResult(findingID, status, strings.TrimSpace(script), res.Output, res.ControlOutput, res.Note); err != nil {
		res.Note = strings.TrimSpace(res.Note + " (gate result not saved: " + err.Error() + ")")
	}
	return res
}
