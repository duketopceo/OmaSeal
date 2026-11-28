package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// omaseal_run (KTD10): run a command with named secrets in its environment
// and return only the exit code and scrubbed output, so the agent uses a
// secret without ever reading it.

const (
	mcpRunDefaultTimeout = 120
	mcpRunMaxTimeout     = 600
	// mcpRunOutCap is the per-stream limit on what the caller gets back.
	mcpRunOutCap = 64 * 1024
	// mcpRunRawSlack is extra raw bytes kept beyond the cap so scrubbing
	// (which can shrink or grow text) happens before the cut.
	mcpRunRawSlack  = 256 * 1024
	mcpRunTruncMark = "\n[output truncated at 65536 bytes]"
)

// cappedBuffer keeps the first max bytes written and drops the rest while
// still reporting every write as consumed, so a chatty child never blocks.
type cappedBuffer struct {
	mu        sync.Mutex
	max       int
	buf       []byte
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - len(c.buf); room > 0 {
		if len(p) > room {
			c.buf = append(c.buf, p[:room]...)
			c.truncated = true
		} else {
			c.buf = append(c.buf, p...)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// scrubber replaces injected values, longest first so a value that contains
// another is not left half-visible.
type scrubber struct {
	r      *strings.Replacer
	maxLen int
}

func newScrubber(values []string) scrubber {
	seen := map[string]bool{}
	var forms []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			forms = append(forms, s)
		}
	}
	for _, v := range values {
		add(v)
		if t := strings.TrimSpace(v); len(t) >= 4 {
			add(t)
		}
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	pairs := make([]string, 0, 2*len(forms))
	maxLen := 0
	for _, f := range forms {
		pairs = append(pairs, f, "***")
		if len(f) > maxLen {
			maxLen = len(f)
		}
	}
	return scrubber{r: strings.NewReplacer(pairs...), maxLen: maxLen}
}

// finish scrubs a captured stream and then caps it. When the capture itself
// was cut, the last maxLen-1 raw bytes are dropped first: a value split by
// the capture limit could otherwise survive as an unmatched fragment.
func (s scrubber) finish(c *cappedBuffer) string {
	raw := c.buf
	if c.truncated && s.maxLen > 1 && len(raw) >= s.maxLen-1 {
		raw = raw[:len(raw)-(s.maxLen-1)]
	}
	out := s.r.Replace(string(raw))
	if len(out) <= mcpRunOutCap && !c.truncated {
		return out
	}
	if len(out) > mcpRunOutCap {
		cut := mcpRunOutCap
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out + mcpRunTruncMark
}

type mcpRunArgs struct {
	Command  []string          `json:"command"`
	Env      map[string]string `json:"env"`
	Cwd      string            `json:"cwd"`
	TimeoutS *int              `json:"timeout_s"`
}

type mcpRunBinding struct{ name, service, account string }

// callMCPRun implements the omaseal_run tool.
func callMCPRun(req mcpToolCall) *mcpResponse {
	target := "-"
	fin := func(resp *mcpResponse) *mcpResponse {
		resp.logTarget = target
		return resp
	}
	fail := func(err error) *mcpResponse { return fin(toolErrorResp(req, err)) }
	invalid := func(format string, a ...any) *mcpResponse {
		return fail(newError("invalid_input", "see the omaseal_run input schema", fmt.Errorf(format, a...)))
	}

	var a mcpRunArgs
	if err := json.Unmarshal(req.Arguments, &a); err != nil {
		return invalid("bad arguments: %v", err)
	}
	if len(a.Command) == 0 || a.Command[0] == "" {
		return invalid("command must be a non-empty argv array")
	}
	cmdName := filepath.Base(a.Command[0])
	if len(a.Env) == 0 {
		return invalid("env must name at least one variable")
	}
	timeout := mcpRunDefaultTimeout
	if a.TimeoutS != nil {
		timeout = *a.TimeoutS
	}
	if timeout < 1 || timeout > mcpRunMaxTimeout {
		return invalid("timeout_s must be between 1 and %d", mcpRunMaxTimeout)
	}

	// Validate every name and reference before any secret is resolved.
	names := make([]string, 0, len(a.Env))
	for n := range a.Env {
		names = append(names, n)
	}
	sort.Strings(names)
	binds := make([]mcpRunBinding, 0, len(names))
	for _, n := range names {
		if !validEnvName(n) {
			return invalid("env name %q is not a valid variable name ([A-Za-z_][A-Za-z0-9_]*)", n)
		}
		service, account, err := runRef(a.Env[n])
		if err != nil {
			return invalid("env %s: %v", n, err)
		}
		binds = append(binds, mcpRunBinding{n, service, account})
	}
	secretNames := make([]string, len(binds))
	for i, b := range binds {
		secretNames[i] = b.service + "/" + b.account
	}
	target = strings.Join(secretNames, ",") + ";cmd=" + sanitizeLogToken(cmdName)

	ctx := req.context()
	// Run every gate once, without waiting, before any unlock prompt: a
	// denied or mode-locked secret later in the map must not cost the owner
	// a prompt for an earlier one. A locked session (agent_unauthorized) is
	// the one outcome left for the wait below.
	for _, b := range binds {
		if err := gateChain(req.Name, b.service, b.account, true); err != nil && codeFromError(err) != "agent_unauthorized" {
			return fail(newError(codeFromError(err), helpFromError(err),
				fmt.Errorf("env %s (%s/%s) not injected, command not started: %w", b.name, b.service, b.account, err)))
		}
	}
	env := os.Environ()
	values := make([]string, 0, len(binds))
	var warnings []string
	for _, b := range binds {
		v, err := readSecretOnDemand(ctx, req.Name, b.service, b.account, true, func() (string, error) {
			return storeGet(b.service, b.account)
		})
		if err != nil {
			return fail(newError(codeFromError(err), helpFromError(err),
				fmt.Errorf("env %s (%s/%s) not injected, command not started: %w", b.name, b.service, b.account, err)))
		}
		env = append(env, b.name+"="+v)
		values = append(values, v)
		if w := rotationWarning(b.service, b.account); w != "" {
			warnings = append(warnings, w)
		}
	}
	sc := newScrubber(values)

	tctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, a.Command[0], a.Command[1:]...)
	cmd.Env = env
	cmd.Dir = a.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		// Kill the whole group so a shell's children die with it.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	rawCap := mcpRunOutCap + mcpRunRawSlack + 2*sc.maxLen
	stdout := &cappedBuffer{max: rawCap}
	stderr := &cappedBuffer{max: rawCap}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	runErr := cmd.Run()
	if cmd.ProcessState == nil {
		// Never started: the error is about the program path or cwd, not a
		// value, but scrub it anyway.
		msg := sc.r.Replace(runErr.Error())
		return fail(newError("run_failed", "check command and cwd", errors.New(msg)))
	}
	if cerr := ctx.Err(); cerr != nil {
		return fail(newError("cancelled", "request cancelled by the client", cerr))
	}
	timedOut := errors.Is(tctx.Err(), context.DeadlineExceeded)
	res := map[string]any{
		"exit_code": cmd.ProcessState.ExitCode(),
		"timed_out": timedOut,
		"stdout":    sc.finish(stdout),
		"stderr":    sc.finish(stderr),
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	body, _ := json.Marshal(res)
	return fin(&mcpResponse{JSONRPC: "2.0", Result: mcpToolCallResponse{
		Content: []map[string]any{{"type": "text", "text": string(body)}},
	}})
}

// sanitizeLogToken keeps a command name splittable in the access log.
func sanitizeLogToken(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '+':
			return r
		}
		return '_'
	}, s)
}
