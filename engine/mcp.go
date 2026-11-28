package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// runMCP starts a Model Context Protocol server over stdio. It exposes the
// safe operations of the keyring as tools that agents can call. Secrets are
// never logged to stdout; stdout is reserved for JSON-RPC traffic.
func runMCP() {
	serveMCP(os.Stdin, os.Stdout)
}

// serveMCP is the testable stdio loop. tools/call runs on its own goroutine
// so a long wait (an unlock prompt) cannot stall ping, tools/list or
// cancellation; every other method is answered inline. Stdout writes are
// serialized by one mutex so concurrent responses stay whole lines.
func serveMCP(in io.Reader, out io.Writer) {
	// A new stream starts with no client identity until it sends initialize.
	setMCPClientName("")
	scanner := bufio.NewScanner(in)
	// Secrets (PEM bundles, service-account JSON) can exceed the 64KB default.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	var (
		writeMu  sync.Mutex
		flightMu sync.Mutex
		inflight = map[string]context.CancelFunc{}
		wg       sync.WaitGroup
	)
	write := func(resp *mcpResponse) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if err := enc.Encode(resp); err != nil {
			log.Printf("omaseal mcp: encode error: %v", err)
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg mcpMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil || msg.JSONRPC != "2.0" {
			if resp := handleMCPMessage([]byte(line)); resp != nil {
				write(resp)
			}
			continue
		}
		switch {
		case msg.Method == "notifications/cancelled" && len(msg.ID) == 0:
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(msg.Params, &p) == nil {
				flightMu.Lock()
				cancel := inflight[mcpIDKey(p.RequestID)]
				flightMu.Unlock()
				if cancel != nil {
					cancel()
				}
			}
		case msg.Method == "tools/call" && len(msg.ID) != 0:
			key := mcpIDKey(msg.ID)
			ctx, cancel := context.WithCancel(context.Background())
			flightMu.Lock()
			inflight[key] = cancel
			flightMu.Unlock()
			wg.Add(1)
			go func(msg mcpMessage) {
				defer wg.Done()
				resp := handleToolsCall(ctx, msg)
				cancelled := ctx.Err() != nil
				flightMu.Lock()
				delete(inflight, key)
				flightMu.Unlock()
				cancel()
				// A cancelled request gets no response (MCP cancellation).
				if !cancelled {
					write(resp)
				}
			}(msg)
		default:
			if resp := handleMCPMessage([]byte(line)); resp != nil {
				write(resp)
			}
		}
	}
	if err := scanner.Err(); err != nil && err != io.EOF {
		log.Printf("omaseal mcp: scanner error: %v", err)
	}
	// The client is gone: end waiting calls and let them unwind.
	flightMu.Lock()
	for _, cancel := range inflight {
		cancel()
	}
	flightMu.Unlock()
	wg.Wait()
	// Prompts outlive their calls; end them and wait briefly so the GUI
	// child and the flock do not outlive this process.
	unlockLifecycleShutdown(3 * time.Second)
}

// maxClientNameLen caps a sanitized client name (KTD8).
const maxClientNameLen = 48

// sanitizeClientName reduces a client-reported name to [A-Za-z0-9._-], at
// most 48 characters; an empty result becomes "unknown". The name is
// self-reported, so everything built from it (log lines, prompts) must use
// this form.
func sanitizeClientName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxClientNameLen {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// mcpClient holds the client name captured from initialize. Tool calls run
// on their own goroutines, so reads and writes go through the mutex.
var mcpClient struct {
	mu   sync.RWMutex
	name string
}

// setMCPClientName stores the sanitized client name.
func setMCPClientName(raw string) {
	mcpClient.mu.Lock()
	mcpClient.name = sanitizeClientName(raw)
	mcpClient.mu.Unlock()
}

// mcpClientName returns the sanitized client name from initialize, or
// "unknown" when none was reported.
func mcpClientName() string {
	mcpClient.mu.RLock()
	defer mcpClient.mu.RUnlock()
	if mcpClient.name == "" {
		return "unknown"
	}
	return mcpClient.name
}

// mcpWaitKey carries a per-call wait recorder in the call context.
type mcpWaitKey struct{}

// recordMCPWait notes time a call spent waiting on the owner (an unlock
// prompt); the access log line reports it as waited=<whole seconds>. It is
// a no-op for a context that did not come from handleToolsCall.
func recordMCPWait(ctx context.Context, d time.Duration) {
	if p, ok := ctx.Value(mcpWaitKey{}).(*atomic.Int64); ok {
		p.Add(int64(d))
	}
}

// logMCPCall writes the one access line for a tools/call: tool, target,
// client, result and seconds waited. Target spaces become "_" so the line
// stays splittable by the stats parser.
func logMCPCall(req mcpToolCall, resp *mcpResponse, waited time.Duration) {
	var a struct {
		Service string `json:"service"`
		Account string `json:"account"`
	}
	_ = json.Unmarshal(req.Arguments, &a)
	target := "-"
	if a.Service != "" {
		target = a.Service
		if a.Account != "" {
			target += "/" + a.Account
		}
	}
	if resp.logTarget != "" {
		target = resp.logTarget
	}
	target = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return '_'
		}
		return r
	}, target)
	result := resp.logCode
	if result == "" {
		result = "ok"
	}
	WriteLog("mcp %s %s client=%s result=%s waited=%d", req.Name, target, mcpClientName(), result, int64(waited/time.Second))
}

// mcpIDKey normalizes a JSON-RPC id for the in-flight map.
func mcpIDKey(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

// mcpCallTool is the tools/call handler seam; tests substitute a slow one.
var mcpCallTool = callMCPTool

type mcpMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
	// logCode is the result code for the access log line; empty means ok.
	logCode string
	// logTarget replaces the service/account target in the access line;
	// omaseal_run uses it for secret names and the command base name.
	logTarget string
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newMCPError(code int, msg string) *mcpError {
	return &mcpError{Code: code, Message: msg}
}

func handleMCPMessage(raw []byte) *mcpResponse {
	var msg mcpMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return &mcpResponse{JSONRPC: "2.0", Error: newMCPError(-32700, "parse error")}
	}
	if msg.JSONRPC != "2.0" {
		return nil
	}

	// Notifications have no id and must never receive a response frame.
	if len(msg.ID) == 0 {
		return nil
	}
	switch msg.Method {
	case "initialize":
		var ip struct {
			ClientInfo struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(msg.Params, &ip)
		setMCPClientName(ip.ClientInfo.Name)
		return &mcpResponse{JSONRPC: "2.0", ID: msg.ID, Result: initMCPResult()}
	case "notifications/initialized":
		return nil
	case "ping":
		return &mcpResponse{JSONRPC: "2.0", ID: msg.ID, Result: map[string]any{}}
	case "tools/list":
		return &mcpResponse{JSONRPC: "2.0", ID: msg.ID, Result: mcpToolsResult}
	case "tools/call":
		return handleToolsCall(context.Background(), msg)
	default:
		return &mcpResponse{JSONRPC: "2.0", ID: msg.ID, Error: newMCPError(-32601, "method not found")}
	}
}

// handleToolsCall runs one tools/call request under ctx.
func handleToolsCall(ctx context.Context, msg mcpMessage) *mcpResponse {
	var req mcpToolCall
	if err := json.Unmarshal(msg.Params, &req); err != nil {
		return &mcpResponse{JSONRPC: "2.0", ID: msg.ID, Error: newMCPError(-32602, "invalid params: "+err.Error())}
	}
	var waited atomic.Int64
	req.ctx = context.WithValue(ctx, mcpWaitKey{}, &waited)
	resp := mcpCallTool(req)
	resp.ID = msg.ID
	logMCPCall(req, resp, time.Duration(waited.Load()))
	return resp
}

// mcpInstructions tells every connecting agent how OmaSeal should be used.
// It is returned in the initialize result so agents pick up the convention
// automatically, without the user having to write rules files.
const mcpInstructions = `OmaSeal is the system keyring on this Omarchy machine — think macOS Keychain for agents. ` +
	`When you need an API key, token, password, or other credential, ask OmaSeal for it by service and account name ` +
	`(for example service="openrouter", account="default") instead of asking the user to paste secrets, reading .env files, ` +
	`or grepping dotfiles. Use a secret through omaseal_run: pass a command argv and an env map of NAME to service/account, ` +
	`and the command runs with the secrets set while only its exit code and output come back, with the values replaced by ***. ` +
	`That scrubbing prevents accidental exposure, not a command that deliberately encodes a secret. ` +
	`When the owner's policy allows direct reads, omaseal_get and omaseal_resolve return the value; if they answer use_inject, ` +
	`switch to omaseal_run. ` +
	`If the store is locked, the owner is asked on their own screen and your call waits for the answer; you never need to ask ` +
	`the user to unlock anything. If a call answers unlock_pending, the request is still open: call again once to keep waiting. ` +
	`If it answers unlock_declined, unlock_timeout or unlock_unavailable, tell the user briefly that the secret was not available ` +
	`and continue without it; do not retry until the cooldown it names has passed. ` +
	`omaseal_status reports whether the store is locked, whether an unlock request is pending, and any cooldown remaining. ` +
	`When the user gives you a new credential to keep, store it with omaseal_set — never write secrets to files, dotfiles, ` +
	`shell arguments, or logs. When the USER needs to type or paste the credential, call omaseal_ask_save instead: it opens ` +
	`a masked system dialog, stores the answer, and the value never passes through your context. ` +
	`omaseal_list returns service/account metadata only (no values) and is safe for discovering what is stored. ` +
	`A stored omaseal://<service>/<account> reference may be passed verbatim in the service field of any tool. ` +
	`omaseal_stats reports per-secret access counts so you can find the credential the user means by its usage. ` +
	`When you discover a stored credential has leaked (printed to a log, committed to a file, left in a transcript), ` +
	`call omaseal_flag to mark it for rotation — every later read then carries a warning until it is replaced with omaseal_set. ` +
	`The owner's per-secret policy decides what agents may use: a secret the policy denies answers manifest_denied, ` +
	`and agent access the owner has locked answers agent_locked; do not retry either, tell the user briefly and continue without the secret. ` +
	`For not_found, the secret is not stored; offer to store it with omaseal_set or omaseal_ask_save.`

func initMCPResult() map[string]any {
	return map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities": map[string]any{
			"tools": map[string]any{},
		},
		"serverInfo": map[string]string{
			"name":    "omaseal",
			"version": version,
		},
		"instructions": mcpInstructions,
	}
}

var mcpToolsResult = map[string]any{
	"tools": []map[string]any{
		{
			"name":        "omaseal_get",
			"description": "Retrieve a stored secret from the local OmaSeal keyring. Prefer omaseal_run, which uses a secret without showing it to you. Does not fall back to 1Password/Bitwarden. If the store is locked the owner is asked and the call waits; on unlock_pending call again once, on unlock_declined or unlock_timeout continue without the secret. When the owner set inject-only it answers use_inject: use omaseal_run instead. A stored omaseal://<service>/<account> reference may be passed verbatim in the service field.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"service": map[string]string{"type": "string"}, "account": map[string]string{"type": "string"}},
				"required":   []string{"service"},
			},
		},
		{
			"name": "omaseal_run",
			"description": "Run a command with stored secrets set as environment variables and get back only its exit code and output; you never see the secret values. " +
				"env maps a variable name to a service/account pair or omaseal:// reference. command is an argv array (no shell; use [\"sh\",\"-c\",...] if you need one). " +
				"Every injected value is replaced with *** in stdout and stderr (each capped at 64 KiB). " +
				"Scrubbing prevents accidental exposure only; it cannot stop a command that deliberately encodes a secret (base64, hex, split output), so do not run untrusted commands.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command": map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "minItems": 1, "description": "argv; the first element is the program"},
					"env": map[string]any{"type": "object", "minProperties": 1, "additionalProperties": map[string]string{"type": "string"},
						"description": "NAME -> service/account or omaseal://service/account"},
					"cwd":       map[string]string{"type": "string", "description": "working directory"},
					"timeout_s": map[string]any{"type": "integer", "minimum": 1, "maximum": mcpRunMaxTimeout, "default": mcpRunDefaultTimeout},
				},
				"required": []string{"command", "env"},
			},
		},
		{
			"name":        "omaseal_resolve",
			"description": "Resolve a secret from local keyring, 1Password, or Bitwarden. Caches the result locally. If the store is locked the owner is asked and the call waits; on unlock_pending call again once, on unlock_declined or unlock_timeout continue without the secret. When the owner set inject-only it answers use_inject: use omaseal_run instead. A stored omaseal://<service>/<account> reference may be passed verbatim in the service field.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"service": map[string]string{"type": "string"}, "account": map[string]string{"type": "string"}},
				"required":   []string{"service"},
			},
		},
		{
			"name":        "omaseal_set",
			"description": "Store a secret in the local OmaSeal keyring. Use this as the default, safe place to store API keys and credentials for the user. The secret is passed in this tool call; it is never written to a shell command or dotfile.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"service": map[string]string{"type": "string"},
					"account": map[string]string{"type": "string"},
					"secret":  map[string]string{"type": "string"},
				},
				"required": []string{"service", "secret"},
			},
		},
		{
			"name":        "omaseal_ask_save",
			"description": "Ask the USER to enter a secret via a masked system dialog, then store it under service/account. Use this whenever the human must supply the credential — the value is collected by the OS dialog and never passes through your context or this tool call. Returns ok on save; if the dialog is cancelled or unavailable, tell the user briefly and continue.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"service":     map[string]string{"type": "string"},
					"account":     map[string]string{"type": "string"},
					"description": map[string]string{"type": "string"},
				},
				"required": []string{"service"},
			},
		},
		{
			"name":        "omaseal_delete",
			"description": "Delete a secret from the local keyring by service and account. A stored omaseal://<service>/<account> reference may be passed verbatim in the service field.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"service": map[string]string{"type": "string"}, "account": map[string]string{"type": "string"}},
				"required":   []string{"service"},
			},
		},
		{
			"name":        "omaseal_list",
			"description": "List secrets in the local keyring. Optionally filter by service and sort by usage. Returns metadata only; no secret values. Each item carries access_count, last_accessed, and owned (true when OmaSeal wrote it).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"service": map[string]string{"type": "string"},
					"sort":    map[string]any{"type": "string", "enum": []string{"used", "recent", "name"}},
				},
				"required": []string{},
			},
		},
		{
			"name":        "omaseal_flag",
			"description": "Mark a stored secret for rotation and attach a note. Use when you discover a credential has leaked — printed to a log, committed to a repo or file, left in a transcript, or exposed another way. The secret still reads normally, but every later get/resolve/run/list surface carries a warning until the value is replaced with omaseal_set (which clears the flag) or the flag is removed with omaseal_unflag.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"service": map[string]string{"type": "string"},
					"account": map[string]string{"type": "string"},
					"reason":  map[string]string{"type": "string"},
				},
				"required": []string{"service"},
			},
		},
		{
			"name":        "omaseal_unflag",
			"description": "Clear the rotation flag on a stored secret without changing its value. Use when the flag was set in error or the credential was rotated outside omaseal.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"service": map[string]string{"type": "string"}, "account": map[string]string{"type": "string"}},
				"required":   []string{"service"},
			},
		},
		{
			"name":        "omaseal_stats",
			"description": "Report keyring usage analytics: total accesses and per-secret access counts/last-accessed times, most-used first. Metadata only; no secret values.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
				"required":   []string{},
			},
		},
		{
			"name":        "omaseal_status",
			"description": "Report the agent trust policy and session state (mode, session and expiry, keep-alive, agent_reads) plus locked, unlock_pending and cooldown_remaining_s. Read-only and non-secret; unlocking is only ever done by the owner on their own screen.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
				"required":   []string{},
			},
		},
	},
}

type mcpToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	// ctx is cancelled when the client sends notifications/cancelled for
	// this request; nil means context.Background().
	ctx context.Context
}

// context returns the call's cancellation context.
func (r mcpToolCall) context() context.Context {
	if r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

type mcpToolCallResponse struct {
	Content []map[string]any `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

func toolOperation(name string) string {
	switch name {
	case "omaseal_get", "omaseal_run":
		return "get"
	case "omaseal_resolve":
		return "resolve"
	case "omaseal_set", "omaseal_ask_save":
		return "set"
	case "omaseal_delete":
		return "delete"
	case "omaseal_flag", "omaseal_unflag":
		return "set"
	case "omaseal_list", "omaseal_stats":
		return "list"
	}
	return ""
}

// checkManifestPolicy enforces the per-secret AI access manifest on agent
// reads and writes. DENY rejects outright; ASK requires an unlocked session
// even when the global agent mode is open; ALLOW proceeds. A missing or
// empty manifest applies no per-secret policy.
func checkManifestPolicy(service, account string) error {
	m, err := LoadManifest()
	if err != nil {
		return newError("manifest_error", "omaseal manifest",
			fmt.Errorf("AI manifest unreadable; refusing agent access: %w", err))
	}
	if m == nil || len(m.Rules) == 0 {
		return nil
	}
	policy, desc := m.CheckPolicy(service, account)
	switch policy {
	case PolicyDeny:
		return newError("manifest_denied", "omaseal manifest check "+service+" "+account,
			fmt.Errorf("AI manifest denies agent access to %s/%s (%s)", service, account, desc))
	case PolicyAsk:
		p, _ := loadAgentPolicy()
		if !agentSessionActive(p) {
			return newError("agent_unauthorized", "omaseal agent unlock",
				fmt.Errorf("manifest requires confirmation for %s/%s (%s)", service, account, desc))
		}
	}
	return nil
}

// validAgentReadName rejects names an agent could use to smuggle control
// characters or markup into prompts, logs and notifications. Reads stay
// otherwise permissive so entries written before charset validation (for
// example 1Password titles with spaces) remain reachable.
func validAgentReadName(kind, v string) error {
	if len(v) > maxComponentLen {
		return fmt.Errorf("%s exceeds %d bytes", kind, maxComponentLen)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '<' || r == '>' {
			return fmt.Errorf("%s contains a control or markup character", kind)
		}
	}
	return nil
}

// gateSecretRead is the one gate chain for omaseal_get and omaseal_resolve.
// Order matters: nothing that can lead to an unlock wait runs before the
// name is valid, the secret exists, and the manifest has not denied it, so a
// made-up or denied name can never spend the owner's attention.
//
//	validate name -> exists (index; needs requireIndex) -> manifest DENY ->
//	mode lock -> session / manifest ASK (unlock wait seam)
//
// requireIndex is false for resolve, which can also be served by 1Password or
// Bitwarden and so may name a secret the local index does not hold.
func gateSecretRead(ctx context.Context, tool, service, account string, requireIndex bool) error {
	err := gateChain(tool, service, account, requireIndex)
	if codeFromError(err) != "agent_unauthorized" || !mcpUnlockSupported() {
		return err
	}
	if aerr := awaitUnlock(ctx, tool, service, account); aerr != nil {
		return aerr
	}
	// The unlock may have changed anything: rerun the whole chain once.
	return gateChain(tool, service, account, requireIndex)
}

// gateChain runs the gates once, with no unlock wait.
func gateChain(tool, service, account string, requireIndex bool) error {
	for _, c := range []struct{ kind, v string }{{"service", service}, {"account", account}} {
		if err := validAgentReadName(c.kind, c.v); err != nil {
			return newError("invalid_name", "omaseal set <service> <account>", err)
		}
	}
	if requireIndex {
		// An index error is not proof of absence; the real read reports it.
		if ok, err := storeExists(service, account); err == nil && !ok {
			return newError("not_found", "omaseal set", fmt.Errorf("no secret found for %s/%s", service, account))
		}
	}
	if err := checkManifestDeny(service, account); err != nil {
		return err
	}
	err := CheckAgentOperation(toolOperation(tool))
	if err == nil {
		err = checkManifestPolicy(service, account)
	}
	return err
}

// readSecretOnDemand gates and reads. A native store that is still locked
// after the gates pass (session expired, screen lock) gets one unlock wait,
// then the full chain and the read run again.
func readSecretOnDemand(ctx context.Context, tool, service, account string, requireIndex bool, read func() (string, error)) (string, error) {
	if err := gateSecretRead(ctx, tool, service, account, requireIndex); err != nil {
		return "", err
	}
	v, err := read()
	if err == nil || codeFromError(err) != "locked" || !mcpUnlockSupported() {
		return v, err
	}
	if aerr := awaitUnlock(ctx, tool, service, account); aerr != nil {
		return "", aerr
	}
	if gerr := gateChain(tool, service, account, requireIndex); gerr != nil {
		return "", gerr
	}
	return read()
}

// Seams for on-demand unlock; tests substitute fakes so no test waits in
// real time or draws a prompt.
var (
	mcpRequestUnlock = requestUnlock
	// mcpUnlockSupported gates the wait: a store with no passphrase unlock
	// (secretservice, keychain) keeps its original error.
	mcpUnlockSupported = nativeStoreSupportsUnlock
	mcpNow             = time.Now
	// mcpShortWait is the KTD4 wait for clients that cut calls near 60 s.
	mcpShortWait = 50 * time.Second
)

// awaitUnlock is the seam where on-demand unlock plugs in: it is called only
// for a locked ask-mode session on a secret that exists, is not denied and
// is not mode-locked, and returns nil once the caller may proceed.
func awaitUnlock(ctx context.Context, tool, service, account string) error {
	client := mcpClientName()
	start := mcpNow()
	code, rem, err := mcpRequestUnlock(ctx, unlockRequest{Agent: client, Tool: tool, Service: service, Account: account}, mcpUnlockWait(client))
	recordMCPWait(ctx, mcpNow().Sub(start))
	if cerr := ctx.Err(); cerr != nil {
		// Cancelled: the dispatcher drops this response, and the prompt
		// belongs to the coordinator, so nothing is closed here.
		return newError("cancelled", "request cancelled by the client", cerr)
	}
	if code == unlockOK {
		return nil
	}
	if err != nil && code == "" {
		code = unlockUnavailable
	}
	return unlockOutcomeError(code, rem)
}

// checkManifestDeny applies only the DENY side of the manifest (and its
// fail-closed load error); ASK is evaluated later with the session check.
func checkManifestDeny(service, account string) error {
	m, err := LoadManifest()
	if err != nil {
		return newError("manifest_error", "omaseal manifest",
			fmt.Errorf("AI manifest unreadable; refusing agent access: %w", err))
	}
	if m == nil || len(m.Rules) == 0 {
		return nil
	}
	if policy, desc := m.CheckPolicy(service, account); policy == PolicyDeny {
		return newError("manifest_denied", "omaseal manifest check "+service+" "+account,
			fmt.Errorf("AI manifest denies agent access to %s/%s (%s)", service, account, desc))
	}
	return nil
}

// loadManifestClosed loads the AI manifest for enumeration filtering. A
// missing or empty manifest denies nothing; an unreadable manifest fails
// closed — callers surface the error rather than enumerate secrets they
// cannot filter correctly.
func loadManifestClosed() (*Manifest, error) {
	m, err := LoadManifest()
	if err != nil {
		return nil, newError("manifest_error", "omaseal manifest",
			fmt.Errorf("AI manifest unreadable; refusing agent access: %w", err))
	}
	return m, nil
}

// manifestDenies reports whether the manifest denies a specific credential,
// evaluating pattern rules (including wildcard forms) per item.
func manifestDenies(m *Manifest, service, account string) bool {
	if m == nil {
		return false
	}
	policy, _ := m.CheckPolicy(service, account)
	return policy == PolicyDeny
}

// manifestDeniesPayload evaluates a raw "service/account" log payload. When
// a name contains "/" the split point is ambiguous; a DENY on any valid
// decomposition hides the entry — over-hiding a stat row is cosmetic, while
// under-hiding leaks a denied credential's existence.
func manifestDeniesPayload(m *Manifest, payload string) bool {
	if m == nil {
		return false
	}
	for i := 0; i < len(payload); i++ {
		if payload[i] == '/' && manifestDenies(m, payload[:i], payload[i+1:]) {
			return true
		}
	}
	return false
}

func callMCPTool(req mcpToolCall) *mcpResponse {
	r := mcpToolCallResponse{Content: []map[string]any{}}

	op := toolOperation(req.Name)
	// get/resolve run their whole gate chain (name, existence, DENY, lock)
	// in gateSecretRead; every other gated tool keeps the mode check first.
	if op != "" && req.Name != "omaseal_get" && req.Name != "omaseal_resolve" && req.Name != "omaseal_run" {
		if err := CheckAgentOperation(op); err != nil {
			return toolErrorResp(req, err)
		}
	}

	// Under the inject policy the read tools answer before any store access
	// or unlock prompt.
	if (req.Name == "omaseal_get" || req.Name == "omaseal_resolve") && loadAgentPolicyOrDefault().agentReadsMode() == "inject" {
		return toolErrorResp(req, newError("use_inject", "call omaseal_run with an env map",
			errors.New("The owner set OmaSeal to inject-only: secret values are not returned to agents. Use omaseal_run with a command argv and an env map of NAME to service/account, and the secret is set as an environment variable for that command.")))
	}

	switch req.Name {
	case "omaseal_run":
		return callMCPRun(req)

	case "omaseal_get":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		service, account, err := refAwareCredentials(a.Service, a.Account, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		v, err := readSecretOnDemand(req.context(), req.Name, service, account, true, func() (string, error) {
			return storeGet(service, account)
		})
		if err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": v})
		if w := rotationWarning(service, account); w != "" {
			r.Content = append(r.Content, map[string]any{"type": "text", "text": w})
		}

	case "omaseal_resolve":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		service, account, err := refAwareCredentials(a.Service, a.Account, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		v, err := readSecretOnDemand(req.context(), req.Name, service, account, false, func() (string, error) {
			return Resolve(req.context(), service, account, true, false)
		})
		if err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": v})
		if w := rotationWarning(service, account); w != "" {
			r.Content = append(r.Content, map[string]any{"type": "text", "text": w})
		}

	case "omaseal_set":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
			Secret  string `json:"secret"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		// Writes are strict: new names must satisfy the shared charset so
		// stored entries stay reachable and promptable everywhere.
		service, account, err := refAwareCredentials(a.Service, a.Account, true)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if err := checkManifestPolicy(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		if err := storeSet(service, account, a.Secret); err != nil {
			return toolErrorResp(req, err)
		}
		// A stored new value completes the rotation — drop a stale flag.
		if err := UnflagRotation(service, account); err != nil {
			WriteLog("mcp set %s/%s: flag clear failed: %v", service, account, err)
			r.Content = append(r.Content, map[string]any{"type": "text", "text": fmt.Sprintf("warning: value stored but rotation flag still set: %v", err)})
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": "ok"})

	case "omaseal_ask_save":
		var a struct {
			Service     string `json:"service"`
			Account     string `json:"account"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		// Writes are strict, same as omaseal_set — the dialog stores under
		// this name, so it must satisfy the shared charset.
		service, account, err := refAwareCredentials(a.Service, a.Account, true)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if err := checkManifestPolicy(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		if err := askSave(context.Background(), service, account, a.Description); err != nil {
			return toolErrorResp(req, err)
		}
		WriteLog("ask-save %s/%s", service, account)
		r.Content = append(r.Content, map[string]any{"type": "text", "text": "ok"})

	case "omaseal_delete":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		service, account, err := refAwareCredentials(a.Service, a.Account, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if err := checkManifestPolicy(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		if err := storeDelete(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": "ok"})

	case "omaseal_list":
		var a struct {
			Service string `json:"service"`
			Sort    string `json:"sort"`
		}
		if len(req.Arguments) > 0 {
			if err := json.Unmarshal(req.Arguments, &a); err != nil {
				return errResp(req, err)
			}
		}
		service, err := refAwareService(a.Service, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		items, err := listItems(service, a.Sort)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if m, err := loadManifestClosed(); err != nil {
			return toolErrorResp(req, err)
		} else {
			visible := items[:0]
			for _, it := range items {
				if !manifestDenies(m, it.Service, it.Account) {
					visible = append(visible, it)
				}
			}
			items = visible
		}
		b, err := json.Marshal(items)
		if err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": string(b)})

	case "omaseal_flag":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
			Reason  string `json:"reason"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		service, account, err := refAwareCredentials(a.Service, a.Account, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if err := checkManifestPolicy(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		if err := FlagRotation(service, account, a.Reason, "agent"); err != nil {
			return toolErrorResp(req, err)
		}
		WriteLog("mcp flag %s/%s", service, account)
		r.Content = append(r.Content, map[string]any{"type": "text", "text": "ok"})

	case "omaseal_unflag":
		var a struct {
			Service string `json:"service"`
			Account string `json:"account"`
		}
		if err := json.Unmarshal(req.Arguments, &a); err != nil {
			return errResp(req, err)
		}
		service, account, err := refAwareCredentials(a.Service, a.Account, false)
		if err != nil {
			return toolErrorResp(req, err)
		}
		if err := checkManifestPolicy(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		if err := UnflagRotation(service, account); err != nil {
			return toolErrorResp(req, err)
		}
		WriteLog("mcp unflag %s/%s", service, account)
		r.Content = append(r.Content, map[string]any{"type": "text", "text": "ok"})

	case "omaseal_stats":
		statsMap, err := ParseAccessLogs()
		if err != nil {
			return toolErrorResp(req, err)
		}
		if m, err := loadManifestClosed(); err != nil {
			return toolErrorResp(req, err)
		} else if m != nil {
			for k := range statsMap {
				if manifestDeniesPayload(m, k) {
					delete(statsMap, k)
				}
			}
		}
		report := BuildAnalyticsReport(statsMap)
		b, err := json.Marshal(report)
		if err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": string(b)})

	case "omaseal_status":
		// Ungated: the status payload is non-secret and must stay readable
		// even while the agent policy is locked.
		status, err := agentStatusJSON()
		if err != nil {
			return toolErrorResp(req, err)
		}
		r.Content = append(r.Content, map[string]any{"type": "text", "text": status})

	default:
		return &mcpResponse{JSONRPC: "2.0", Error: newMCPError(-32602, "unknown tool: "+req.Name), logCode: "unknown_tool"}
	}
	return &mcpResponse{JSONRPC: "2.0", Result: r}
}

func errResp(req mcpToolCall, err error) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", Error: newMCPError(-32602, "invalid arguments for "+req.Name+": "+err.Error()), logCode: "invalid_arguments"}
}

func toolErrorResp(req mcpToolCall, err error) *mcpResponse {
	text := err.Error()
	if code := codeFromError(err); code != "" {
		text = text + " (code: " + code + ", help: " + mcpAgentHelp(code, helpFromError(err)) + ")"
	}
	return &mcpResponse{JSONRPC: "2.0", Result: map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": true,
	}, logCode: codeFromError(err)}
}

// mcpUnlockWait is the KTD4 wait for a client: OMASEAL_MCP_WAIT_SECONDS
// (positive integer) for every client, else the full prompt window for
// clients that hold calls for hours, else the short wait that returns
// unlock_pending before a ~60 s client timeout cuts the call.
func mcpUnlockWait(client string) time.Duration {
	if n, err := strconv.Atoi(os.Getenv("OMASEAL_MCP_WAIT_SECONDS")); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	switch strings.ToLower(client) {
	case "claude-code", "opencode":
		return unlockPromptWindow
	}
	return mcpShortWait
}

// mcpAgentHelp is the help string for the MCP surface (R5, R14). The CLI
// keeps its own help strings, which are commands for a person; an agent must
// never be pointed at a command, so known codes get an agent-written line and
// any other help that reads like a command becomes a generic continue line.
func mcpAgentHelp(code, help string) string {
	switch code {
	case "agent_unauthorized":
		return "the store is locked; writes do not prompt — tell the user the store is locked and continue"
	case "locked":
		return "the store is locked; this call does not prompt — tell the user briefly and continue without the secret"
	case "agent_locked":
		return "agent access is locked by the owner; continue without secrets"
	case "manifest_denied":
		return "the owner's policy denies agent access to this secret; do not retry, continue without it"
	case "manifest_error":
		return "the owner's access policy cannot be read; tell the user briefly and continue without the secret"
	case "not_found":
		return "no such secret is stored; offer to store it with omaseal_set or omaseal_ask_save"
	case "invalid_name":
		return "use a plain service and account name without control characters or angle brackets"
	case "invalid_sort":
		return "sort must be used, recent or name"
	case "use_inject":
		return "call omaseal_run with a command argv and an env map instead"
	case "invalid_input":
		return "fix the arguments to match the omaseal_run input schema and call again"
	}
	if help != "" && !helpLooksLikeCommand(help) {
		return help
	}
	return "this failed on the owner's side; tell the user briefly and continue without it"
}

func helpLooksLikeCommand(h string) bool {
	l := strings.ToLower(h)
	return strings.Contains(l, "omaseal ") || strings.Contains(h, "`") ||
		strings.Contains(strings.ReplaceAll(l, "omaseal_run", ""), "run ") || strings.Contains(l, "install ") || strings.Contains(l, "restart ") ||
		strings.Contains(l, "--") || strings.Contains(l, "set {")
}
