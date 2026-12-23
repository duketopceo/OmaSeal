package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// ipcRequest holds the supported payload shapes.
// The secret value is intentionally not here; set must go through the CLI
// with stdin, never through shell arguments or JSON payloads.
type ipcRequest struct {
	Service string `json:"service"`
	Account string `json:"account"`
	Sort    string `json:"sort"`
}

type ipcResponse struct {
	OK     string           `json:"ok,omitempty"`
	Secret string           `json:"secret,omitempty"`
	Items  []Item           `json:"items,omitempty"`
	Stats  *AnalyticsReport `json:"stats,omitempty"`
	Error  string           `json:"error,omitempty"`
	Code   string           `json:"code,omitempty"`
	Help   string           `json:"help,omitempty"`
	// Verdict fields — populated by `test` only; metadata, never key
	// material or provider response bodies. Flattened TestResult; nil on
	// other verbs so nothing test-shaped serializes.
	*TestResult `json:",omitempty"`
}

// stdinIsTTY is the terminal-detection seam — tests stub it to drive both
// sides of the piped-secret check.
var stdinIsTTY = isStdinTTY

// listItems is the list seam — List() speaks DBus directly and ignores the
// keyring provider, so mock-keyring tests substitute the whole pipeline.
var listItems = listWithUsage

func runIPC(method string, jsonArgs string) {
	resp, code := ipcDispatch(method, jsonArgs, os.Stdin)
	writeJSON(resp)
	if code != 0 {
		os.Exit(code)
	}
}

// ipcDispatch is the testable core of `omaseal ipc` — it returns the
// response object and exit code instead of printing and exiting inline.
// stdin is injected so `set` can be tested without a real pipe.
// ipcTarget extracts service/account from a call's JSON args for telemetry —
// best-effort, empty on parse failure, and never includes the secret value.
func ipcTarget(jsonArgs string) string {
	var a struct {
		Service string `json:"service"`
		Account string `json:"account"`
	}
	if err := json.Unmarshal([]byte(jsonArgs), &a); err != nil {
		return ""
	}
	if a.Account == "" {
		return a.Service
	}
	return a.Service + "/" + a.Account
}

func ipcDispatch(method string, jsonArgs string, stdin io.Reader) (ipcResponse, int) {
	var resp ipcResponse
	start := time.Now()
	fail := func(err error, help string) (ipcResponse, int) {
		resp.Error = err.Error()
		resp.Code = codeFromError(err)
		resp.Help = help
		logOpResult("ipc-"+method, ipcTarget(jsonArgs), start, err)
		return resp, 1
	}
	failMsg := func(msg, code, help string) (ipcResponse, int) {
		resp.Error = msg
		resp.Code = code
		resp.Help = help
		WriteLog("op=ipc-%s target=\"%s\" dur=%dms result=error code=%s",
			method, ipcTarget(jsonArgs), time.Since(start).Milliseconds(), code)
		return resp, 1
	}
	badJSON := func(err error, help string) (ipcResponse, int) {
		return failMsg("invalid json: "+err.Error(), "invalid_json", help)
	}

	switch method {
	case "ping":
		resp.OK = "pong"

	case "get":
		var req ipcRequest
		if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
			return badJSON(err, "omaseal ipc get '{\"service\":\"...\",\"account\":\"...\"}'")
		}
		service, account, err := refAwareCredentials(req.Service, req.Account, false)
		if err != nil {
			return fail(err, helpFromError(err))
		}
		secret, err := storeGet(service, account)
		if err != nil {
			return fail(err, helpFromError(err))
		}
		WriteLog("access %s/%s caller=ipc", service, account)
		resp.Secret = secret

	case "set":
		var req ipcRequest
		if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
			return badJSON(err, "omaseal ipc set '{\"service\":\"...\",\"account\":\"...\"}' < secret.txt")
		}
		// Writes are strict: new names must satisfy the shared charset.
		service, account, verr := refAwareCredentials(req.Service, req.Account, true)
		if verr != nil {
			return fail(verr, helpFromError(verr))
		}
		// The secret arrives on stdin — never inside the JSON payload. A TTY
		// stdin would turn the read into an interactive prompt on a terminal
		// the IPC caller may not own; a held-open pipe would block forever —
		// both are rejected with a typed error instead of hanging.
		if stdinIsTTY() {
			return failMsg("ipc set requires a piped secret on stdin",
				"invalid_secret",
				"omaseal ipc set '{\"service\":\"...\",\"account\":\"...\"}' < secret.txt")
		}
		secret, err := readSecretFrom(stdin, 30*time.Second)
		if err != nil || secret == "" {
			msg := "reading secret from stdin"
			if err != nil {
				msg += ": " + err.Error()
			}
			return failMsg(msg, "invalid_secret",
				"omaseal ipc set '{\"service\":\"...\",\"account\":\"...\"}' < secret.txt")
		}
		if err := storeSet(service, account, secret); err != nil {
			return fail(err, helpFromError(err))
		}
		if err := clearTestResult(service, account); err != nil {
			WriteLog("ipc set %s/%s: test clear failed: %v", service, account, err)
		}
		resp.OK = "ok"

	case "del", "delete":
		var req ipcRequest
		if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
			return badJSON(err, "omaseal ipc del '{\"service\":\"...\",\"account\":\"...\"}'")
		}
		service, account, verr := refAwareCredentials(req.Service, req.Account, false)
		if verr != nil {
			return fail(verr, helpFromError(verr))
		}
		if err := storeDelete(service, account); err != nil {
			return fail(err, helpFromError(err))
		}
		clearItemMeta(service, account)
		resp.OK = "ok"

	case "list":
		var req ipcRequest
		if s := strings.TrimSpace(jsonArgs); s != "" {
			if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
				return badJSON(err, "omaseal ipc list '{\"service\":\"...\"}'")
			}
		}
		service, serr := refAwareService(req.Service, false)
		if serr != nil {
			return failMsg(serr.Error(), "invalid_name",
				"omaseal ipc list '{\"service\":\"...\"}'")
		}
		items, err := listItems(service, req.Sort)
		if err != nil {
			return fail(err, helpFromError(err))
		}
		// Names are trusted-channel metadata, but a persisted verdict
		// leaks existence/validity — the same thing the DENY gate on
		// `test` withholds — so DENY items keep the row minus last_test_*.
		// An unreadable manifest cannot prove any item is allowed: fail
		// closed and strip the fields for all rows.
		if m, merr := LoadManifest(); merr != nil {
			for i := range items {
				clearItemTestFields(&items[i])
			}
		} else if m != nil {
			for i := range items {
				if manifestDenies(m, items[i].Service, items[i].Account) {
					clearItemTestFields(&items[i])
				}
			}
		}
		resp.Items = items

	case "stats", "analytics":
		report, err := GetAnalyticsReport()
		if err != nil {
			return fail(err, helpFromError(err))
		}
		resp.Stats = report

	case "resolve":
		var req ipcRequest
		if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
			return badJSON(err, "omaseal ipc resolve '{\"service\":\"...\",\"account\":\"...\"}'")
		}
		service, account, verr := refAwareCredentials(req.Service, req.Account, false)
		if verr != nil {
			return fail(verr, helpFromError(verr))
		}
		secret, err := Resolve(context.Background(), service, account, true, false)
		if err != nil {
			return fail(err, helpFromError(err))
		}
		WriteLog("access %s/%s caller=ipc", service, account)
		resp.Secret = secret

	case "test":
		var req ipcRequest
		if err := json.Unmarshal([]byte(jsonArgs), &req); err != nil {
			return badJSON(err, "omaseal ipc test '{\"service\":\"...\",\"account\":\"...\"}'")
		}
		service, account, err := refAwareCredentials(req.Service, req.Account, false)
		if err != nil {
			return fail(err, helpFromError(err))
		}
		// KTD4: test is a new capability class (egress, not another read),
		// so the trusted channel still honors global mode lock and
		// manifest DENY — a verdict leaks key existence and validity.
		// ASK is waived: the store lock is the gate a per-secret session
		// prompt would duplicate. The policy read fails closed like the
		// MCP gates — an unreadable policy cannot prove mode isn't lock.
		p, perr := loadAgentPolicy()
		if perr != nil {
			lerr := newError("agent_policy_read", "omaseal doctor",
				fmt.Errorf("cannot load agent policy: %w", perr))
			return fail(lerr, helpFromError(lerr))
		}
		if p.Mode == "lock" {
			lerr := newError("agent_locked", "omaseal ipc test",
				fmt.Errorf("agent access is locked"))
			return fail(lerr, helpFromError(lerr))
		}
		if err := checkManifestPolicyForTest(service, account); err != nil {
			return fail(err, helpFromError(err))
		}
		res, err := TestSecret(service, account, "ipc")
		if err != nil {
			return fail(err, helpFromError(err))
		}
		resp.OK = "ok"
		resp.TestResult = &res

	default:
		return failMsg("unknown method: "+method, "unknown_method",
			"omaseal ipc ping|get|set|del|list|stats|resolve|test")
	}

	return resp, 0
}

func writeJSON(v interface{}) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}
