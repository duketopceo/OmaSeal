package main

import "time"

// autoTestSecret is the test seam used after a save. Production calls
// TestSecret; tests that only exercise save semantics can stub it.
var autoTestSecret = TestSecret

// autoTestAfterSave validates a newly saved API key when its item already
// carries an api-key provider label. It is best-effort: save has succeeded,
// and an unavailable test must not turn the save into a failure. Manifest
// DENY and unreadable manifests fail closed before any store read or egress.
func autoTestAfterSave(service, account, caller string) *TestResult {
	lbl := LabelFor(service, account)
	if lbl == nil || lbl.Type != "api-key" || lbl.Provider == "" {
		return nil
	}
	if _, ok := providerRegistry[lbl.Provider]; !ok {
		return nil
	}
	// IPC set has no per-secret prompt, so an agent policy lock must also
	// suppress the implicit test. CLI saves are human-initiated and bypass
	// the agent policy, matching explicit `omaseal test` behavior.
	if caller == "ipc" {
		p, err := loadAgentPolicy()
		if err != nil {
			WriteLog("auto-test %s/%s: agent policy unreadable, skipped: %v", service, account, err)
			return nil
		}
		if p.Mode == "lock" {
			return nil
		}
	}
	m, err := loadManifestClosed()
	if err != nil {
		WriteLog("auto-test %s/%s: manifest unreadable, skipped: %v", service, account, err)
		return nil
	}
	if manifestDenies(m, service, account) {
		return nil
	}
	res, err := autoTestSecret(service, account, caller)
	if err != nil {
		WriteLog("auto-test %s/%s caller=%s failed: %v", service, account, caller, err)
		return nil
	}
	return &res
}

// autoTestNotice formats a save-time verdict for CLI stderr or MCP content.
// Returning empty means there was no label and no test ran.
func autoTestNotice(service, account string, res *TestResult) string {
	if res == nil {
		return ""
	}
	return "key test: " + formatVerdictLine(service, account, *res)
}

// filterStaleTestable keeps only candidates whose verdict is missing, belongs
// to another provider, or has passed its validation expiry. Invalid verdicts
// are intentionally excluded until the value or label changes: retesting a
// rejected key on every sweep would add egress without new information.
func filterStaleTestable(cands []Item) []Item {
	results, err := loadTestResults()
	if err != nil {
		// Without a readable tests sidecar, freshness cannot be proven.
		WriteLog("test --stale: tests load failed, testing all candidates: %v", err)
		return cands
	}
	now := time.Now().UTC()
	out := make([]Item, 0, len(cands))
	for _, it := range cands {
		r, ok := lookupStatEntry(results, it.Service, it.Account)
		if !ok {
			out = append(out, it)
			continue
		}
		if testResultDue(&r, it.Provider, now) {
			out = append(out, it)
		}
	}
	return out
}
