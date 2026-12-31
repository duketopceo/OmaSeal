package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/duketopceo/OmaSeal/engine/ui"
)

// Every successful secret read is counted: `get`, `reveal`, and `resolve`
// are logged by their CLI handlers, while MCP/IPC read paths emit an
// explicit `access` line so agent traffic is tallied too.
// The optional op=<op> capture between caller= and chain= keeps operation
// tags (e.g. op=test) out of the payload group — without it the tag is
// absorbed into m[2] and stats keys stop matching their items.
var accessLogRe = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?:get|reveal|resolve|access)\s+(.+?)(?:\s+caller=[a-z]+)?(?:\s+op=([a-z_]+))?(?:\s+chain=[0-9a-f]{64})?\s*$`)

// opTelemetryRe matches the structured failure lines emitted by logOpResult.
// Only failures are logged — successes already have stats lines — so every
// match is an error or timeout worth counting.
var opTelemetryRe = regexp.MustCompile(`^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+op=(\S+)\s+target="([^"]*)"\s+dur=(\d+)ms\s+result=(\w+)\s+code=(\S+?)(?:\s+chain=[0-9a-f]{64})?\s*$`)

// OpTelemetry aggregates the failure telemetry lines — the layer that makes
// wedged-daemon hangs, manifest denials, and error bursts visible.
type OpTelemetry struct {
	Failures  int            `json:"failures"`
	Timeouts  int            `json:"timeouts"`
	SlowestMs int64          `json:"slowest_ms"`
	ByCode    map[string]int `json:"by_code,omitempty"`
}

// AccessStat records the usage frequency and recency for a given secret.
// VerificationCount tracks internal op=test reads separately: health checks
// prove a key still works, but they are not disclosures to a caller.
type AccessStat struct {
	Service           string    `json:"service"`
	Account           string    `json:"account"`
	Count             int       `json:"access_count"`
	VerificationCount int       `json:"verification_count,omitempty"`
	LastAccessed      time.Time `json:"last_accessed"`
}

// AnalyticsReport is the top-level summary of keyring usage.
type AnalyticsReport struct {
	TotalAccesses      int          `json:"total_accesses"`
	TotalVerifications int          `json:"total_verifications,omitempty"`
	UniqueSecrets      int          `json:"unique_secrets"`
	Stats              []AccessStat `json:"stats"`
	Telemetry          *OpTelemetry `json:"telemetry,omitempty"`
}

// encodedStatKeyPrefix marks keys whose service or account needed escaping.
// Plain "service/account" keys stay byte-identical for existing sidecars and
// logs; names containing "/" or "%" switch to percent-escaped parts so
// (a/b, c) and (a, b/c) can never collide.
const encodedStatKeyPrefix = "%"

// statKey is the canonical, collision-free map key for a credential. It stays
// case-sensitive and backward-compatible for ordinary names.
func statKey(service, account string) string {
	if !strings.ContainsAny(service, "/%") && !strings.ContainsAny(account, "/%") {
		return service + "/" + account
	}
	return encodedStatKeyPrefix + url.PathEscape(service) + "/" + url.PathEscape(account)
}

// parseStatKey decodes a canonical key back into its service/account pair.
func parseStatKey(k string) (service, account string, ok bool) {
	if strings.HasPrefix(k, encodedStatKeyPrefix) {
		parts := strings.SplitN(k[1:], "/", 2)
		if len(parts) != 2 {
			return "", "", false
		}
		service, err1 := url.PathUnescape(parts[0])
		account, err2 := url.PathUnescape(parts[1])
		if err1 != nil || err2 != nil || service == "" || account == "" {
			return "", "", false
		}
		return service, account, true
	}
	return strings.Cut(k, "/")
}

// legacyStatKey is the pre-escaping format still present in sidecar files.
// Reads fall back to it so existing labels/tests/flags survive the upgrade.
func legacyStatKey(service, account string) string {
	return service + "/" + account
}

// statKeyCandidates lists the canonical key first and the legacy key second
// when they differ.
func statKeyCandidates(service, account string) []string {
	k := statKey(service, account)
	legacy := legacyStatKey(service, account)
	if legacy == k {
		return []string{k}
	}
	return []string{k, legacy}
}

// lookupStatEntry checks the canonical key before the legacy spelling.
func lookupStatEntry[T any](m map[string]T, service, account string) (T, bool) {
	for _, k := range statKeyCandidates(service, account) {
		if v, ok := m[k]; ok {
			return v, true
		}
	}
	var zero T
	return zero, false
}

// setStatEntry writes the canonical key and drops a stale legacy alias.
func setStatEntry[T any](m map[string]T, service, account string, v T) {
	k := statKey(service, account)
	m[k] = v
	if legacy := legacyStatKey(service, account); legacy != k {
		delete(m, legacy)
	}
}

// deleteStatEntry removes both canonical and legacy spellings.
func deleteStatEntry[T any](m map[string]T, service, account string) {
	delete(m, statKey(service, account))
	if legacy := legacyStatKey(service, account); legacy != statKey(service, account) {
		delete(m, legacy)
	}
}

// logHistory returns the live log path preceded by its rotated siblings
// (omaseal.log.N), oldest first — so stats and telemetry survive rotation
// and the logMaxBytes truncation.
func logHistory(path string) []string {
	var out []string
	if matches, _ := filepath.Glob(path + ".*"); true {
		var rotated []string
		for _, m := range matches {
			suffix := m[len(path):]
			if n, err := strconv.Atoi(suffix[1:]); err == nil && n > 0 {
				rotated = append(rotated, m)
			}
		}
		sort.Strings(rotated)
		out = append(out, rotated...)
	}
	return append(out, path)
}

// ParseAccessLogs reads the OmaSeal log file (plus any rotated siblings)
// and aggregates access statistics.
func ParseAccessLogs() (map[string]AccessStat, error) {
	path := LogPath()
	if path == "" {
		return nil, fmt.Errorf("cannot determine log path: %v", logInitErr)
	}
	merged := make(map[string]AccessStat)
	for _, p := range logHistory(path) {
		part, err := ParseAccessLogsFromFile(p)
		if err != nil {
			return nil, err
		}
		for k, s := range part {
			if cur, ok := merged[k]; ok {
				cur.Count += s.Count
				if s.LastAccessed.After(cur.LastAccessed) {
					cur.LastAccessed = s.LastAccessed
				}
				merged[k] = cur
			} else {
				merged[k] = s
			}
		}
	}
	return merged, nil
}

// ParseAccessLogsFromFile parses access statistics from a given log file.
func ParseAccessLogsFromFile(path string) (map[string]AccessStat, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]AccessStat), nil
		}
		return nil, err
	}
	defer f.Close()

	stats := make(map[string]AccessStat)
	scanner := bufio.NewScanner(f)
	// WriteLog bounds field lengths, but a pre-existing or hand-edited log
	// could hold longer lines; 1 MiB headroom keeps one giant line from
	// erroring every stats call.
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	layout := "2006/01/02 15:04:05"

	for scanner.Scan() {
		line := scanner.Text()
		m := accessLogRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}

		// WriteLog stamps local time; parse in the local zone so
		// last_accessed is not shifted by the host's UTC offset.
		ts, err := time.ParseInLocation(layout, m[1], time.Local)
		if err != nil {
			continue
		}

		// New producers emit canonical escaped keys. Legacy raw lines split at
		// the first slash, then re-canonicalize, so ambiguous legacy lines stay
		// readable without letting new keys collide.
		service, account, ok := parseStatKey(m[2])
		if !ok {
			continue
		}
		k := statKey(service, account)
		cur := stats[k]
		if cur.Service == "" {
			cur.Service, cur.Account = service, account
		}
		if m[3] == "test" {
			cur.VerificationCount++
			stats[k] = cur
			continue
		}
		cur.Count++
		if ts.After(cur.LastAccessed) {
			cur.LastAccessed = ts
		}
		stats[k] = cur
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return stats, nil
}

// ParseOpTelemetry aggregates the op= telemetry lines from the log file.
// A missing log is not an error — it just means no operations ran yet.
func ParseOpTelemetry(path string) (*OpTelemetry, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &OpTelemetry{}, nil
		}
		return nil, err
	}
	defer f.Close()

	t := &OpTelemetry{ByCode: map[string]int{}}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		m := opTelemetryRe.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		dur, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			continue
		}
		t.Failures++
		if m[4] == "timeout" {
			t.Timeouts++
		}
		t.ByCode[m[5]]++
		if dur > t.SlowestMs {
			t.SlowestMs = dur
		}
	}
	return t, scanner.Err()
}

// GetAnalyticsReport builds a summarized usage report from the access logs.
func GetAnalyticsReport() (*AnalyticsReport, error) {
	statsMap, err := ParseAccessLogs()
	if err != nil {
		return nil, err
	}
	report := BuildAnalyticsReport(statsMap)
	merged := &OpTelemetry{ByCode: map[string]int{}}
	for _, p := range logHistory(LogPath()) {
		telem, terr := ParseOpTelemetry(p)
		if terr != nil {
			continue
		}
		merged.Failures += telem.Failures
		merged.Timeouts += telem.Timeouts
		if telem.SlowestMs > merged.SlowestMs {
			merged.SlowestMs = telem.SlowestMs
		}
		for code, n := range telem.ByCode {
			merged.ByCode[code] += n
		}
	}
	if merged.Failures > 0 {
		report.Telemetry = merged
	}
	return report, nil
}

// BuildAnalyticsReport constructs an AnalyticsReport from an existing stats
// map, sorted most-used first. Consumers slice the prefix they want.
func BuildAnalyticsReport(statsMap map[string]AccessStat) *AnalyticsReport {
	var statsList []AccessStat
	total, verifications := 0, 0
	for _, s := range statsMap {
		statsList = append(statsList, s)
		total += s.Count
		verifications += s.VerificationCount
	}

	sort.Slice(statsList, func(i, j int) bool {
		if statsList[i].Count != statsList[j].Count {
			return statsList[i].Count > statsList[j].Count
		}
		if statsList[i].VerificationCount != statsList[j].VerificationCount {
			return statsList[i].VerificationCount > statsList[j].VerificationCount
		}
		return statsList[i].LastAccessed.After(statsList[j].LastAccessed)
	})

	return &AnalyticsReport{
		TotalAccesses:      total,
		TotalVerifications: verifications,
		UniqueSecrets:      len(statsList),
		Stats:              statsList,
	}
}

// EnrichItemsWithStats decorates Item structs with access count and last accessed time.
func EnrichItemsWithStats(items []Item, stats map[string]AccessStat) []Item {
	for i := range items {
		if stat, ok := lookupStatEntry(stats, items[i].Service, items[i].Account); ok {
			items[i].AccessCount = stat.Count
			// Test-only entries have no disclosure timestamp; don't turn the
			// zero time into a fake recency marker.
			if !stat.LastAccessed.IsZero() {
				t := stat.LastAccessed
				items[i].LastAccessed = &t
			}
		}
	}
	return items
}

// EnrichItemsWithFlags decorates Item structs with rotation-flag state so
// every list surface (CLI, IPC, MCP) carries the alert without each caller
// re-implementing the lookup. An unreadable flags file degrades to no
// markers — a flag-store hiccup must not break listing.
func EnrichItemsWithFlags(items []Item) []Item {
	flags, err := loadFlags()
	if err != nil {
		WriteLog("list: flags load failed, rotation markers empty: %v", err)
		return items
	}
	for i := range items {
		if f, ok := lookupStatEntry(flags, items[i].Service, items[i].Account); ok {
			items[i].RotationFlagged = true
			items[i].RotationReason = f.Reason
		}
	}
	return items
}

// EnrichItemsWithLabels decorates Item structs with the labels.json
// sidecar identity (type, provider) so every list surface carries the
// API-key label without each caller re-implementing the lookup. An
// unreadable labels file degrades to no labels — a metadata hiccup must
// not break listing.
func EnrichItemsWithLabels(items []Item) []Item {
	labels, err := loadLabels()
	if err != nil {
		WriteLog("list: labels load failed, label fields empty: %v", err)
		return items
	}
	for i := range items {
		if l, ok := lookupStatEntry(labels, items[i].Service, items[i].Account); ok {
			items[i].Type = l.Type
			items[i].Provider = l.Provider
		}
	}
	return items
}

// EnrichItemsWithTestResults decorates Item structs with the cached
// verdict from tests.json (last_test_*). KTD4b: the single-test ASK
// waiver covers the live verdict only — for items whose manifest policy
// is ASK the cached verdict is suppressed while no agent session is
// active, so a verdict does not become permanent list-surface disclosure.
// An unreadable manifest fails closed the same way loadManifestClosed
// does: the policy that waives disclosure cannot be evaluated, so every
// verdict stays hidden. An unreadable tests file degrades to no verdicts.
func EnrichItemsWithTestResults(items []Item) []Item {
	results, err := loadTestResults()
	if err != nil {
		WriteLog("list: tests load failed, last_test fields empty: %v", err)
		return items
	}
	if len(results) == 0 {
		return items
	}
	suppress := askVerdictSuppressor()
	now := time.Now().UTC()
	for i := range items {
		r, ok := lookupStatEntry(results, items[i].Service, items[i].Account)
		if !ok || suppress(items[i]) {
			continue
		}
		items[i].LastTestVerdict = r.Verdict
		items[i].LastTestReason = r.ReasonClass
		t := r.TestedAt
		items[i].LastTestAt = &t
		items[i].LastTestProvider = r.Provider
		items[i].LastTestKeyExpiry = r.KeyExpiry
		if exp := validationExpiresAt(r); exp != nil {
			items[i].LastTestExpiresAt = exp
		}
		items[i].LastTestStale = r.isStaleAt(now)
	}
	return items
}

// askVerdictSuppressor builds the KTD4b gate once per list: verdicts for
// ASK-policy items are suppressed unless an agent session is active. A
// missing or rule-less manifest applies no per-secret policy (same early
// return as checkManifestPolicy), so nothing suppresses; an unreadable
// manifest fails closed and suppresses everything.
func askVerdictSuppressor() func(Item) bool {
	m, err := LoadManifest()
	if err != nil {
		WriteLog("list: manifest unreadable, suppressing last_test fields: %v", err)
		return func(Item) bool { return true }
	}
	if m == nil || len(m.Rules) == 0 {
		return func(Item) bool { return false }
	}
	p, _ := loadAgentPolicy()
	sessionActive := agentSessionActive(p)
	return func(it Item) bool {
		pol, _ := m.CheckPolicy(it.Service, it.Account)
		if pol == PolicyDeny {
			return true
		}
		return pol == PolicyAsk && !sessionActive
	}
}

// statKeyLess is the name-order tiebreaker shared by every item sort.
func statKeyLess(a, b Item) bool {
	return statKey(a.Service, a.Account) < statKey(b.Service, b.Account)
}

// SortItemsByUsage sorts secret items descending by their access count.
// The QML panel mirrors this comparator for its "used" sort mode — keep
// the two orderings in sync.
func SortItemsByUsage(items []Item) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].AccessCount != items[j].AccessCount {
			return items[i].AccessCount > items[j].AccessCount
		}
		if items[i].LastAccessed != nil && items[j].LastAccessed != nil {
			return items[i].LastAccessed.After(*items[j].LastAccessed)
		}
		if items[i].LastAccessed != nil {
			return true
		}
		if items[j].LastAccessed != nil {
			return false
		}
		return statKey(items[i].Service, items[i].Account) < statKey(items[j].Service, items[j].Account)
	})
}

// SortItemsByRecency sorts secret items by last access, most recent first;
// items never accessed fall to the bottom sorted by name.
func SortItemsByRecency(items []Item) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].LastAccessed != nil && items[j].LastAccessed != nil {
			return items[i].LastAccessed.After(*items[j].LastAccessed)
		}
		if items[i].LastAccessed != nil {
			return true
		}
		if items[j].LastAccessed != nil {
			return false
		}
		return statKey(items[i].Service, items[i].Account) < statKey(items[j].Service, items[j].Account)
	})
}

// listWithUsage is the shared list+enrich+sort pipeline used by the CLI,
// IPC, and MCP list surfaces so all three return identical ordering.
// sortMode is "used", "recent", "name", or "" (name order, the default).
func listWithUsage(service, sortMode string) ([]Item, error) {
	items, _, err := listWithUsageStatus(service, sortMode)
	return items, err
}

// listWithUsageStatus is listWithUsage plus a usageAvailable flag: false means
// the access log failed to parse and every usage field is a zero value —
// callers that lint on usage must not report staleness they can't see.
func listWithUsageStatus(service, sortMode string) ([]Item, bool, error) {
	return enrichListing(List, service, sortMode)
}

func enrichListing(list func(string) ([]Item, error), service, sortMode string) ([]Item, bool, error) {
	items, err := list(service)
	if err != nil {
		return nil, false, err
	}
	usageAvailable := true
	stats, serr := ParseAccessLogs()
	if serr != nil {
		WriteLog("list: access-log parse failed, usage columns empty: %v", serr)
		usageAvailable = false
	} else if stats != nil {
		items = EnrichItemsWithStats(items, stats)
	}
	items = EnrichItemsWithFlags(items)
	items = EnrichItemsWithLabels(items)
	items = EnrichItemsWithTestResults(items)
	switch sortMode {
	case "used", "hits":
		SortItemsByUsage(items)
	case "recent":
		SortItemsByRecency(items)
	case "", "name":
		// List already returns name order.
	default:
		return nil, usageAvailable, newError("invalid_sort", "omaseal list --sort=used|recent|name",
			fmt.Errorf("unknown sort %q", sortMode))
	}
	return items, usageAvailable, nil
}

// handleStats renders the usage analytics report.
func handleStats() {
	jsonOut := hasFlag(os.Args, "--json")
	report, err := GetAnalyticsReport()
	if err != nil {
		printError("generating analytics: ", err)
		os.Exit(1)
	}

	if jsonOut {
		b, _ := json.Marshal(report)
		fmt.Println(string(b))
		return
	}

	fmt.Printf("OmaSeal Keyring Usage Analytics\n")
	fmt.Printf("Total Secret Accesses: %d\n", report.TotalAccesses)
	fmt.Printf("Unique Secrets Accessed: %d\n", report.UniqueSecrets)
	if report.Telemetry != nil {
		t := report.Telemetry
		fmt.Printf("Failed operations: %d (timeouts: %d, slowest: %dms)\n", t.Failures, t.Timeouts, t.SlowestMs)
		if len(t.ByCode) > 0 {
			codes := make([]string, 0, len(t.ByCode))
			for c := range t.ByCode {
				codes = append(codes, c)
			}
			sort.Strings(codes)
			parts := make([]string, 0, len(codes))
			for _, c := range codes {
				parts = append(parts, fmt.Sprintf("%s×%d", c, t.ByCode[c]))
			}
			fmt.Printf("Failure codes: %s\n", strings.Join(parts, ", "))
		}
	}
	fmt.Println()

	if len(report.Stats) == 0 {
		fmt.Println("No secret access activity recorded yet.")
		return
	}

	const topN = 20
	top := report.Stats
	if len(top) > topN {
		top = top[:topN]
	}
	rows := make([][]string, 0, len(top))
	for i, stat := range top {
		last := stat.LastAccessed.Format("2006-01-02 15:04:05")
		rows = append(rows, []string{fmt.Sprintf("#%d", i+1), strconv.Itoa(stat.Count), sanitizeField(stat.Service), sanitizeField(stat.Account), last})
	}
	ui.Table(os.Stdout, 3, []string{"RANK", "HITS", "SERVICE", "ACCOUNT", "LAST ACCESSED"}, rows)
	if len(report.Stats) > topN {
		fmt.Printf("\n… and %d more (use --json for the full list)\n", len(report.Stats)-topN)
	}
}

// maxSanitizeRunes caps a sanitized metadata field — a hostile item name
// must not flood a log line or terminal scrollback with megabytes of text.
const maxSanitizeRunes = 200

// sanitizeField strips control characters from keyring metadata before it
// reaches a terminal, log line, or generated file — C0, DEL, and C1
// (U+0080–U+009F, where single-byte CSI/SGR-equivalent controls live).
// Foreign items can carry arbitrary attribute strings; OmaSeal-written
// names are already charset-constrained by validComponent. Output is
// capped at maxSanitizeRunes with a visible truncation marker.
func sanitizeField(s string) string {
	n := 0
	truncated := false
	out := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return -1
		}
		if n >= maxSanitizeRunes {
			truncated = true
			return -1
		}
		n++
		return r
	}, s)
	if truncated {
		out += "…"
	}
	return out
}
