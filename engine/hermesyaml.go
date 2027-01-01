package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The Hermes config is hand-maintained YAML with comments and unrelated
// sections. This editor touches only the lines it owns, preserving every other
// byte and the file's mode. It intentionally rejects ambiguous inline maps
// instead of normalizing the user's file.

var (
	hermesEnvNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	hermesServiceRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,256}$`)
	hermesAccountRE = regexp.MustCompile(`^[A-Za-z0-9._~/-]{1,256}$`)
)

type hermesSecretView struct {
	PluginEnabled   bool
	SecretPresent   bool
	SecretEnabled   bool
	Env             map[string]string
	EnvUnsupported  bool
	OverrideEnabled bool
	PluginDisabled  bool
	BinaryPath      string
}

func yamlIndent(raw string) (int, error) {
	n := 0
	for _, r := range raw {
		switch r {
		case ' ':
			n++
		case '\t':
			return 0, fmt.Errorf("tab indentation is not supported by the Hermes config editor")
		default:
			return n, nil
		}
	}
	return n, nil
}

func isYAMLBlankOrComment(raw string) bool {
	t := strings.TrimSpace(raw)
	return t == "" || strings.HasPrefix(t, "#")
}

func splitYAMLComment(s string) (string, string) {
	inSingle, inDouble, escaped := false, false, false
	for i, r := range s {
		if escaped {
			escaped = false
			continue
		}
		if inDouble && r == '\\' {
			escaped = true
			continue
		}
		switch r {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i:])
			}
		}
	}
	return strings.TrimSpace(s), ""
}

func stripYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

// normalizeYAMLKey accepts bare keys and simple quoted keys. Quoted keys are
// valid YAML and must match the same named block instead of looking absent.
func normalizeYAMLKey(raw string) (string, bool) {
	k := strings.TrimSpace(raw)
	if k == "" {
		return "", false
	}
	switch k[0] {
	case '"':
		if len(k) < 2 || k[len(k)-1] != '"' {
			return "", false
		}
		u, err := strconv.Unquote(k)
		if err != nil {
			return "", false
		}
		k = u
	case '\'':
		if len(k) < 2 || k[len(k)-1] != '\'' {
			return "", false
		}
		k = strings.ReplaceAll(k[1:len(k)-1], "''", "'")
	default:
		if strings.ContainsAny(k, "\"' \t") {
			return "", false
		}
	}
	if k == "" || strings.ContainsAny(k, " \t") {
		return "", false
	}
	return k, true
}

// yamlKeyToken returns the original key spelling (bare or quoted) so edits
// to an existing key preserve the user's YAML style.
func yamlKeyToken(raw, key string) (string, bool) {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
		return "", false
	}
	idx := strings.IndexByte(t, ':')
	if idx < 0 {
		return "", false
	}
	token := strings.TrimSpace(t[:idx])
	k, valid := normalizeYAMLKey(token)
	if !valid || k != key {
		return "", false
	}
	return token, true
}

func yamlKeyLine(raw, key string) (inline string, ok bool, err error) {
	t := strings.TrimSpace(raw)
	if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
		return "", false, nil
	}
	idx := strings.IndexByte(t, ':')
	if idx < 0 {
		return "", false, nil
	}
	k, valid := normalizeYAMLKey(t[:idx])
	if !valid || k != key {
		return "", false, nil
	}
	return strings.TrimSpace(t[idx+1:]), true, nil
}

func yamlLineKey(raw string) (key, rest string, ok bool) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
		return "", "", false
	}
	idx := strings.IndexByte(t, ':')
	if idx <= 0 {
		return "", "", false
	}
	key, valid := normalizeYAMLKey(t[:idx])
	if !valid {
		return "", "", false
	}
	rest = strings.TrimSpace(t[idx+1:])
	return key, rest, true
}

// topKeyRange finds a top-level key and the last non-comment child line.
// end is exclusive. Inline holds the value after "key:" (minus a trailing
// comment); an empty inline means the key uses a block.
func topKeyRange(lines []string, key string) (idx, end int, inline, comment string, found bool, err error) {
	idx = -1
	for i, raw := range lines {
		ind, e := yamlIndent(raw)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ind != 0 || isYAMLBlankOrComment(raw) {
			continue
		}
		val, ok, e := yamlKeyLine(raw, key)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ok {
			idx = i
			inline, comment = splitYAMLComment(val)
			break
		}
	}
	if idx < 0 {
		return 0, 0, "", "", false, nil
	}
	end = idx + 1
	for i := idx + 1; i < len(lines); i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, e := yamlIndent(raw)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ind == 0 {
			break
		}
		end = i + 1
	}
	return idx, end, inline, comment, true, nil
}

// childKeyRange finds a key at the given indentation inside [start,end).
func childKeyRange(lines []string, start, end, base int, key string) (idx, childEnd int, inline, comment string, found bool, err error) {
	idx = -1
	for i := start; i < end; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, e := yamlIndent(raw)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ind != base {
			continue
		}
		val, ok, e := yamlKeyLine(raw, key)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ok {
			idx = i
			inline, comment = splitYAMLComment(val)
			break
		}
	}
	if idx < 0 {
		return 0, 0, "", "", false, nil
	}
	// YAML allows a block sequence under a key to use the key's own indent
	// ("enabled:\n- other"). Include those entries in this key's range so an
	// edit cannot append mixed indentation or duplicate the key.
	indentlessSequence := inline == ""
	childEnd = idx + 1
	for i := idx + 1; i < end; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, e := yamlIndent(raw)
		if e != nil {
			return 0, 0, "", "", false, e
		}
		if ind < base {
			break
		}
		if ind == base {
			if indentlessSequence && strings.HasPrefix(strings.TrimSpace(raw), "-") {
				childEnd = i + 1
				continue
			}
			break
		}
		childEnd = i + 1
	}
	return idx, childEnd, inline, comment, true, nil
}

func firstChildIndent(lines []string, start, end int, warn func(string) error) (int, error) {
	min := -1
	for i := start; i < end; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, err := yamlIndent(raw)
		if err != nil {
			return 0, err
		}
		if min < 0 || ind < min {
			min = ind
		}
	}
	if min < 0 {
		return 0, nil
	}
	return min, nil
}

func isYAMLNull(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "~", "null", "{}":
		return true
	}
	return false
}

func parseInlineYAMLList(s string) ([]string, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false, nil
	}
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, false, nil
	}
	body := strings.TrimSpace(s[1 : len(s)-1])
	if body == "" {
		return nil, true, nil
	}
	var items []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	for _, r := range body {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if inDouble && r == '\\' {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		switch r {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ',':
			if !inSingle && !inDouble {
				items = append(items, stripYAMLScalar(cur.String()))
				cur.Reset()
				continue
			}
		}
		cur.WriteRune(r)
	}
	// A trailing comma ends the list; it is not an empty last entry.
	if strings.TrimSpace(cur.String()) != "" {
		items = append(items, stripYAMLScalar(cur.String()))
	}
	return items, true, nil
}

func formatInlineYAMLList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = formatInlineYAMLToken(item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// formatInlineYAMLToken leaves simple plugin names bare so editing one list
// member does not restyle the user's existing entries.
func formatInlineYAMLToken(s string) string {
	if s == "" {
		return strconv.Quote(s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' && r != '.' {
			return strconv.Quote(s)
		}
	}
	switch strings.ToLower(s) {
	case "true", "false", "null", "yes", "no", "on", "off", "~":
		return strconv.Quote(s)
	}
	return s
}

func appendYAMLComment(line, comment string) string {
	if comment == "" {
		return line
	}
	return line + " " + comment
}

func ensureTrailingNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// checkHermesKeys refuses duplicated keys among the ones this editor manages:
// YAML loaders use the last one and the editor would change the first. With
// refuseMerge it also refuses "<<" beside them, because writing a key there
// would override the inherited value instead of adding to it.
func checkHermesKeys(lines []string, refuseMerge bool) error {
	type span struct{ start, end int }
	check := func(s span, indent int, where string, keys ...string) error {
		seen := map[string]int{}
		for i := s.start; i < s.end; i++ {
			if isYAMLBlankOrComment(lines[i]) {
				continue
			}
			ind, err := yamlIndent(lines[i])
			if err != nil {
				return err
			}
			if ind != indent {
				continue
			}
			key, _, ok := yamlLineKey(lines[i])
			if !ok {
				continue
			}
			if key == "<<" && refuseMerge {
				return fmt.Errorf("%s uses a YAML merge key (<<); write its settings out before enabling Hermes", where)
			}
			seen[key]++
		}
		for _, k := range keys {
			if seen[k] > 1 {
				return fmt.Errorf("%s has more than one %q key; merge them before changing the Hermes config", where, k)
			}
		}
		return nil
	}
	// block returns the children of a key and their indentation.
	block := func(s span, indent int, key string) (span, int, bool, error) {
		idx, end, _, _, found, err := childKeyRange(lines, s.start, s.end, indent, key)
		if err != nil || !found {
			return span{}, 0, false, err
		}
		child, err := firstChildIndent(lines, idx+1, end, nil)
		if err != nil || child <= indent {
			// An indentless list, or no children: no mapping to check.
			return span{}, 0, false, err
		}
		return span{idx + 1, end}, child, true, nil
	}
	root := span{0, len(lines)}
	if err := check(root, 0, "the config root", "plugins", "secrets"); err != nil {
		return err
	}
	plugins, ind, ok, err := block(root, 0, "plugins")
	if err != nil {
		return err
	}
	if ok {
		if err := check(plugins, ind, "plugins", "enabled", "disabled"); err != nil {
			return err
		}
	}
	secrets, ind, ok, err := block(root, 0, "secrets")
	if err != nil || !ok {
		return err
	}
	if err := check(secrets, ind, "secrets", "omaseal"); err != nil {
		return err
	}
	omaseal, ind, ok, err := block(secrets, ind, "omaseal")
	if err != nil || !ok {
		return err
	}
	if err := check(omaseal, ind, "secrets.omaseal", "enabled", "env", "binary_path", "override_existing"); err != nil {
		return err
	}
	env, ind, ok, err := block(omaseal, ind, "env")
	if err != nil || !ok {
		return err
	}
	var names []string
	for i := env.start; i < env.end; i++ {
		if key, _, ok := yamlLineKey(lines[i]); ok {
			names = append(names, key)
		}
	}
	return check(env, ind, "secrets.omaseal.env", names...)
}

// parseHermesSecretView reads only the keys the feature owns. It never needs
// values from the OmaSeal store; refs are names, not secrets.
func parseHermesSecretView(data []byte) (hermesSecretView, error) {
	view := hermesSecretView{Env: map[string]string{}}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if strings.TrimSpace(string(data)) == "" {
		return view, nil
	}
	if err := checkHermesKeys(lines, false); err != nil {
		return view, err
	}
	pIdx, pEnd, pInline, _, pFound, err := topKeyRange(lines, "plugins")
	if err != nil {
		return view, err
	}
	if pFound {
		base := 2
		if b, _ := firstChildIndent(lines, pIdx+1, pEnd, nil); b > 0 {
			base = b
		}
		if strings.TrimSpace(pInline) != "" && !isYAMLNull(pInline) {
			// Inline plugins map: no enabled list we can safely edit.
		} else {
			if view.PluginEnabled, err = hermesListHasOmaseal(lines, pIdx+1, pEnd, base, "enabled"); err != nil {
				return view, err
			}
			if view.PluginDisabled, err = hermesListHasOmaseal(lines, pIdx+1, pEnd, base, "disabled"); err != nil {
				return view, err
			}
		}
	}

	sIdx, sEnd, sInline, _, sFound, err := topKeyRange(lines, "secrets")
	if err != nil {
		return view, err
	}
	if !sFound {
		return view, nil
	}
	if strings.TrimSpace(sInline) != "" && !isYAMLNull(sInline) {
		return view, fmt.Errorf("secrets uses an inline YAML map; convert it to a block before enabling Hermes")
	}
	sBase := 2
	if b, err := firstChildIndent(lines, sIdx+1, sEnd, nil); err != nil {
		return view, err
	} else if b > 0 {
		sBase = b
	}
	oIdx, oEnd, oInline, _, oFound, err := childKeyRange(lines, sIdx+1, sEnd, sBase, "omaseal")
	if err != nil {
		return view, err
	}
	if !oFound {
		return view, nil
	}
	view.SecretPresent = true
	if strings.TrimSpace(oInline) != "" && !isYAMLNull(oInline) {
		return view, fmt.Errorf("secrets.omaseal uses an inline YAML map; convert it to a block before enabling Hermes")
	}
	oBase := sBase + 2
	if b, err := firstChildIndent(lines, oIdx+1, oEnd, nil); err != nil {
		return view, err
	} else if b > sBase {
		oBase = b
	}
	if eIdx, eEnd, eInline, _, eFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "enabled"); err != nil {
		return view, err
	} else if eFound {
		view.SecretEnabled = strings.EqualFold(stripYAMLScalar(eInline), "true")
		_ = eIdx
		_ = eEnd
	}
	if ovIdx, _, ovInline, _, ovFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "override_existing"); err != nil {
		return view, err
	} else if ovFound {
		view.OverrideEnabled = strings.EqualFold(stripYAMLScalar(ovInline), "true")
		_ = ovIdx
	}
	if _, _, binInline, _, binFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "binary_path"); err != nil {
		return view, err
	} else if binFound && !isYAMLNull(binInline) {
		view.BinaryPath = strings.TrimSpace(stripYAMLScalar(binInline))
	}
	envIdx, envEnd, envInline, _, envFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "env")
	if err != nil {
		return view, err
	}
	if !envFound {
		return view, nil
	}
	if strings.TrimSpace(envInline) != "" && !isYAMLNull(envInline) {
		view.EnvUnsupported = true
		return view, nil
	}
	envBase := oBase + 2
	if b, err := firstChildIndent(lines, envIdx+1, envEnd, nil); err != nil {
		return view, err
	} else if b > oBase {
		envBase = b
	}
	for i := envIdx + 1; i < envEnd; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, err := yamlIndent(raw)
		if err != nil {
			return view, err
		}
		if ind != envBase {
			view.EnvUnsupported = true
			continue
		}
		k, rest, ok := yamlLineKey(raw)
		if !ok {
			view.EnvUnsupported = true
			continue
		}
		val, _ := splitYAMLComment(rest)
		view.Env[k] = stripYAMLScalar(val)
	}
	return view, nil
}

// hermesListHasOmaseal reports whether the list under key names omaseal.
func hermesListHasOmaseal(lines []string, start, end, base int, key string) (bool, error) {
	idx, last, inline, _, found, err := childKeyRange(lines, start, end, base, key)
	if err != nil || !found {
		return false, err
	}
	items, isInline, err := parseInlineYAMLList(inline)
	if err != nil {
		return false, err
	}
	if !isInline && inline == "" {
		for i := idx + 1; i < last; i++ {
			if t := strings.TrimSpace(lines[i]); strings.HasPrefix(t, "-") {
				rest, _ := splitYAMLComment(t[1:])
				items = append(items, stripYAMLScalar(rest))
			}
		}
	}
	return slices.Contains(items, "omaseal"), nil
}

// normalizeHermesRef validates the plugin's service/account reference grammar.
func normalizeHermesRef(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "omaseal://") {
		t = t[len("omaseal://"):]
	}
	service, account, ok := strings.Cut(t, "/")
	if !ok || service == "" || account == "" {
		return "", fmt.Errorf("reference %q must be service/account", raw)
	}
	if !hermesServiceRE.MatchString(service) {
		return "", fmt.Errorf("reference %q has an invalid service (allowed: letters, digits, . _ ~ -)", raw)
	}
	if !hermesAccountRE.MatchString(account) {
		return "", fmt.Errorf("reference %q has an invalid account (allowed: letters, digits, . _ ~ / -)", raw)
	}
	return service + "/" + account, nil
}

type hermesEnvMapping struct {
	Name string
	Ref  string
}

func parseHermesEnvMappings(specs []string) ([]hermesEnvMapping, error) {
	seen := map[string]bool{}
	out := make([]hermesEnvMapping, 0, len(specs))
	for _, spec := range specs {
		name, ref, ok := strings.Cut(spec, "=")
		if !ok {
			return nil, fmt.Errorf("--env %q must be NAME=service/account", spec)
		}
		name = strings.TrimSpace(name)
		if !hermesEnvNameRE.MatchString(name) {
			return nil, fmt.Errorf("--env %q has an invalid variable name", spec)
		}
		if seen[name] {
			return nil, fmt.Errorf("--env %s is specified more than once", name)
		}
		norm, err := normalizeHermesRef(ref)
		if err != nil {
			return nil, fmt.Errorf("--env %s: %w", name, err)
		}
		seen[name] = true
		out = append(out, hermesEnvMapping{Name: name, Ref: norm})
	}
	return out, nil
}

// enableHermesYAML adds plugins.enabled: omaseal and writes secrets.omaseal
// with the supplied env mappings, creating canonical blocks when absent.
func enableHermesYAML(data []byte, mappings []hermesEnvMapping) ([]byte, error) {
	if len(mappings) == 0 {
		return nil, fmt.Errorf("at least one ENV_VAR=service/account mapping is required")
	}
	text := string(data)
	lines := []string{}
	if strings.TrimSpace(text) != "" {
		lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	if err := checkHermesYAMLShape(lines); err != nil {
		return nil, err
	}
	if err := checkHermesKeys(lines, true); err != nil {
		return nil, err
	}
	var err error
	lines, err = enableHermesPlugin(lines)
	if err != nil {
		return nil, err
	}
	lines, err = mergeHermesSecretBlock(lines, mappings)
	if err != nil {
		return nil, err
	}
	return []byte(ensureTrailingNewline(strings.Join(lines, "\n"))), nil
}

// checkHermesYAMLShape refuses documents the line editor would corrupt by
// appending top-level blocks: an indented or flow-style root, a document-end
// marker, or a second document.
func checkHermesYAMLShape(lines []string) error {
	seenContent := false
	for _, raw := range lines {
		if isYAMLBlankOrComment(raw) || strings.HasPrefix(raw, "%") {
			continue
		}
		marker, rest := "", ""
		if len(raw) >= 3 && (len(raw) == 3 || raw[3] == ' ' || raw[3] == '\t' || raw[3] == '\r') {
			marker, rest = raw[:3], strings.TrimSpace(raw[3:])
		}
		switch {
		case marker == "...":
			return fmt.Errorf("config uses a YAML document-end marker; remove it before enabling Hermes")
		case marker == "---" && (seenContent || (rest != "" && !strings.HasPrefix(rest, "#"))):
			return fmt.Errorf("config holds more than a plain YAML document; simplify it before enabling Hermes")
		case marker == "---":
			continue
		}
		if !seenContent && strings.IndexAny(raw, " \t{[") == 0 {
			return fmt.Errorf("config root must be an unindented block mapping to enable Hermes")
		}
		seenContent = true
	}
	return nil
}

// yamlEnvKey quotes names that YAML 1.1 (PyYAML, as Hermes uses) would load as
// a boolean or null instead of a string.
func yamlEnvKey(name string) string {
	switch strings.ToLower(name) {
	case "on", "off", "yes", "no", "true", "false", "null":
		return strconv.Quote(name)
	}
	return name
}

func enableHermesPlugin(lines []string) ([]string, error) {
	idx, end, inline, comment, found, err := topKeyRange(lines, "plugins")
	if err != nil {
		return nil, err
	}
	if !found {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "plugins:", "  enabled:", "    - omaseal")
		return lines, nil
	}
	if strings.TrimSpace(inline) != "" && !isYAMLNull(inline) {
		return nil, fmt.Errorf("plugins uses an inline YAML map; convert it to a block before enabling Hermes")
	}
	if strings.TrimSpace(inline) != "" && isYAMLNull(inline) {
		line := "plugins:"
		if comment != "" {
			line = appendYAMLComment(line, comment)
		}
		lines[idx] = line
		end = idx + 1
	}
	base := 2
	if b, err := firstChildIndent(lines, idx+1, end, nil); err != nil {
		return nil, err
	} else if b > 0 {
		base = b
	}
	eIdx, eEnd, eInline, eComment, eFound, err := childKeyRange(lines, idx+1, end, base, "enabled")
	if err != nil {
		return nil, err
	}
	if !eFound {
		add := []string{strings.Repeat(" ", base) + "enabled:", strings.Repeat(" ", base+2) + "- omaseal"}
		return insertYAMLLines(lines, end, add), nil
	}
	items, isInline, err := parseInlineYAMLList(eInline)
	if err != nil {
		return nil, err
	}
	if isInline {
		for _, item := range items {
			if item == "omaseal" {
				return lines, nil
			}
		}
		items = append(items, "omaseal")
		keyToken := "enabled"
		if tok, ok := yamlKeyToken(lines[eIdx], "enabled"); ok {
			keyToken = tok
		}
		lines[eIdx] = appendYAMLComment(strings.Repeat(" ", base)+keyToken+": "+formatInlineYAMLList(items), eComment)
		return lines, nil
	}
	// `enabled:` with a nested list (or no items yet).
	if strings.TrimSpace(eInline) != "" {
		return nil, fmt.Errorf("plugins.enabled is not a YAML list")
	}
	listIndent := base + 2
	last := eIdx + 1
	for i := eIdx + 1; i < eEnd; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		t := strings.TrimSpace(raw)
		if !strings.HasPrefix(t, "-") {
			return nil, fmt.Errorf("plugins.enabled is not a YAML list")
		}
		rest, _ := splitYAMLComment(t[1:])
		if stripYAMLScalar(rest) == "omaseal" {
			return lines, nil
		}
		ind, err := yamlIndent(raw)
		if err != nil {
			return nil, err
		}
		listIndent = ind
		last = i + 1
	}
	return insertYAMLLines(lines, last, []string{strings.Repeat(" ", listIndent) + "- omaseal"}), nil
}

func insertYAMLLines(lines []string, at int, add []string) []string {
	if at < 0 {
		at = 0
	}
	if at > len(lines) {
		at = len(lines)
	}
	out := make([]string, 0, len(lines)+len(add))
	out = append(out, lines[:at]...)
	out = append(out, add...)
	out = append(out, lines[at:]...)
	return out
}

func mergeHermesSecretBlock(lines []string, mappings []hermesEnvMapping) ([]string, error) {
	sIdx, sEnd, sInline, sComment, sFound, err := topKeyRange(lines, "secrets")
	if err != nil {
		return nil, err
	}
	if !sFound {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		add := []string{
			"secrets:",
			"  omaseal:",
			"    enabled: true",
			"    override_existing: true",
			"    env:",
		}
		for _, m := range mappings {
			add = append(add, "      "+yamlEnvKey(m.Name)+": "+strconv.Quote(m.Ref))
		}
		return append(lines, add...), nil
	}
	if strings.TrimSpace(sInline) != "" && !isYAMLNull(sInline) {
		return nil, fmt.Errorf("secrets uses an inline YAML map; convert it to a block before enabling Hermes")
	}
	if strings.TrimSpace(sInline) != "" && isYAMLNull(sInline) {
		line := "secrets:"
		if sComment != "" {
			line = appendYAMLComment(line, sComment)
		}
		lines[sIdx] = line
		sEnd = sIdx + 1
	}
	sBase := 2
	if b, err := firstChildIndent(lines, sIdx+1, sEnd, nil); err != nil {
		return nil, err
	} else if b > 0 {
		sBase = b
	}
	oIdx, oEnd, oInline, oComment, oFound, err := childKeyRange(lines, sIdx+1, sEnd, sBase, "omaseal")
	if err != nil {
		return nil, err
	}
	if !oFound {
		add := hermesSecretStanza(sBase, mappings)
		return insertYAMLLines(lines, sEnd, add), nil
	}
	if strings.TrimSpace(oInline) != "" && !isYAMLNull(oInline) {
		return nil, fmt.Errorf("secrets.omaseal uses an inline YAML map; convert it to a block before enabling Hermes")
	}
	if isYAMLNull(oInline) && oEnd == oIdx+1 {
		line := strings.Repeat(" ", sBase) + "omaseal:"
		if oComment != "" {
			line = appendYAMLComment(line, oComment)
		}
		lines[oIdx] = line
	}
	oBase := sBase + 2
	if b, err := firstChildIndent(lines, oIdx+1, oEnd, nil); err != nil {
		return nil, err
	} else if b > sBase {
		oBase = b
	}
	// enabled: true. Keep an existing enabled key's position and comment.
	eIdx, _, eInline, eComment, eFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "enabled")
	if err != nil {
		return nil, err
	}
	if eFound {
		lines[eIdx] = appendYAMLComment(strings.Repeat(" ", oBase)+"enabled: true", eComment)
		if strings.TrimSpace(eInline) == "" {
			// enabled: was a block; scalar replacement leaves stray children.
			// Reject instead of guessing which lines belong to it.
			return nil, fmt.Errorf("secrets.omaseal.enabled is not a scalar")
		}
	} else {
		lines = insertYAMLLines(lines, oIdx+1, []string{strings.Repeat(" ", oBase) + "enabled: true"})
	}
	// Recompute the omaseal block after insertion.
	_, oEnd, _, _, _, err = childKeyRange(lines, sIdx+1, len(lines), sBase, "omaseal")
	if err != nil {
		return nil, err
	}
	envIdx, envEnd, envInline, envComment, envFound, err := childKeyRange(lines, oIdx+1, oEnd, oBase, "env")
	if err != nil {
		return nil, err
	}
	if !envFound {
		add := []string{strings.Repeat(" ", oBase) + "env:"}
		for _, m := range mappings {
			add = append(add, strings.Repeat(" ", oBase+2)+yamlEnvKey(m.Name)+": "+strconv.Quote(m.Ref))
		}
		return insertYAMLLines(lines, oEnd, add), nil
	}
	if strings.TrimSpace(envInline) != "" && !isYAMLNull(envInline) {
		return nil, fmt.Errorf("secrets.omaseal.env uses an inline map; convert env to a block")
	}
	if strings.TrimSpace(envInline) != "" && isYAMLNull(envInline) {
		line := strings.Repeat(" ", oBase) + "env:"
		if envComment != "" {
			line = appendYAMLComment(line, envComment)
		}
		lines[envIdx] = line
		envEnd = envIdx + 1
	}
	envBase := oBase + 2
	if b, err := firstChildIndent(lines, envIdx+1, envEnd, nil); err != nil {
		return nil, err
	} else if b > oBase {
		envBase = b
	}
	existing := map[string]int{}
	for i := envIdx + 1; i < envEnd; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		ind, err := yamlIndent(raw)
		if err != nil {
			return nil, err
		}
		if ind != envBase {
			return nil, fmt.Errorf("secrets.omaseal.env contains a nested structure")
		}
		k, _, ok := yamlLineKey(raw)
		if !ok {
			return nil, fmt.Errorf("secrets.omaseal.env contains an unsupported line")
		}
		existing[k] = i
	}
	for _, m := range mappings {
		if i, ok := existing[m.Name]; ok {
			_, rest, _ := yamlLineKey(lines[i])
			_, comment := splitYAMLComment(rest)
			lines[i] = appendYAMLComment(strings.Repeat(" ", envBase)+yamlEnvKey(m.Name)+": "+strconv.Quote(m.Ref), comment)
			continue
		}
		lines = insertYAMLLines(lines, envEnd, []string{strings.Repeat(" ", envBase) + yamlEnvKey(m.Name) + ": " + strconv.Quote(m.Ref)})
		envEnd++
	}
	return lines, nil
}

func hermesSecretStanza(base int, mappings []hermesEnvMapping) []string {
	ind := strings.Repeat(" ", base)
	add := []string{
		ind + "omaseal:",
		ind + "  enabled: true",
		ind + "  override_existing: true",
		ind + "  env:",
	}
	for _, m := range mappings {
		add = append(add, ind+"    "+yamlEnvKey(m.Name)+": "+strconv.Quote(m.Ref))
	}
	return add
}

// disableHermesYAML removes `omaseal` from plugins.enabled and deletes the
// secrets.omaseal block. Unrelated keys and comments remain byte-identical.
func disableHermesYAML(data []byte) ([]byte, error) {
	if strings.TrimSpace(string(data)) == "" {
		return data, nil
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if err := checkHermesKeys(lines, false); err != nil {
		return nil, err
	}
	var err error
	lines, err = removeHermesEnabledPlugin(lines)
	if err != nil {
		return nil, err
	}
	lines, err = removeHermesSecretBlock(lines)
	if err != nil {
		return nil, err
	}
	out := strings.Join(lines, "\n")
	if out != "" {
		out += "\n"
	}
	return []byte(out), nil
}

func removeHermesEnabledPlugin(lines []string) ([]string, error) {
	idx, end, inline, _, found, err := topKeyRange(lines, "plugins")
	if err != nil || !found {
		return lines, err
	}
	if strings.TrimSpace(inline) != "" && !isYAMLNull(inline) {
		return nil, fmt.Errorf("plugins uses an inline YAML map; remove omaseal manually")
	}
	base := 2
	if b, err := firstChildIndent(lines, idx+1, end, nil); err != nil {
		return nil, err
	} else if b > 0 {
		base = b
	}
	eIdx, eEnd, eInline, eComment, eFound, err := childKeyRange(lines, idx+1, end, base, "enabled")
	if err != nil || !eFound {
		return lines, err
	}
	items, isInline, err := parseInlineYAMLList(eInline)
	if err != nil {
		return nil, err
	}
	if isInline {
		kept := items[:0]
		for _, item := range items {
			if item != "omaseal" {
				kept = append(kept, item)
			}
		}
		keyToken := "enabled"
		if tok, ok := yamlKeyToken(lines[eIdx], "enabled"); ok {
			keyToken = tok
		}
		lines[eIdx] = appendYAMLComment(strings.Repeat(" ", base)+keyToken+": "+formatInlineYAMLList(kept), eComment)
		return lines, nil
	}
	if strings.TrimSpace(eInline) != "" {
		return lines, fmt.Errorf("plugins.enabled is not a YAML list")
	}
	// Find the omaseal item. Remove it only after all lines have been checked,
	// so a refusal never leaves a half-edited file.
	remove := map[int]bool{}
	for i := eIdx + 1; i < eEnd; i++ {
		raw := lines[i]
		if isYAMLBlankOrComment(raw) {
			continue
		}
		t := strings.TrimSpace(raw)
		if !strings.HasPrefix(t, "-") {
			return nil, fmt.Errorf("plugins.enabled is not a YAML list")
		}
		rest, _ := splitYAMLComment(t[1:])
		if stripYAMLScalar(rest) == "omaseal" {
			remove[i] = true
		}
	}
	remaining := false
	for i := eIdx + 1; i < eEnd; i++ {
		if remove[i] || isYAMLBlankOrComment(lines[i]) {
			continue
		}
		remaining = true
	}
	out := make([]string, 0, len(lines))
	for i, line := range lines {
		if remove[i] {
			continue
		}
		out = append(out, line)
	}
	if !remaining {
		keyToken := "enabled"
		if tok, ok := yamlKeyToken(out[eIdx], "enabled"); ok {
			keyToken = tok
		}
		out[eIdx] = appendYAMLComment(strings.Repeat(" ", base)+keyToken+": []", eComment)
	}
	return out, nil
}

func removeHermesSecretBlock(lines []string) ([]string, error) {
	sIdx, sEnd, sInline, _, sFound, err := topKeyRange(lines, "secrets")
	if err != nil || !sFound {
		return lines, err
	}
	if strings.TrimSpace(sInline) != "" && !isYAMLNull(sInline) {
		return nil, fmt.Errorf("secrets uses an inline YAML map; remove omaseal manually")
	}
	sBase := 2
	if b, err := firstChildIndent(lines, sIdx+1, sEnd, nil); err != nil {
		return nil, err
	} else if b > 0 {
		sBase = b
	}
	oIdx, oEnd, oInline, _, oFound, err := childKeyRange(lines, sIdx+1, sEnd, sBase, "omaseal")
	if err != nil || !oFound {
		return lines, err
	}
	if strings.TrimSpace(oInline) != "" && !isYAMLNull(oInline) {
		return nil, fmt.Errorf("secrets.omaseal uses an inline YAML map; remove it manually")
	}
	out := append([]string{}, lines[:oIdx]...)
	out = append(out, lines[oEnd:]...)
	return out, nil
}
