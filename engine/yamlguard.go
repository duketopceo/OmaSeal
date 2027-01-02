package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// The Hermes editors change lines, so an edit can drop an anchor (&name) that
// another setting refers to, or change what an alias resolves to. checkYAMLEdit
// parses both versions and refuses an edit that leaves the file unparsable or
// changes anything outside the settings named by dropOwned. A file that does
// not parse to begin with is left to the line editor's own checks.
func checkYAMLEdit(before, after []byte, dropOwned func(root map[any]any)) error {
	if bytes.Equal(before, after) || parseYAMLNodes(before) != nil {
		return nil
	}
	const guidance = "an anchor (&name) on or inside one of OmaSeal's settings is probably used elsewhere. Write the value out where *name is used, remove the &name, and run this again. Nothing was changed"
	if err := parseYAMLNodes(after); err != nil {
		return fmt.Errorf("editing the Hermes config would break it (%v): %s", err, guidance)
	}
	want, err := yamlOutside(before, dropOwned)
	if err != nil {
		// Duplicate keys and the like: PyYAML loads them, this cannot compare.
		return nil
	}
	got, err := yamlOutside(after, dropOwned)
	if err != nil || !bytes.Equal(want, got) {
		return errors.New("editing the Hermes config would change other settings: " + guidance)
	}
	return nil
}

func parseYAMLNodes(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// yamlOutside renders the first document without the owned settings.
func yamlOutside(data []byte, dropOwned func(root map[any]any)) ([]byte, error) {
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	doc = anyKeyed(doc)
	if root, ok := doc.(map[any]any); ok {
		dropOwned(root)
		if len(root) == 0 {
			doc = nil
		}
	}
	return yaml.Marshal(doc)
}

// anyKeyed gives every mapping the same Go type.
func anyKeyed(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[any]any, len(t))
		for k, c := range t {
			m[k] = anyKeyed(c)
		}
		return m
	case map[any]any:
		for k, c := range t {
			t[k] = anyKeyed(c)
		}
	case []any:
		for i, c := range t {
			t[i] = anyKeyed(c)
		}
	}
	return v
}

// dropYAMLChild removes root[parent][child] and a parent left empty.
func dropYAMLChild(root map[any]any, parent, child string) {
	m, ok := root[parent].(map[any]any)
	if ok {
		delete(m, child)
	}
	if root[parent] == nil || (ok && len(m) == 0) {
		delete(root, parent)
	}
}

// dropHermesFeatureSettings removes what `features enable hermes` owns.
func dropHermesFeatureSettings(root map[any]any) {
	dropYAMLChild(root, "secrets", "omaseal")
	if m, ok := root["plugins"].(map[any]any); ok {
		if list, ok := m["enabled"].([]any); ok {
			kept := []any{}
			for _, item := range list {
				if item != "omaseal" {
					kept = append(kept, item)
				}
			}
			if len(kept) == 0 {
				delete(m, "enabled")
			} else {
				m["enabled"] = kept
			}
		} else if m["enabled"] == nil {
			delete(m, "enabled")
		}
	}
	if m, ok := root["plugins"].(map[any]any); root["plugins"] == nil || (ok && len(m) == 0) {
		delete(root, "plugins")
	}
}
