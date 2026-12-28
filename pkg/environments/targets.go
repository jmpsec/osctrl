package environments

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// TagsKey is the key of a scheduled query or a pack with the names of the tags
// it is for: only hosts with any of them get it, or every host when there are
// none. It is osctrl's own. osquery never sees it, and would ignore it.
const TagsKey = "osctrl_tags"

// ErrTargets is wrapped by the errors of CheckTargets.
var ErrTargets = errors.New("invalid target")

// CheckTargets refuses a schedule or packs section with targets that would not
// do what they say, because a target nobody reads sends the query to every host.
func CheckTargets(section, value string) error {
	if section != SectionSchedule && section != SectionPacks {
		return nil
	}
	entries, err := parseSection[map[string]json.RawMessage](section, value)
	if err != nil {
		return nil // not JSON, or not an object: for the caller to refuse
	}
	for name, raw := range entries {
		var entry map[string]json.RawMessage
		if json.Unmarshal(raw, &entry) != nil {
			continue // a pack file on the hosts
		}
		for key, value := range entry {
			if !strings.HasPrefix(strings.ToLower(key), "osctrl_") {
				continue
			}
			if key != TagsKey {
				return fmt.Errorf("%w: %q: unknown key %q", ErrTargets, name, key)
			}
			if _, err := parseTags(value); err != nil {
				return fmt.Errorf("%w: %q: %s must be a list of tag names", ErrTargets, name, TagsKey)
			}
		}
		if section != SectionPacks {
			continue
		}
		var queries map[string]map[string]json.RawMessage
		_ = json.Unmarshal(entry["queries"], &queries)
		for query, q := range queries {
			for key := range q {
				if strings.HasPrefix(strings.ToLower(key), "osctrl_") {
					return fmt.Errorf("%w: %q of pack %q: set %s on the pack", ErrTargets, query, name, TagsKey)
				}
			}
		}
	}
	return nil
}

func parseTags(raw json.RawMessage) ([]string, error) {
	var tags []string
	if err := json.Unmarshal(raw, &tags); err != nil {
		return nil, err
	}
	if tags == nil || slices.ContainsFunc(tags, func(t string) bool { return strings.TrimSpace(t) == "" }) {
		return nil, ErrTargets
	}
	return tags, nil
}

// TargetedConfiguration returns assembled configuration conf as a host gets it:
// without the scheduled queries and packs that are for other tags, and without
// the tags. nodeTags reads the host's tags; it is only called when something is
// targeted, and without them there is no configuration to serve.
func TargetedConfiguration(conf string, nodeTags func() ([]string, error)) (string, error) {
	// osctrl writes conf itself, so the key is never written with escapes.
	if !strings.Contains(conf, `"`+TagsKey+`"`) {
		return conf, nil
	}
	have, err := nodeTags()
	if err != nil {
		return "", fmt.Errorf("error getting the tags of the node %w", err)
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal([]byte(conf), &sections); err != nil {
		return "", fmt.Errorf("error structuring configuration %w", err)
	}
	for _, section := range []string{SectionSchedule, SectionPacks} {
		if _, ok := sections[section]; !ok {
			continue
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(sections[section], &entries); err != nil {
			return "", fmt.Errorf("error structuring %s %w", section, err)
		}
		for name, raw := range entries {
			var entry map[string]json.RawMessage
			if json.Unmarshal(raw, &entry) != nil || entry[TagsKey] == nil {
				continue
			}
			tags, err := parseTags(entry[TagsKey])
			if err != nil || (len(tags) > 0 && !slices.ContainsFunc(tags, func(t string) bool { return slices.Contains(have, t) })) {
				delete(entries, name)
				continue
			}
			delete(entry, TagsKey)
			if entries[name], err = json.Marshal(entry); err != nil {
				return "", fmt.Errorf("error serializing %s %w", section, err)
			}
		}
		if sections[section], err = json.Marshal(entries); err != nil {
			return "", fmt.Errorf("error serializing %s %w", section, err)
		}
	}
	out, err := json.MarshalIndent(sections, "", "  ")
	if err != nil {
		return "", fmt.Errorf("error serializing configuration %w", err)
	}
	return string(out), nil
}
