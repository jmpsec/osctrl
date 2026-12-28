package environments

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// osquery removes these from a pack file before it reads the JSON: the ends of
// continued lines, then the lines that are comments.
var (
	packLineContinued = regexp.MustCompile(`\\\r?\n`)
	packCommentLine   = regexp.MustCompile(`(?m)^[ \t]*(#|//).*$`)
)

// ImportPack returns packs section current with pack pName read from the content
// of an osquery pack file. An existing pack is only replaced when asked to.
// Keys this package does not model are kept.
func ImportPack(current, pName string, file []byte, replace bool) (string, error) {
	file = packCommentLine.ReplaceAll(packLineContinued.ReplaceAll(file, nil), nil)
	var pack map[string]any
	if err := json.Unmarshal(file, &pack); err != nil {
		return "", fmt.Errorf("error reading the pack file: %w", err)
	}
	queries, _ := pack["queries"].(map[string]any)
	if len(queries) == 0 {
		return "", errors.New("the file is not a pack: it has no queries")
	}
	for name, q := range queries {
		entry, _ := q.(map[string]any)
		if sql, _ := entry["query"].(string); strings.TrimSpace(sql) == "" {
			return "", fmt.Errorf("query %q of the pack has no SQL", name)
		}
	}
	packs, err := parseSection[PacksConf](SectionPacks, current)
	if err != nil {
		return "", err
	}
	if _, ok := packs[pName]; ok && !replace {
		return "", fmt.Errorf("pack %q already exists", pName)
	}
	return SetPack(current, pName, pack)
}

// ExportPack returns pack pName of packs section current as the content of an
// osquery pack file.
func ExportPack(current, pName string) (string, error) {
	packs, err := parseSection[PacksConf](SectionPacks, current)
	if err != nil {
		return "", err
	}
	pack, ok := packs[pName]
	if !ok {
		return "", fmt.Errorf("no pack %q", pName)
	}
	if path, ok := pack.(string); ok {
		return "", fmt.Errorf("pack %q is a file on the hosts: %s", pName, path)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // keeps < and > in the SQL readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(pack); err != nil {
		return "", fmt.Errorf("error serializing pack %w", err)
	}
	return out.String(), nil
}
