package baselines

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Statuses. StatusNone is only an overall answer: no enabled baseline applies.
const (
	StatusBaseline = "baseline"
	StatusDrifted  = "drifted"
	StatusUnknown  = "unknown"
	StatusNone     = "none"
)

// Limits on a baseline's expected values and on stored differences.
const (
	MaxColumns        = 20
	MaxValues         = 50
	MaxValueLen       = 256
	MaxDifferences    = 10
	DefaultMaxAgeMins = 1440
)

// Expected maps a result column to its allowed values. A value ending in "*"
// matches by prefix; "*" anywhere else is literal.
type Expected map[string][]string

// Difference is one column of one row that matched no allowed value.
type Difference struct {
	Column   string   `json:"column"`
	Found    string   `json:"found"`
	Expected []string `json:"expected"`
}

// Result is one evaluation of rows against a baseline.
type Result struct {
	Status      string       `json:"status"`
	Reason      string       `json:"reason,omitempty"`
	Differences []Difference `json:"differences,omitempty"`
}

// ParseExpected decodes and validates stored or submitted expected values.
func ParseExpected(raw string) (Expected, error) {
	var exp Expected
	if err := json.Unmarshal([]byte(raw), &exp); err != nil {
		return nil, fmt.Errorf("expected must be an object of column to values: %w", err)
	}
	return exp, exp.Validate()
}

// Validate checks the limits on expected values.
func (e Expected) Validate() error {
	if len(e) == 0 {
		return errors.New("expected needs at least one column")
	}
	if len(e) > MaxColumns {
		return fmt.Errorf("expected has more than %d columns", MaxColumns)
	}
	for col, values := range e {
		if strings.TrimSpace(col) == "" || len(col) > MaxValueLen {
			return fmt.Errorf("invalid column name %q", col)
		}
		if len(values) > MaxValues {
			return fmt.Errorf("column %q has more than %d values", col, MaxValues)
		}
		nonEmpty := false
		for _, v := range values {
			if len(v) > MaxValueLen {
				return fmt.Errorf("a value of column %q is longer than %d characters", col, MaxValueLen)
			}
			if v != "" {
				nonEmpty = true
			}
		}
		if !nonEmpty {
			return fmt.Errorf("column %q needs at least one nonempty value", col)
		}
	}
	return nil
}

// Evaluate compares rows against expected values. Every row must match an
// allowed value in every expected column.
func Evaluate(exp Expected, rows []map[string]json.RawMessage) Result {
	if len(rows) == 0 {
		return Result{Status: StatusDrifted, Reason: "no rows"}
	}
	cols := make([]string, 0, len(exp))
	for c := range exp {
		cols = append(cols, c)
	}
	sort.Strings(cols)
	var diffs []Difference
	mismatch, missing := false, ""
	for _, row := range rows {
		for _, col := range cols {
			raw, ok := row[col]
			if !ok {
				if missing == "" {
					missing = col
				}
				continue
			}
			found := value(raw)
			if matchesAny(exp[col], found) {
				continue
			}
			mismatch = true
			if len(diffs) < MaxDifferences {
				diffs = append(diffs, Difference{Column: col, Found: cut(found), Expected: exp[col]})
			}
		}
	}
	switch {
	case mismatch:
		return Result{Status: StatusDrifted, Differences: diffs}
	case missing != "":
		return Result{Status: StatusUnknown, Reason: fmt.Sprintf("column %q missing", missing)}
	}
	return Result{Status: StatusBaseline}
}

// value is the string a JSON value is compared as: the string itself, or the
// raw JSON text for numbers and other types, so 12.6 equals "12.6".
func value(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

func matchesAny(allowed []string, found string) bool {
	for _, a := range allowed {
		if prefix, ok := strings.CutSuffix(a, "*"); ok {
			if strings.HasPrefix(found, prefix) {
				return true
			}
		} else if a == found {
			return true
		}
	}
	return false
}

func cut(s string) string {
	if len(s) <= MaxValueLen {
		return s
	}
	n := MaxValueLen
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Usable reports whether evidence may be compared at all; when it may not,
// the node is unknown and the string says why. enrolledAt is the node's
// latest enrollment: evidence received before it belongs to a previous
// install of the same node.
func Usable(ev Evidence, maxAge time.Duration, nodeEnvID uint, enrolledAt, now time.Time) (bool, string) {
	switch {
	case ev.Oversized:
		return false, "result over 256 KiB"
	case ev.CollectedAt == nil:
		return false, "no collection time"
	case now.Sub(*ev.CollectedAt) > maxAge:
		return false, "stale"
	case ev.EnvironmentID != nodeEnvID:
		return false, "other environment"
	case !ev.ReceivedAt.After(enrolledAt):
		return false, "collected before enrollment"
	}
	return true, ""
}
