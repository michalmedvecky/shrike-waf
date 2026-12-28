package delivery

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Selector picks the instances a config set is delivered to. Labels are
// equalities that must all hold; an empty Labels with All false selects
// no instance, and All selects every instance (Labels then empty).
// Equality only, on purpose: it is the smallest rule that targets by
// environment or role, and set-based operators can be added later without
// changing what an existing selector means (dev-docs/control-plane.md).
type Selector struct {
	All    bool              `json:"all"`
	Labels map[string]string `json:"labels"`
}

// labelKey is the daemon's rule for instance.labels keys (C4): snake_case,
// starting with a letter, at most 63 characters.
var labelKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// maxLabelValue is the daemon's bound on a label value (C4), in bytes.
const maxLabelValue = 256

// ParseSelector parses "key=value,key=value". The empty string is the
// empty selector, which selects nothing. White space around a pair and
// around a key is dropped ("env=prod, tier=web"); a value that begins or
// ends with white space is refused, since it would never match what the
// operator meant. Keys follow the daemon's label key rule; a value is at
// most 256 bytes of printable UTF-8 without ',' and may be empty. A key
// given twice is an error.
func ParseSelector(s string) (Selector, error) {
	sel := Selector{Labels: map[string]string{}}
	if s == "" {
		return sel, nil
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		k, v, ok := strings.Cut(pair, "=")
		k = strings.TrimSpace(k)
		switch {
		case !ok:
			return Selector{}, fmt.Errorf("%q is not key=value", pair)
		case !labelKey.MatchString(k):
			return Selector{}, fmt.Errorf("key %q must be snake_case (a-z, 0-9, _), start with a letter, at most 63 characters", k)
		case len(v) > maxLabelValue:
			return Selector{}, fmt.Errorf("value of %s is over %d bytes", k, maxLabelValue)
		case !printable(v):
			return Selector{}, fmt.Errorf("value of %s has a control or invalid character", k)
		case strings.TrimSpace(v) != v:
			return Selector{}, fmt.Errorf("value %q of %s begins or ends with white space", v, k)
		}
		if _, dup := sel.Labels[k]; dup {
			return Selector{}, fmt.Errorf("key %s given twice", k)
		}
		sel.Labels[k] = v
	}
	return sel, nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// Matches reports whether the selector selects an instance with labels.
func (s Selector) Matches(labels map[string]string) bool {
	if s.All {
		return true
	}
	if len(s.Labels) == 0 {
		return false
	}
	for k, v := range s.Labels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// Empty reports whether the selector selects no instance.
func (s Selector) Empty() bool { return !s.All && len(s.Labels) == 0 }

// String is the selector as the CLI shows it: "--all", "(none)", or the
// pairs sorted by key.
func (s Selector) String() string {
	switch {
	case s.All:
		return "--all"
	case len(s.Labels) == 0:
		return "(none)"
	}
	return FormatLabels(s.Labels)
}

// FormatLabels writes labels as key=value pairs sorted by key, comma
// separated. Not escaped: clip it before printing peer-sent labels.
func FormatLabels(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + labels[k]
	}
	return strings.Join(parts, ",")
}

// Equal reports whether two selectors are the same.
func (s Selector) Equal(o Selector) bool {
	if s.All != o.All || len(s.Labels) != len(o.Labels) {
		return false
	}
	for k, v := range s.Labels {
		if w, ok := o.Labels[k]; !ok || w != v {
			return false
		}
	}
	return true
}
