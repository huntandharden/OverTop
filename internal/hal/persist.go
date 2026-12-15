package hal

import "strings"

// UnknownEntries returns the values that are not in the known-good set (case-insensitive,
// whitespace-trimmed, empty values ignored). Used to report only deviations from OS defaults
// in multi-value persistence points such as Windows LSA package lists.
func UnknownEntries(values []string, known ...string) []string {
	ok := make(map[string]bool, len(known))
	for _, k := range known {
		ok[strings.ToLower(strings.TrimSpace(k))] = true
	}
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !ok[strings.ToLower(v)] {
			out = append(out, v)
		}
	}
	return out
}
