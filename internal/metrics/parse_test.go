package metrics

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// This file holds a small strict parser for the text exposition format
// 0.0.4, used by the tests to check that what the Registry writes is valid
// and means what was recorded. It is stricter than Prometheus where the
// Registry promises more: families appear once each, sorted, HELP before
// TYPE before samples, series unique and sorted, histograms complete.

type sample struct {
	name   string
	labels map[string]string
	keys   []string // label names in order
	value  float64
}

type family struct {
	name, help, typ string
	samples         []sample
}

type exposition struct {
	families map[string]*family
	order    []string
}

// parseExposition parses text strictly.
func parseExposition(text string) (*exposition, error) {
	if text != "" && !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("output does not end with a newline")
	}
	e := &exposition{families: map[string]*family{}}
	var cur *family
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		lines = nil
	}
	for n, line := range lines {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("line %d %q: %s", n+1, line, fmt.Sprintf(format, args...))
		}
		switch {
		case strings.HasPrefix(line, "# HELP "):
			rest := strings.TrimPrefix(line, "# HELP ")
			name, help, ok := strings.Cut(rest, " ")
			if !ok || !validName(name, true) {
				return nil, bad("malformed HELP")
			}
			if _, dup := e.families[name]; dup {
				return nil, bad("family %s repeated", name)
			}
			if len(e.order) > 0 && e.order[len(e.order)-1] >= name {
				return nil, bad("families not sorted")
			}
			h, err := unescape(help, false)
			if err != nil {
				return nil, bad("%v", err)
			}
			cur = &family{name: name, help: h}
			e.families[name] = cur
			e.order = append(e.order, name)
		case strings.HasPrefix(line, "# TYPE "):
			f := strings.Fields(strings.TrimPrefix(line, "# TYPE "))
			if cur == nil || len(f) != 2 || f[0] != cur.name || cur.typ != "" {
				return nil, bad("TYPE not directly after its HELP")
			}
			switch f[1] {
			case "counter", "gauge", "histogram":
			default:
				return nil, bad("unknown type %q", f[1])
			}
			cur.typ = f[1]
		case strings.HasPrefix(line, "#") || line == "":
			return nil, bad("unexpected comment or blank line")
		default:
			if cur == nil || cur.typ == "" {
				return nil, bad("sample before HELP and TYPE")
			}
			s, err := parseSample(line)
			if err != nil {
				return nil, bad("%v", err)
			}
			if !belongs(cur, s.name) {
				return nil, bad("sample %s outside family %s", s.name, cur.name)
			}
			cur.samples = append(cur.samples, s)
		}
	}
	for _, name := range e.order {
		if err := e.families[name].check(); err != nil {
			return nil, fmt.Errorf("family %s: %w", name, err)
		}
	}
	return e, nil
}

func belongs(f *family, name string) bool {
	if f.typ == "histogram" {
		return name == f.name+"_bucket" || name == f.name+"_sum" || name == f.name+"_count"
	}
	return name == f.name
}

// seriesKey identifies a series within a family: labels without le.
func seriesKey(s sample) string {
	var parts []string
	for _, k := range s.keys {
		if k != "le" {
			parts = append(parts, k+"="+s.labels[k])
		}
	}
	return strings.Join(parts, "\xff")
}

// seriesValues returns the label values without le, in order.
func seriesValues(s sample) []string {
	var out []string
	for _, k := range s.keys {
		if k != "le" {
			out = append(out, s.labels[k])
		}
	}
	return out
}

// check verifies uniqueness, ordering and histogram structure.
func (f *family) check() error {
	if f.typ != "histogram" {
		seen := map[string]bool{}
		var prev []string
		for i, s := range f.samples {
			k := seriesKey(s)
			if seen[k] {
				return fmt.Errorf("duplicate series %q", k)
			}
			vals := seriesValues(s)
			if i > 0 && slices.Compare(vals, prev) < 0 {
				return fmt.Errorf("series not sorted: %q after %q", vals, prev)
			}
			seen[k], prev = true, vals
			if f.typ == "counter" && (s.value < 0 || math.IsNaN(s.value)) {
				return fmt.Errorf("counter %q is %v", k, s.value)
			}
		}
		return nil
	}
	// Histogram: per series, buckets with increasing le ending at +Inf and
	// non-decreasing counts, then _sum, then _count equal to +Inf.
	seen := map[string]bool{}
	for i := 0; i < len(f.samples); {
		key := seriesKey(f.samples[i])
		if seen[key] {
			return fmt.Errorf("series %q repeated", key)
		}
		seen[key] = true
		prevLE, prevCount, nb := math.Inf(-1), 0.0, 0
		for i < len(f.samples) && f.samples[i].name == f.name+"_bucket" {
			s := f.samples[i]
			if seriesKey(s) != key {
				return fmt.Errorf("bucket of another series inside %q", key)
			}
			if s.keys[len(s.keys)-1] != "le" {
				return fmt.Errorf("le is not the last label")
			}
			le, err := parseFloat(s.labels["le"])
			if err != nil || le <= prevLE {
				return fmt.Errorf("le %q not increasing", s.labels["le"])
			}
			if s.value < prevCount {
				return fmt.Errorf("bucket counts not cumulative")
			}
			prevLE, prevCount = le, s.value
			nb++
			i++
		}
		if nb == 0 || !math.IsInf(prevLE, 1) {
			return fmt.Errorf("series %q has no +Inf bucket", key)
		}
		if i+1 >= len(f.samples) || f.samples[i].name != f.name+"_sum" || f.samples[i+1].name != f.name+"_count" {
			return fmt.Errorf("series %q lacks _sum then _count", key)
		}
		if seriesKey(f.samples[i]) != key || seriesKey(f.samples[i+1]) != key {
			return fmt.Errorf("series %q: _sum/_count labels differ", key)
		}
		if f.samples[i+1].value != prevCount {
			return fmt.Errorf("series %q: _count %v != +Inf bucket %v", key, f.samples[i+1].value, prevCount)
		}
		i += 2
	}
	return nil
}

func parseSample(line string) (sample, error) {
	s := sample{labels: map[string]string{}}
	i := 0
	for i < len(line) && line[i] != '{' && line[i] != ' ' {
		i++
	}
	s.name = line[:i]
	if !validName(s.name, true) {
		return s, fmt.Errorf("bad metric name %q", s.name)
	}
	if i < len(line) && line[i] == '{' {
		i++
		for {
			j := i
			for j < len(line) && line[j] != '=' {
				j++
			}
			key := line[i:j]
			if !validName(key, false) {
				return s, fmt.Errorf("bad label name %q", key)
			}
			if _, dup := s.labels[key]; dup {
				return s, fmt.Errorf("duplicate label %q", key)
			}
			if j+1 >= len(line) || line[j+1] != '"' {
				return s, fmt.Errorf("label %s: expected =\"", key)
			}
			j += 2
			var b strings.Builder
			for {
				if j >= len(line) {
					return s, fmt.Errorf("unterminated label value")
				}
				c := line[j]
				if c == '"' {
					break
				}
				if c == '\\' {
					if j+1 >= len(line) {
						return s, fmt.Errorf("dangling backslash")
					}
					switch line[j+1] {
					case '\\':
						b.WriteByte('\\')
					case '"':
						b.WriteByte('"')
					case 'n':
						b.WriteByte('\n')
					default:
						return s, fmt.Errorf("bad escape \\%c", line[j+1])
					}
					j += 2
					continue
				}
				b.WriteByte(c)
				j++
			}
			s.labels[key] = b.String()
			s.keys = append(s.keys, key)
			j++
			if j >= len(line) {
				return s, fmt.Errorf("unterminated label set")
			}
			if line[j] == '}' {
				i = j + 1
				break
			}
			if line[j] != ',' {
				return s, fmt.Errorf("expected , or }")
			}
			i = j + 1
		}
	}
	if i >= len(line) || line[i] != ' ' {
		return s, fmt.Errorf("expected a space before the value")
	}
	v, err := parseFloat(line[i+1:])
	if err != nil {
		return s, err
	}
	s.value = v
	return s, nil
}

func parseFloat(s string) (float64, error) {
	switch s {
	case "+Inf":
		return math.Inf(1), nil
	case "-Inf":
		return math.Inf(-1), nil
	case "NaN":
		return math.NaN(), nil
	}
	if strings.ContainsAny(s, " \t") || s == "" {
		return 0, fmt.Errorf("bad value %q", s)
	}
	return strconv.ParseFloat(s, 64)
}

func unescape(s string, quote bool) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			if s[i] == '\n' || (quote && s[i] == '"') {
				return "", fmt.Errorf("unescaped %q", s[i])
			}
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", fmt.Errorf("dangling backslash")
		}
		i++
		switch s[i] {
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		default:
			return "", fmt.Errorf("bad escape \\%c", s[i])
		}
	}
	return b.String(), nil
}

// value returns the sample of family name (sample name sampleName) whose
// labels equal want, or false.
func (e *exposition) value(sampleName string, want map[string]string) (float64, bool) {
	for _, f := range e.families {
		for _, s := range f.samples {
			if s.name != sampleName || len(s.labels) != len(want) {
				continue
			}
			match := true
			for k, v := range want {
				if s.labels[k] != v {
					match = false
					break
				}
			}
			if match {
				return s.value, true
			}
		}
	}
	return 0, false
}
