package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// JSON is any tool's own JSON report, read through the entry's field map (fields): a tool that writes JSON plugs
// in with one catalog entry and no code. The report may be one list, JSON lines (one finding per line), or a
// document whose findings sit at the records path.
const JSON = "json"

// FieldMap says where a tool's JSON keeps each part of a finding. A path is keys joined by dots, a number picks a
// list item and * stands for every item of a list (records only): "Results.*.Vulnerabilities". Every field is read
// from one record; a field the record lacks is empty.
type FieldMap struct {
	Records  string            `yaml:"records"`  // where the list of findings is ("" = the report is the list, or JSON lines)
	ID       string            `yaml:"id"`       // the tool's id for the finding (rule, check, CVE)
	Name     string            `yaml:"name"`     // what it is, in words
	Severity string            `yaml:"severity"` // the tool's level, mapped through levels
	Levels   map[string]string `yaml:"levels"`   // the tool's level words -> critical, high, medium, low or info
	Score    string            `yaml:"score"`    // a 0-10 score (CVSS), used when there is no level
	Default  string            `yaml:"default"`  // the level of a finding that names neither (a tool with no levels)
	File     string            `yaml:"file"`     // repo findings: the file
	Line     string            `yaml:"line"`     // repo findings: the line
	URL      string            `yaml:"url"`      // web findings: the address
	Method   string            `yaml:"method"`   // web findings: the request's method, for the mirror to replay
	Param    string            `yaml:"param"`    // web findings: the parameter attacked, for the mirror to replay
	CWE      string            `yaml:"cwe"`      // the weakness (CWE-79, 79, or a list naming it)
	Aliases  string            `yaml:"aliases"`  // the same bug's other ids (a CVE's GHSA and the other way round)
	Fix      string            `yaml:"fix"`
	Ref      string            `yaml:"ref"` // an https reference
}

var (
	segRe  = regexp.MustCompile(`^([A-Za-z0-9_@$-]+|[0-9]+|\*)$`)
	cweRe  = regexp.MustCompile(`(?i)\bCWE-?([0-9]{1,5})\b`)
	numRe  = regexp.MustCompile(`^[0-9]{1,5}$`)
	sevSet = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
)

// MaxAliases caps the other ids one finding keeps.
const MaxAliases = 8

// check refuses a field map that cannot be read or would leave a finding without an id or a place.
func (f *FieldMap) check(target string) error {
	paths := map[string]string{"records": f.Records, "id": f.ID, "name": f.Name, "severity": f.Severity,
		"score": f.Score, "file": f.File, "line": f.Line, "url": f.URL, "method": f.Method, "param": f.Param,
		"cwe": f.CWE, "aliases": f.Aliases, "fix": f.Fix, "ref": f.Ref}
	for name, p := range paths {
		if p == "" {
			continue
		}
		for _, s := range strings.Split(p, ".") {
			if !segRe.MatchString(s) || (s == "*" && name != "records") {
				return fmt.Errorf("fields.%s %q: keys joined by dots (a number picks an item; * only in records)", name, p)
			}
		}
	}
	if f.ID == "" {
		return fmt.Errorf("fields.id is required: every finding needs the tool's id for it")
	}
	switch {
	case target == Repo:
		if f.File == "" || f.URL != "" || f.Method != "" || f.Param != "" {
			return fmt.Errorf("fields: a repo scanner names the file (and line), not url, method or param")
		}
	case target == Web:
		if f.URL == "" || f.File != "" || f.Line != "" {
			return fmt.Errorf("fields: a web scanner names the url, not file or line")
		}
	case InputTarget(target):
		// The place is what the input holds: a path in a host snapshot or package, a cloud resource id, a
		// Kubernetes object, an event's rule. It goes in file.
		if f.File == "" || f.URL != "" || f.Method != "" || f.Param != "" {
			return fmt.Errorf("fields: a %s scanner names the place in file (a path or resource id), not url, method or param", target)
		}
	case EndpointTarget(target):
		if f.URL == "" || f.File != "" || f.Line != "" {
			return fmt.Errorf("fields: a %s scanner names the url (or host:port), not file or line", target)
		}
	default:
		return fmt.Errorf("fields: unknown target %q", target)
	}
	if f.Severity == "" && f.Score == "" && f.Default == "" {
		return fmt.Errorf("fields: name severity, score or a default level, so a finding is not ranked by guess")
	}
	if f.Default != "" && !sevSet[f.Default] {
		return fmt.Errorf("fields.default %q is not critical, high, medium, low or info", f.Default)
	}
	if len(f.Levels) > 0 && f.Severity == "" {
		return fmt.Errorf("fields.levels maps the severity field, which is not named")
	}
	for k, v := range f.Levels {
		if !sevSet[v] {
			return fmt.Errorf("fields.levels %q: %q is not critical, high, medium, low or info", k, v)
		}
	}
	return nil
}

// parseFields reads a tool's JSON report through its field map.
func parseFields(f *FieldMap, raw []byte) ([]Lead, error) {
	if f == nil {
		return nil, fmt.Errorf("a json report needs the entry's field map")
	}
	if len(raw) > MaxParseBytes {
		return nil, fmt.Errorf("scanner output too large: %d bytes (max %d)", len(raw), MaxParseBytes)
	}
	recs, err := records(f.Records, raw)
	if err != nil {
		return nil, err
	}
	var out []Lead
	for _, r := range recs {
		id := cleanID(str(get(r, f.ID)), 120)
		if id == "" {
			continue // the tool wrote a record that is not a finding (a summary, a stats line)
		}
		l := Lead{ID: id, Name: clean(firstLine(str(get(r, f.Name))), 200), Fix: clean(str(get(r, f.Fix)), 300)}
		if ref := str(get(r, f.Ref)); strings.HasPrefix(ref, "https://") {
			l.Ref = clean(ref, 250)
		}
		l.Severity = level(f, r)
		if f.File != "" {
			l.Where = clean(srcPath(str(get(r, f.File))), 300)
			if n, err := strconv.Atoi(str(get(r, f.Line))); err == nil && n > 0 && l.Where != "" {
				l.Where += ":" + strconv.Itoa(n)
			}
		}
		l.CWE = cweOf(get(r, f.CWE), true)
		l.Aliases = aliasesOf(get(r, f.Aliases), id)
		if f.URL != "" {
			at := str(get(r, f.URL))
			method, param := strings.ToUpper(strings.TrimSpace(str(get(r, f.Method)))), strings.TrimSpace(str(get(r, f.Param)))
			l.Where = clean(at, 300)
			l.Kind = cweKind[l.CWE]
			if u, err := url.Parse(at); err == nil && u.Host != "" {
				// the place is the method, the page and the parameter, as the other web readers write it: the query
				// a tool attacked with (its payload) stays out, so every payload on one parameter is one place
				l.Where = clean(strings.TrimSpace(method+" "+u.Scheme+"://"+u.Host+u.Path+placeParam(param)), 300)
				if l.Kind != "" {
					l.Path, l.Method, l.Param = u.Path, method, param
				}
			}
			if l.Param == "" { // nothing to replay: it stays a lead
				l.Kind, l.Path, l.Method = "", "", ""
			}
		}
		out = append(out, l)
	}
	return merge(out), nil
}

func placeParam(p string) string {
	if p == "" {
		return ""
	}
	return " (" + p + ")"
}

// records finds the list of findings: at the path, or the whole report as one list or as JSON lines.
func records(path string, raw []byte) ([]any, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	if path == "" && raw[0] != '[' && raw[0] != '{' {
		return nil, fmt.Errorf("json report: neither a list nor JSON lines")
	}
	if path == "" && raw[0] == '{' { // JSON lines, or objects one after another (one object alone is one finding)
		var out []any
		dec := json.NewDecoder(bytes.NewReader(raw))
		for n := 1; ; n++ {
			var v any
			if err := dec.Decode(&v); err == io.EOF {
				return out, nil
			} else if err != nil {
				return nil, fmt.Errorf("json record %d: %v", n, err)
			}
			out = append(out, v)
		}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("json report: %v", err)
	}
	vals := []any{doc}
	if path != "" {
		for _, s := range strings.Split(path, ".") {
			var next []any
			for _, v := range vals {
				if s == "*" {
					if l, ok := v.([]any); ok {
						next = append(next, l...)
					}
					continue
				}
				if w := step(v, s); w != nil {
					next = append(next, w)
				}
			}
			vals = next
		}
	}
	var out []any
	for _, v := range vals {
		switch t := v.(type) {
		case []any:
			out = append(out, t...)
		case nil:
		default:
			return nil, fmt.Errorf("json report: %q is not a list of findings", path)
		}
	}
	return out, nil
}

// get reads one field of a record ("" path reads nothing).
func get(v any, path string) any {
	if path == "" {
		return nil
	}
	for _, s := range strings.Split(path, ".") {
		if v = step(v, s); v == nil {
			return nil
		}
	}
	return v
}

func step(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		return t[key]
	case []any:
		if numRe.MatchString(key) {
			if i, _ := strconv.Atoi(key); i < len(t) {
				return t[i]
			}
		}
	}
	return nil
}

// str is a field's value as text: a string, a number or a true/false; a list or an object is not one value.
func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

// level is the finding's severity: the tool's word through levels (or already one of Securenetes's), else the score.
func level(f *FieldMap, r any) string {
	if w := strings.ToLower(strings.TrimSpace(str(get(r, f.Severity)))); w != "" {
		for k, v := range f.Levels {
			if strings.EqualFold(k, w) {
				return v
			}
		}
		if sevSet[w] {
			return w
		}
	}
	if s, err := strconv.ParseFloat(str(get(r, f.Score)), 64); err == nil {
		return sevFromScore(s)
	}
	if f.Default != "" {
		return f.Default
	}
	return "info" // a word the map does not name: kept, ranked last
}

// cweOf finds the first CWE in a value: "CWE-79", or a list or text naming one; with bare, also 79 or "79" (a
// field that holds nothing but the CWE).
func cweOf(v any, bare bool) string {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if c := cweOf(x, bare); c != "" {
				return c
			}
		}
		return ""
	case float64:
		if bare && t > 0 && t < 100000 && t == float64(int(t)) {
			return "CWE-" + strconv.Itoa(int(t))
		}
		return ""
	}
	s := strings.TrimSpace(str(v))
	if bare && numRe.MatchString(s) && strings.TrimLeft(s, "0") != "" {
		return "CWE-" + strings.TrimLeft(s, "0")
	}
	if m := cweRe.FindStringSubmatch(s); m != nil {
		return "CWE-" + strings.TrimLeft(m[1], "0")
	}
	return ""
}

// aliasesOf keeps the advisory ids (CVE, GHSA) a value names, other than the finding's own id.
func aliasesOf(v any, own string) []string {
	var vals []string
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			vals = append(vals, str(x))
		}
	default:
		vals = strings.FieldsFunc(str(v), func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	}
	seen := map[string]bool{strings.ToUpper(advisoryRe.FindString(own)): true}
	var out []string
	for _, s := range vals {
		a := strings.ToUpper(advisoryRe.FindString(s))
		if a == "" || seen[a] || len(out) == MaxAliases {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}
