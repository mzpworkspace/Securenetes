// Package dash is the report a company's machines send to its dashboard (`securenetes push`) and the checks the
// billing server runs on it before storing it. It carries findings, the attack graph, choke points, ATT&CK
// techniques, heals and locks: never file contents, never secrets. Everything is checked fail-closed: a report
// that is too big, has an unknown severity or a control character is refused whole.
package dash

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind names this report format.
const Kind = "securenetes.report/v1"

// Caps on one report.
const (
	MaxBytes    = 2 << 20
	MaxFindings = 5000
	MaxNodes    = 2000
	MaxEdges    = 5000
	MaxPaths    = 200
	MaxPathLen  = 20
	MaxChoke    = 200
	MaxLocked   = 1000
	MaxStr      = 600
)

// Finding is one hole, solution first.
type Finding struct {
	Rule       string   `json:"rule"`
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	Resource   string   `json:"resource"`
	Solution   string   `json:"solution"`
	Domain     string   `json:"domain"` // kubernetes, cicd, deps, host, network, aws, code, web
	Fixable    bool     `json:"fixable"`
	Techniques []string `json:"techniques,omitempty"` // ATT&CK ids this hole opens
	Proof      string   `json:"proof,omitempty"`      // "lead": a scanner reported it; "proven": the mirror proved it
}

// Node of the attack graph.
type Node struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// Edge of the attack graph.
type Edge struct {
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Label string `json:"label"`
}

// Choke is one choke point: cutting this edge breaks that many attack paths.
type Choke struct {
	Src    string   `json:"src"`
	Dst    string   `json:"dst"`
	How    string   `json:"how"`
	Breaks int      `json:"breaks"`
	Rules  []string `json:"rules"`
}

// Graph is the attack graph of the Kubernetes part.
type Graph struct {
	Nodes []Node     `json:"nodes"`
	Edges []Edge     `json:"edges"`
	Paths [][]string `json:"paths"`
	Choke []Choke    `json:"choke"`
}

// Report is what one check of one source (a repo, a cluster) sends.
type Report struct {
	Kind     string    `json:"kind"`
	Source   string    `json:"source"`
	Commit   string    `json:"commit,omitempty"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
	Locked   []string  `json:"locked"`
	Graph    *Graph    `json:"graph,omitempty"`
	// How far the check went (normal, deep or ultra), what it was expected to take and what it took.
	Mode            string `json:"mode,omitempty"`
	EstimateSeconds int    `json:"estimate_seconds,omitempty"`
	TookSeconds     int    `json:"took_seconds,omitempty"`
}

// Modes a check can run in, and the most each may take.
var Modes = map[string]int{"normal": 15 * 60, "deep": 60 * 60, "ultra": 6 * 60 * 60}

var (
	sourceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,199}$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	ruleRe   = regexp.MustCompile(`^[A-Z]{2,5}[0-9]{3,4}$`)
	techRe   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// Severities in order, most severe first.
var Severities = []string{"critical", "high", "medium", "low", "info"}

var domains = map[string]bool{"kubernetes": true, "cicd": true, "deps": true, "host": true, "network": true, "aws": true,
	"code": true, "web": true,
	// adapter domains (A1): the scanner catalogue may file findings under these, so reports carrying them are taken
	"cloud": true, "identity": true, "saas": true, "runtime": true, "data": true, "mobile": true, "ai": true,
	"attack-agent": true, "forensics": true, "asm": true, "iac": true, "secrets": true, "supply-chain": true}

func text(field, s string) error {
	if utf8.RuneCountInString(s) > MaxStr {
		return fmt.Errorf("%s is longer than %d characters", field, MaxStr)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return fmt.Errorf("%s has a control character", field)
		}
	}
	return nil
}

// Parse decodes and checks a report. Unknown fields, oversize lists and odd values refuse the whole report.
func Parse(raw []byte) (Report, error) {
	var r Report
	if len(raw) > MaxBytes {
		return r, fmt.Errorf("report is over %d bytes", MaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("report: %v", err)
	}
	if dec.More() {
		return r, errors.New("report: one JSON object only")
	}
	return r, r.Check()
}

// Check the report's shape and every value in it.
func (r Report) Check() error {
	switch {
	case r.Kind != Kind:
		return fmt.Errorf("kind must be %s", Kind)
	case !sourceRe.MatchString(r.Source):
		return errors.New("source must be a repo or cluster name (letters, digits, . _ / @ : -, up to 200)")
	case r.Commit != "" && !commitRe.MatchString(r.Commit):
		return errors.New("commit must be a hex commit id")
	case len(r.Findings) > MaxFindings || len(r.Locked) > MaxLocked:
		return errors.New("report has too many findings or locks")
	}
	if err := text("version", r.Version); err != nil {
		return err
	}
	if capSec, ok := Modes[r.Mode]; (r.Mode != "" && !ok) || r.EstimateSeconds < 0 || r.TookSeconds < 0 ||
		r.EstimateSeconds > 6*60*60 || r.TookSeconds > capSec+15*60 || (r.Mode == "" && r.TookSeconds+r.EstimateSeconds > 0) {
		return errors.New("mode must be normal, deep or ultra, with times inside that mode")
	}
	sev := map[string]bool{}
	for _, s := range Severities {
		sev[s] = true
	}
	for i, f := range r.Findings {
		if !ruleRe.MatchString(f.Rule) || !sev[f.Severity] || !domains[f.Domain] {
			return fmt.Errorf("finding %d: rule, severity or domain is not one Securenetes uses", i+1)
		}
		for _, x := range [][2]string{{"title", f.Title}, {"resource", f.Resource}, {"solution", f.Solution}} {
			if err := text(fmt.Sprintf("finding %d %s", i+1, x[0]), x[1]); err != nil {
				return err
			}
		}
		if f.Proof != "" && f.Proof != "lead" && f.Proof != "proven" {
			return fmt.Errorf("finding %d: proof must be lead, proven or left out", i+1)
		}
		if len(f.Techniques) > 20 {
			return fmt.Errorf("finding %d: too many techniques", i+1)
		}
		for _, t := range f.Techniques {
			if !techRe.MatchString(t) {
				return fmt.Errorf("finding %d: %q is not an ATT&CK technique id", i+1, t)
			}
		}
	}
	for _, l := range r.Locked {
		if !ruleRe.MatchString(l) {
			return fmt.Errorf("locked %q is not a rule id", l)
		}
	}
	if r.Graph != nil {
		return r.Graph.check()
	}
	return nil
}

func (g *Graph) check() error {
	if len(g.Nodes) > MaxNodes || len(g.Edges) > MaxEdges || len(g.Paths) > MaxPaths || len(g.Choke) > MaxChoke {
		return errors.New("attack graph is too big")
	}
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		if n.ID == "" || ids[n.ID] {
			return errors.New("attack graph nodes need unique ids")
		}
		if err := text("node", n.ID+n.Kind); err != nil {
			return err
		}
		ids[n.ID] = true
	}
	for _, e := range g.Edges {
		if !ids[e.Src] || !ids[e.Dst] {
			return errors.New("an attack graph edge names a node that is not in the graph")
		}
		if err := text("edge label", e.Label); err != nil {
			return err
		}
	}
	for _, p := range g.Paths {
		if len(p) < 2 || len(p) > MaxPathLen {
			return errors.New("an attack path must have 2 to 20 steps")
		}
		for _, id := range p {
			if !ids[id] {
				return errors.New("an attack path names a node that is not in the graph")
			}
		}
	}
	for _, c := range g.Choke {
		if !ids[c.Src] || !ids[c.Dst] || c.Breaks < 0 || len(c.Rules) > 50 {
			return errors.New("a choke point does not fit the graph")
		}
		if err := text("choke point", c.How); err != nil {
			return err
		}
		for _, r := range c.Rules {
			if !ruleRe.MatchString(r) {
				return errors.New("a choke point names an unknown rule")
			}
		}
	}
	return nil
}

// Counts by severity.
func (r Report) Counts() map[string]int {
	out := map[string]int{}
	for _, s := range Severities {
		out[s] = 0
	}
	for _, f := range r.Findings {
		out[f.Severity]++
	}
	return out
}

// Domains present in the report, for the overview.
func (r Report) Domains() []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range r.Findings {
		if !seen[f.Domain] {
			seen[f.Domain] = true
			out = append(out, f.Domain)
		}
	}
	if r.Graph != nil && !seen["kubernetes"] {
		out = append(out, "kubernetes")
	}
	return out
}

// Trim keeps a string within MaxStr runes and on one line (for building reports, not for checking them).
func Trim(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > MaxStr {
		s = string(r[:MaxStr-1]) + "…"
	}
	return s
}

// KnownDomain reports whether the dashboard takes findings of this area.
func KnownDomain(d string) bool { return domains[d] }
