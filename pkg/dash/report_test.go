package dash

import (
	"encoding/json"
	"strings"
	"testing"
)

func good() Report {
	return Report{Kind: Kind, Source: "acme/shop", Commit: "0123abcd", Version: "v1.0.0",
		Findings: []Finding{{Rule: "SN014", Title: "Exposed", Severity: "high", Resource: "Service/shop/web",
			Solution: "use ClusterIP", Domain: "kubernetes", Techniques: []string{"T1190", "T1078.004"}}},
		Locked: []string{"SN001"},
		Graph: &Graph{Nodes: []Node{{"internet", "Internet"}, {"Service/shop/web", "Service"}},
			Edges: []Edge{{"internet", "Service/shop/web", "LoadBalancer"}},
			Paths: [][]string{{"internet", "Service/shop/web"}},
			Choke: []Choke{{Src: "internet", Dst: "Service/shop/web", How: "stop exposing it", Breaks: 1, Rules: []string{"SN014"}}}}}
}

func TestGoodReportParses(t *testing.T) {
	raw, _ := json.Marshal(good())
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Counts(); c["high"] != 1 || c["critical"] != 0 || len(c) != len(Severities) {
		t.Fatalf("counts %v", c)
	}
	if d := r.Domains(); strings.Join(d, ",") != "kubernetes" {
		t.Fatalf("domains %v", d)
	}
}

// Anything odd refuses the whole report: nothing half-checked is stored.
func TestBadReportsAreRefusedWhole(t *testing.T) {
	cases := map[string]func(*Report){
		"kind":            func(r *Report) { r.Kind = "other/v1" },
		"source":          func(r *Report) { r.Source = "../../etc" },
		"source html":     func(r *Report) { r.Source = "<script>" },
		"commit":          func(r *Report) { r.Commit = "HEAD; rm -rf" },
		"severity":        func(r *Report) { r.Findings[0].Severity = "urgent" },
		"rule":            func(r *Report) { r.Findings[0].Rule = "x" },
		"domain":          func(r *Report) { r.Findings[0].Domain = "mainframe" },
		"control":         func(r *Report) { r.Findings[0].Solution = "fix\x1b[31m" },
		"long":            func(r *Report) { r.Findings[0].Title = strings.Repeat("a", MaxStr+1) },
		"technique":       func(r *Report) { r.Findings[0].Techniques = []string{"javascript:"} },
		"locked":          func(r *Report) { r.Locked = []string{"1=1"} },
		"edge to nowhere": func(r *Report) { r.Graph.Edges[0].Dst = "ghost" },
		"path to nowhere": func(r *Report) { r.Graph.Paths[0] = []string{"internet", "ghost"} },
		"short path":      func(r *Report) { r.Graph.Paths[0] = []string{"internet"} },
		"dup node":        func(r *Report) { r.Graph.Nodes = append(r.Graph.Nodes, Node{"internet", "Internet"}) },
		"choke":           func(r *Report) { r.Graph.Choke[0].Rules = []string{"no"} },
		"too many":        func(r *Report) { r.Findings = make([]Finding, MaxFindings+1) },
	}
	for name, spoil := range cases {
		r := good()
		g := *r.Graph
		r.Graph = &g
		r.Findings = append([]Finding{}, r.Findings...)
		spoil(&r)
		raw, _ := json.Marshal(r)
		if _, err := Parse(raw); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	for name, raw := range map[string]string{
		"unknown field": `{"kind":"securenetes.report/v1","source":"a","version":"","findings":[],"locked":[],"secret":"x"}`,
		"two objects":   `{"kind":"securenetes.report/v1","source":"a","version":"","findings":[],"locked":[]}{}`,
		"too big":       strings.Repeat(" ", MaxBytes+1),
		"not json":      `nope`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestTrimKeepsOneLineAndTheCap(t *testing.T) {
	if got := Trim("a\nb\x00c"); got != "a b c" {
		t.Fatalf("%q", got)
	}
	if got := Trim(strings.Repeat("é", MaxStr+5)); len([]rune(got)) != MaxStr || text("x", got) != nil {
		t.Fatalf("trim length %d", len([]rune(got)))
	}
}
