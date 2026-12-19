package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/graph"
	"github.com/mzpworkspace/securenetes/internal/intel"
	"github.com/mzpworkspace/securenetes/internal/k8s"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/internal/scanners"
	"github.com/mzpworkspace/securenetes/pkg/dash"
	"github.com/mzpworkspace/securenetes/pkg/license"
	"github.com/mzpworkspace/securenetes/pkg/plans"
)

// The dashboard: `report --push` sends what one check found to the company's dashboard (the billing server, with
// the company key). Only findings, the attack graph, choke points, techniques and locks travel; never a file.

// domainOf names the pack a rule belongs to.
func domainOf(rule string) string {
	switch {
	case strings.HasPrefix(rule, "CI"):
		return "cicd"
	case strings.HasPrefix(rule, "DEP"):
		return "deps"
	case strings.HasPrefix(rule, "HOST"):
		return "host"
	case strings.HasPrefix(rule, "NET"):
		return "network"
	case strings.HasPrefix(rule, "AWS"):
		return "aws"
	}
	return "kubernetes"
}

// techniquesByRule: which ATT&CK techniques each rule's hole opens.
func techniquesByRule() map[string][]string {
	out := map[string][]string{}
	for _, t := range intel.Techniques {
		for _, r := range t.BlockedBy {
			out[r] = append(out[r], t.ID)
		}
	}
	for r := range out {
		sort.Strings(out[r])
	}
	return out
}

// sourceName: the repo the CI names (GitHub, GitLab), else the folder's name.
func sourceName(given string, paths []string) string {
	if given != "" {
		return given
	}
	for _, k := range []string{"GITHUB_REPOSITORY", "CI_PROJECT_PATH", "BUILD_REPOSITORY_NAME", "BITBUCKET_REPO_FULL_NAME", "DRONE_REPO"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	p := "."
	if len(paths) > 0 {
		p = paths[0]
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "local"
	}
	if r, err := repoRoot(abs); err == nil {
		abs = r
	}
	if b := filepath.Base(abs); b != "" && b != "/" && b != "." {
		return b
	}
	return "local"
}

func commitOf() string {
	for _, k := range []string{"GITHUB_SHA", "CI_COMMIT_SHA", "BUILD_SOURCEVERSION", "BITBUCKET_COMMIT", "DRONE_COMMIT_SHA", "GIT_COMMIT"} {
		if v := strings.ToLower(strings.TrimSpace(os.Getenv(k))); v != "" {
			return v
		}
	}
	return ""
}

// buildReport turns one check into the dashboard report.
func buildReport(found []rules.Finding, k8sPaths []string, locked map[string]bool, source string) dash.Report {
	tech := techniquesByRule()
	r := dash.Report{Kind: dash.Kind, Source: source, Commit: commitOf(), Version: version,
		Findings: []dash.Finding{}, Locked: []string{}}
	for _, f := range found {
		if len(r.Findings) == dash.MaxFindings {
			break
		}
		df := dash.Finding{Rule: f.RuleID, Title: dash.Trim(f.Title), Severity: f.Severity,
			Resource: dash.Trim(f.Resource), Solution: dash.Trim(f.Solution), Domain: domainOf(f.RuleID),
			Fixable: f.Fixable, Techniques: tech[f.RuleID]}
		if d := scanners.DomainOf(f.RuleID); d != "" { // a scanner's: its own area and techniques, a lead until proven
			df.Domain, df.Techniques, df.Proof = d, scanners.TechniquesOf(f.RuleID), "lead"
			if strings.HasPrefix(f.Detail, scanners.ProvenPrefix) {
				df.Proof = "proven"
			}
		}
		r.Findings = append(r.Findings, df)
	}
	for l := range locked {
		r.Locked = append(r.Locked, l)
	}
	sort.Strings(r.Locked)
	if len(k8sPaths) == 0 {
		return r
	}
	docs := k8s.Load(k8sPaths, io.Discard)
	g := graph.Build(docs)
	if len(g.NodeOrder) == 0 || len(g.NodeOrder) > dash.MaxNodes || len(g.Edges) > dash.MaxEdges {
		return r // an empty or a huge graph is left out; the findings still go
	}
	dg := &dash.Graph{Nodes: []dash.Node{}, Edges: []dash.Edge{}, Paths: [][]string{}, Choke: []dash.Choke{}}
	for _, id := range g.NodeOrder {
		dg.Nodes = append(dg.Nodes, dash.Node{ID: dash.Trim(id), Kind: dash.Trim(g.Nodes[id])})
	}
	for _, e := range g.Edges {
		dg.Edges = append(dg.Edges, dash.Edge{Src: dash.Trim(e.Src), Dst: dash.Trim(e.Dst), Label: dash.Trim(e.Label)})
	}
	for _, p := range graph.AttackPaths(g, dash.MaxPaths) {
		if len(p) >= 2 && len(p) <= dash.MaxPathLen {
			dg.Paths = append(dg.Paths, p)
		}
	}
	if len(dg.Paths) > 0 {
		cp := graph.ChokePoints(g, rules.Scan(docs, nil))
		for _, c := range cp.ChokePoints {
			if len(c.Edge) != 2 || len(dg.Choke) == dash.MaxChoke {
				continue
			}
			ch := dash.Choke{Src: c.Edge[0], Dst: c.Edge[1], How: dash.Trim(c.How), Breaks: c.BreaksPaths, Rules: []string{}}
			for _, f := range c.Fixes {
				ch.Rules = append(ch.Rules, f.Rule)
			}
			dg.Choke = append(dg.Choke, ch)
		}
	}
	r.Graph = dg
	return r
}

// pushReport sends the report with the company key. Any failure is a note: the check's own result never changes.
func pushReport(c *ctx, r dash.Report) {
	note := func(sol, prob string) {
		fmt.Fprintf(c.stderr, "SOLUTION: %s\n    problem:  dashboard not updated: %s\n", sol, prob)
	}
	if err := r.Check(); err != nil {
		note("report it to Securenetes support with this message.", err.Error())
		return
	}
	key := license.Key()
	if key == "" {
		note("run `securenetes license login` (in CI: set SECURENETES_API_KEY); a free key works.", "no company key here")
		return
	}
	server := plans.BillingURL()
	if raw := strings.TrimRight(os.Getenv("SECURENETES_BILLING_URL"), "/"); raw != "" && raw != server {
		note("use the https:// billing URL.", "refusing to send the company key over plain HTTP")
		return
	}
	body, _ := json.Marshal(r)
	req, err := http.NewRequest(http.MethodPost, server+"/v1/reports", bytes.NewReader(body))
	if err != nil {
		note("check SECURENETES_BILLING_URL.", err.Error())
		return
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		note("check the connection; the next check sends it again.", err.Error())
		return
	}
	defer resp.Body.Close()
	var out struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&out)
	if resp.StatusCode != http.StatusCreated {
		note("check the company key (`securenetes license status`).", fmt.Sprintf("HTTP %d %s", resp.StatusCode, out.Error))
		return
	}
	fmt.Fprintf(c.stderr, "dashboard updated: %s/app (%s, %d bugs)\n", server, r.Source, len(r.Findings))
}
