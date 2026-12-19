// Package scanners runs open-source scanners, one after another, inside a time budget, and turns what they say into
// findings. Each scanner is one catalog entry (YAML): a pinned image, its arguments, the format it writes and the
// lowest mode that runs it. Adding a scanner is a catalog entry, not code.
//
// Three modes, each running everything the smaller one runs and then more:
//
//	normal  up to 15 minutes  fast scanners: code, keys, dependencies, images, IaC, a passive web scan
//	deep    up to 1 hour      web fuzzing and active scans
//	ultra   up to 6 hours     the widest template sets and the slowest, most thorough scans
//
// Core scanners always run; the rest form a daily pool that runs in a different order each day as far as the time
// allows, so over a few days every scanner in the catalog has run even when one day's budget cannot hold them all.
//
// Web scanners only ever reach the mirror: they run on the mirror's internal Docker network, which has no route to
// the internet or to the company's real systems. What a scanner reports is a lead until the mirror proves it.
package scanners

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode is how far a check goes.
type Mode int

// The modes, smallest first.
const (
	Normal Mode = iota + 1
	Deep
	Ultra
)

var modeNames = map[Mode]string{Normal: "normal", Deep: "deep", Ultra: "ultra"}

func (m Mode) String() string { return modeNames[m] }

// Cap is the most a whole check in this mode may take.
func (m Mode) Cap() time.Duration {
	switch m {
	case Normal:
		return 15 * time.Minute
	case Deep:
		return time.Hour
	case Ultra:
		return 6 * time.Hour
	}
	return 0
}

// ParseMode reads normal, deep or ultra.
func ParseMode(s string) (Mode, error) {
	for m, n := range modeNames {
		if s == n {
			return m, nil
		}
	}
	return 0, fmt.Errorf("mode %q: use normal (up to 15 minutes), deep (up to 1 hour) or ultra (up to 6 hours)", s)
}

// Target is what a scanner reads. Every target is read-only toward the company.
const (
	Repo = "repo" // the company's files, mounted read-only at /src
	Web  = "web"  // an app running in the mirror, reached at {url}

	// Inputs mounted read-only at /in ({in}). The provider targets (cloud, identity, saas) and cluster reach out
	// only through Securenetes' egress proxy, to exactly the host:port pairs the entry (and the input) allow.
	Cloud    = "cloud"    // short-lived read-only cloud credentials (a folder: config and credentials files)
	Cluster  = "cluster"  // a read-only kubeconfig; egress only to its API server
	Host     = "host"     // a snapshot of a host's file system (collect host), never the live host
	Events   = "events"   // a recorded runtime event stream (capture or JSON lines), read as input
	Identity = "identity" // a read-only identity-provider token
	SaaS     = "saas"     // a read-only SaaS API token
	Package  = "package"  // a mobile or software package (APK, AAB, IPA, archive)
	// Endpoints inside the mirror, reached at {url}: the mirror network has no way out.
	Network   = "network"   // a host or segment of the network mirror
	Datastore = "datastore" // a database copy in the mirror; values never leave it
	AI        = "ai"        // an AI app or agent endpoint in the mirror
)

// targets says how each target reaches what it reads.
var targets = map[string]struct {
	input    bool // a read-only file or folder at /in
	endpoint bool // an address inside the mirror
	provider bool // reaches a provider's API through the egress proxy (egress required)
}{
	Repo: {}, Web: {endpoint: true},
	Cloud: {input: true, provider: true}, Identity: {input: true, provider: true}, SaaS: {input: true, provider: true},
	Cluster: {input: true}, Host: {input: true}, Events: {input: true}, Package: {input: true},
	Network: {endpoint: true}, Datastore: {endpoint: true}, AI: {endpoint: true},
}

// InputTarget reports whether target reads a file or folder mounted at /in.
func InputTarget(t string) bool { return targets[t].input }

// EndpointTarget reports whether target reads an address inside the mirror (web, network, datastore, ai).
func EndpointTarget(t string) bool { return targets[t].endpoint }

// Outcomes every finding class ends in (N10): a heal proven on the mirror, a jail (block-only, reversible), or an
// action plan with owner and verify command when neither can be done safely.
const (
	OutcomeHeal = "heal"
	OutcomeJail = "jail"
	OutcomePlan = "plan"
)

var outcomes = map[string]bool{OutcomeHeal: true, OutcomeJail: true, OutcomePlan: true}

// licences are the licences an adapter may carry: each lets Securenetes run the tool unmodified in its own
// container next to AGPL-3.0 software. An entry names one of them first (a note may follow in brackets or after
// " / "); anything else is refused. Each licence is read at pin time, never taken from memory.
var licences = map[string]bool{
	"Apache-2.0": true, "MIT": true, "BSD-2-Clause": true, "BSD-3-Clause": true, "ISC": true, "MPL-2.0": true,
	"GPL-2.0": true, "GPL-3.0": true, "AGPL-3.0": true, "LGPL-2.1": true, "LGPL-3.0": true,
	"Nmap Public Source License": true,
}

// LicenceID is the licence an entry names (the text before any bracketed note or " / ").
func LicenceID(l string) string {
	id := l
	if i := strings.Index(id, " ("); i >= 0 {
		id = id[:i]
	}
	if i := strings.Index(id, " / "); i >= 0 {
		id = id[:i]
	}
	return strings.TrimSpace(id)
}

// Formats a scanner may write.
const (
	SARIF  = "sarif"  // SARIF 2.1.0 (most code, key, dependency and IaC scanners)
	Nuclei = "nuclei" // nuclei JSON lines
	ZAP    = "zap"    // OWASP ZAP traditional JSON report
	Wapiti = "wapiti" // Wapiti JSON report
	Nikto  = "nikto"  // Nikto JSON report
	Sqlmap = "sqlmap" // sqlmap's --results-file CSV (only injection points sqlmap confirmed)
	Nmap   = "nmap"   // Nmap XML
	// URLs is a crawler's output: one address per line, or katana JSON lines. A crawler makes no findings: what it
	// finds on the app in the mirror is added to the app's map ({targets}, {requests}) the web scanners after it read.
	URLs = "urls"
)

var formats = map[string]bool{SARIF: true, Nuclei: true, ZAP: true, Wapiti: true, Nikto: true, Sqlmap: true, Nmap: true,
	URLs: true, SwarmJSON: true, JSON: true}

// Asset is data a scanner needs that is not in its image (templates, rules), fetched once from a pinned git tag
// and mounted read-only. The scanner itself never needs the internet for it.
type Asset struct {
	Git   string `yaml:"git"`
	Ref   string `yaml:"ref"`
	Mount string `yaml:"mount"`
}

// Scanner is one catalog entry.
type Scanner struct {
	Name       string   `yaml:"name"`
	Mode       string   `yaml:"mode"`
	Target     string   `yaml:"target"`
	Image      string   `yaml:"image"`
	Args       []string `yaml:"args"`
	Output     string   `yaml:"output"`
	OutMount   string   `yaml:"out_mount"`
	Format     string   `yaml:"format"`
	Network    string   `yaml:"network"` // repo scanners: none or internet (to fetch their vulnerability database)
	Estimate   string   `yaml:"estimate"`
	Timeout    string   `yaml:"timeout"`
	Rule       string   `yaml:"rule"`
	Domain     string   `yaml:"domain"`
	Techniques []string `yaml:"techniques"`
	Solution   string   `yaml:"solution"`
	Licence    string   `yaml:"licence"`
	URL        string   `yaml:"url"`
	// Outcome is what its findings end in: heal, jail or plan (crawlers make no findings and name none).
	Outcome string `yaml:"outcome"`
	// Egress is the host:port pairs a provider target (cloud, identity, saas) may reach through the egress proxy,
	// and nothing else. A cluster entry gets its API server from the input instead.
	Egress []string `yaml:"egress"`
	Asset  *Asset   `yaml:"asset"`
	// Fields is where a json report keeps each part of a finding (format json only): a tool plugs in with no code.
	Fields *FieldMap `yaml:"fields"`
	// DB is the scanner's own vulnerability database: fetched once and kept between checks, each run reading a
	// private copy ({db}), instead of every run downloading it again.
	DB *DB `yaml:"db"`
	// Rotate puts the scanner in the daily pool: core scanners always run first, then the pool in an order that
	// changes every day, as far as the mode's time allows. A tool left out today leads the line on another day.
	Rotate bool `yaml:"rotate"`
	// Files names what a repo scanner reads (file name patterns, e.g. "*.go", or paths from the top of the files,
	// e.g. ".github/workflows/*.yml"); with none of them in the folder it is skipped as "nothing of its kind here"
	// instead of failing on an empty input.
	Files []string `yaml:"files"`
	// Build is an image built from one pinned commit, for a tool that publishes none (then image is left out).
	Build *Build `yaml:"build"`
	// Model makes the scanner an AI agent: the ways it can reach a model, the first this machine has a key for.
	// Its hands stay in the mirror; its only way out is to that model, through Securenetes's egress proxy.
	Model []ModelOption `yaml:"model"`

	mode     Mode
	estimate time.Duration
	timeout  time.Duration
}

// Crawler reports whether the scanner maps the app for the scanners after it instead of finding holes.
func (s *Scanner) Crawler() bool { return s.Format == URLs }

// ReadsMap reports whether the scanner attacks the app's map ({targets} or {requests}), so a later round that
// mapped more of the app runs it again on what is new.
func (s *Scanner) ReadsMap() bool {
	for _, a := range s.Args {
		if strings.Contains(a, "{targets}") || strings.Contains(a, "{requests}") {
			return true
		}
	}
	return false
}

// RunsIn reports whether a check in mode m runs this scanner.
func (s *Scanner) RunsIn(m Mode) bool { return s.mode <= m }

// EstimateDur is how long one run usually takes.
func (s *Scanner) EstimateDur() time.Duration { return s.estimate }

// Limit is the longest one run may take.
func (s *Scanner) Limit() time.Duration { return s.timeout }

// MinMode is the smallest mode that runs this scanner.
func (s *Scanner) MinMode() Mode { return s.mode }

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,39}$`)
	imageRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]+@sha256:[a-f0-9]{64}$`)
	ruleRe   = regexp.MustCompile(`^SCN[0-9]{3}$`)
	techRe   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	refRe    = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
	holderRe = regexp.MustCompile(`\{[a-z]+\}`)
	egressRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?:[0-9]{1,5}$`)
)

// Domains a scanner's findings may fall under on the dashboard.
var Domains = map[string]bool{"code": true, "deps": true, "web": true, "kubernetes": true, "cicd": true,
	"cloud": true, "identity": true, "saas": true, "runtime": true, "network": true, "host": true, "data": true,
	"mobile": true, "ai": true, "attack-agent": true, "forensics": true, "asm": true, "iac": true, "secrets": true,
	"supply-chain": true}

var holders = func() map[string]map[string]bool {
	h := map[string]map[string]bool{
		Repo: {"{src}": true, "{out}": true, "{assets}": true, "{db}": true},
		Web: {"{url}": true, "{host}": true, "{out}": true, "{assets}": true, "{targets}": true, "{requests}": true,
			"{seeds}": true, "{model}": true},
	}
	for t, how := range targets {
		switch {
		case how.input:
			h[t] = map[string]bool{"{in}": true, "{out}": true, "{assets}": true, "{db}": true}
		case how.endpoint && t != Web:
			h[t] = map[string]bool{"{url}": true, "{host}": true, "{out}": true, "{assets}": true, "{model}": true}
		}
	}
	return h
}()

// check refuses an entry that could run unpinned code, write outside its folder, outlive its mode or leave a
// finding without a technique.
func (s *Scanner) check() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("scanner %q: "+format, append([]any{s.Name}, a...)...)
	}
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("scanner name %q: lowercase letters, digits and -", s.Name)
	}
	var err error
	if s.mode, err = ParseMode(s.Mode); err != nil {
		return bad("%v", err)
	}
	how, known := targets[s.Target]
	if !known {
		return bad("target %q is not one Securenetes runs (repo, web, cloud, cluster, host, events, identity, saas, package, network, datastore, ai)", s.Target)
	}
	if id := LicenceID(s.Licence); s.Licence != "" && !licences[id] {
		return bad("licence %q is not on the allow-list of licences Securenetes may run next to AGPL-3.0 (an unknown licence is refused)", id)
	}
	switch {
	case how.provider && len(s.Egress) == 0:
		return bad("a %s scanner reaches its provider only through the egress proxy: name the host:port pairs in egress", s.Target)
	case !how.provider && len(s.Egress) > 0:
		return bad("egress is only for cloud, identity and saas scanners (a cluster scanner gets its API server from the input)")
	}
	for _, e := range s.Egress {
		if !egressRe.MatchString(e) {
			return bad("egress %q is not host:port", e)
		}
	}
	if s.Target != Repo && s.Network != "" {
		return bad("network is only for repo scanners; a %s scanner's way out is fixed by its target", s.Target)
	}
	if s.Build == nil && !imageRe.MatchString(s.Image) {
		return bad("image must be pinned as name:tag@sha256:<digest> (or built from a pinned commit)")
	}
	if err := s.checkAgent(); err != nil {
		return err
	}
	if !formats[s.Format] {
		return bad("format %q is not one Securenetes reads", s.Format)
	}
	switch {
	case s.Format == JSON && s.Fields == nil:
		return bad("a json report needs fields: where it keeps each part of a finding")
	case s.Format != JSON && s.Fields != nil:
		return bad("fields are only for the json format")
	case s.Fields != nil:
		if err := s.Fields.check(s.Target); err != nil {
			return bad("%v", err)
		}
	}
	if s.Output != "-" && (s.Output == "" || strings.Contains(s.Output, "..") || strings.HasPrefix(s.Output, "/") ||
		strings.Contains(s.Output, "\\")) {
		return bad("output must be a path inside the output folder (a * may stand for one folder), or - for what the scanner prints")
	}
	if s.OutMount == "" {
		s.OutMount = "/out"
	}
	if !strings.HasPrefix(s.OutMount, "/") || strings.Contains(s.OutMount, "..") {
		return bad("out_mount must be an absolute path")
	}
	switch {
	case s.Target == Web && s.Network != "":
		return bad("web scanners always run on the mirror network; leave network out")
	case s.Target == Repo && s.Network != "none" && s.Network != "internet":
		return bad("network must be none or internet")
	}
	if len(s.Args) == 0 {
		return bad("args are empty")
	}
	for _, a := range s.Args {
		for _, h := range holderRe.FindAllString(a, -1) {
			if !holders[s.Target][h] {
				return bad("%s is not a placeholder a %s scanner gets", h, s.Target)
			}
		}
		if strings.Contains(a, "{assets}") && s.Asset == nil {
			return bad("{assets} is used but the entry has no asset")
		}
		if strings.Contains(a, "{db}") && s.DB == nil {
			return bad("{db} is used but the entry has no db")
		}
		if (strings.Contains(a, "{targets}") || strings.Contains(a, "{requests}")) && s.Crawler() {
			return bad("a crawler writes the app's map ({targets}, {requests}); it cannot read it")
		}
		if strings.Contains(a, "{seeds}") && !s.Crawler() {
			return bad("{seeds} (where a crawler starts) is only for crawlers")
		}
	}
	if s.DB != nil {
		if err := s.DB.check(s); err != nil {
			return err
		}
	}
	if s.estimate, err = time.ParseDuration(s.Estimate); err != nil || s.estimate <= 0 {
		return bad("estimate must be a duration such as 2m")
	}
	if s.timeout, err = time.ParseDuration(s.Timeout); err != nil || s.timeout < s.estimate {
		return bad("timeout must be a duration at least as long as the estimate")
	}
	if s.timeout > s.mode.Cap() {
		return bad("timeout %s is longer than the %s mode allows (%s)", s.timeout, s.mode, s.mode.Cap())
	}
	if s.Crawler() {
		if s.Target != Web {
			return bad("a crawler maps an app in the mirror: its target is web")
		}
		if s.Rule != "" || s.Domain != "" || len(s.Techniques) > 0 || s.Solution != "" || len(s.Files) > 0 || s.Outcome != "" {
			return bad("a crawler makes no findings: leave rule, domain, techniques, solution, files and outcome out")
		}
		if s.Licence == "" || !strings.HasPrefix(s.URL, "https://") {
			return bad("licence and an https url are required")
		}
		return s.checkAsset()
	}
	if !ruleRe.MatchString(s.Rule) {
		return bad("rule must be SCN and three digits")
	}
	if !Domains[s.Domain] {
		return bad("domain %q is not one the dashboard shows", s.Domain)
	}
	if len(s.Techniques) == 0 {
		return bad("name at least one ATT&CK technique its findings open")
	}
	for _, t := range s.Techniques {
		if !techRe.MatchString(t) {
			return bad("%q is not an ATT&CK technique id", t)
		}
	}
	if strings.TrimSpace(s.Solution) == "" || s.Licence == "" || !strings.HasPrefix(s.URL, "https://") {
		return bad("solution, licence and an https url are required")
	}
	if !outcomes[s.Outcome] {
		return bad("outcome must be heal, jail or plan: every finding ends in one (N10)")
	}
	for _, f := range s.Files {
		if _, err := filepath.Match(f, "x"); err != nil || strings.HasPrefix(f, "/") || strings.Contains(f, "..") ||
			strings.Contains(f, "\\") || s.Target != Repo {
			return bad("files are file name patterns, or paths from the top of the files (.github/workflows/*.yml), and only for repo scanners")
		}
	}
	return s.checkAsset()
}

func (s *Scanner) checkAsset() error {
	if a := s.Asset; a != nil {
		if !strings.HasPrefix(a.Git, "https://") || !refRe.MatchString(a.Ref) || strings.HasPrefix(a.Ref, "-") ||
			!strings.HasPrefix(a.Mount, "/") || strings.Contains(a.Mount, "..") {
			return fmt.Errorf("scanner %q: asset needs an https git url, a tag and an absolute mount", s.Name)
		}
	}
	return nil
}

//go:embed catalog/*.yaml
var builtin embed.FS

// Catalog is every scanner, in run order: by mode, then as written.
type Catalog struct {
	Scanners []*Scanner
	byRule   map[string]*Scanner
}

// Load reads the built-in catalog and every *.yaml in the folders of $SECURENETES_SCANNERS. A bad entry refuses the
// whole catalog: a check never runs with a scanner that was quietly dropped.
func Load() (*Catalog, error) {
	var all []*Scanner
	read := func(name string, b []byte) error {
		var doc struct {
			Scanners []*Scanner `yaml:"scanners"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
		all = append(all, doc.Scanners...)
		return nil
	}
	files, _ := fs.Glob(builtin, "catalog/*.yaml")
	sort.Strings(files)
	for _, f := range files {
		b, _ := builtin.ReadFile(f)
		if err := read(f, b); err != nil {
			return nil, err
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("SECURENETES_SCANNERS")) {
		if dir == "" {
			continue
		}
		extra, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		sort.Strings(extra)
		for _, f := range extra {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := read(f, b); err != nil {
				return nil, err
			}
		}
	}
	return build(all)
}

func build(all []*Scanner) (*Catalog, error) {
	c := &Catalog{byRule: map[string]*Scanner{}}
	names := map[string]bool{}
	for _, s := range all {
		if s == nil {
			return nil, errors.New("an empty scanner entry")
		}
		if err := s.check(); err != nil {
			return nil, err
		}
		if names[s.Name] {
			return nil, fmt.Errorf("scanner %q is listed twice", s.Name)
		}
		if s.Crawler() {
			names[s.Name] = true
			c.Scanners = append(c.Scanners, s)
			continue
		}
		if o := c.byRule[s.Rule]; o != nil && o.Domain != s.Domain {
			return nil, fmt.Errorf("scanners %q and %q share rule %s but not its domain", o.Name, s.Name, s.Rule)
		}
		names[s.Name] = true
		c.byRule[s.Rule] = s
		c.Scanners = append(c.Scanners, s)
	}
	sort.SliceStable(c.Scanners, func(i, j int) bool { return c.Scanners[i].mode < c.Scanners[j].mode })
	return c, nil
}

// For lists the scanners a check in mode m runs, in order.
func (c *Catalog) For(m Mode) []*Scanner {
	var out []*Scanner
	for _, s := range c.Scanners {
		if s.RunsIn(m) {
			out = append(out, s)
		}
	}
	return out
}

var memo struct {
	sync.Mutex
	env string
	c   *Catalog
}

// byRule finds the scanner that owns a rule, reading the catalog once per $SECURENETES_SCANNERS value.
func byRule(rule string) *Scanner {
	if !ruleRe.MatchString(rule) {
		return nil
	}
	memo.Lock()
	defer memo.Unlock()
	env := os.Getenv("SECURENETES_SCANNERS")
	if memo.c == nil || memo.env != env {
		c, err := Load()
		if err != nil {
			return nil
		}
		memo.c, memo.env = c, env
	}
	return memo.c.byRule[rule]
}

// DomainOf names the dashboard area of a scanner rule ("" when the rule is not a scanner's).
func DomainOf(rule string) string {
	if s := byRule(rule); s != nil {
		return s.Domain
	}
	return ""
}

// TechniquesOf lists the ATT&CK techniques a scanner rule's findings open.
func TechniquesOf(rule string) []string {
	if s := byRule(rule); s != nil {
		return append([]string(nil), s.Techniques...)
	}
	return nil
}

// Entry is one adapter as the catalogue page and `securenetes catalogue` show it.
type Entry struct {
	Name    string `json:"name"`
	Domain  string `json:"domain"` // "crawl" for a crawler (it maps an app, it files no findings)
	Target  string `json:"target"`
	Mode    string `json:"mode"`
	Version string `json:"version"`
	Licence string `json:"licence"`
	Reaches string `json:"reaches"` // where it may go: nothing, the mirror, its provider, or what leaves for its database
	Outcome string `json:"outcome,omitempty"`
	Recall  string `json:"recall"` // measured by the quality gate (N3), or "not measured yet"
	URL     string `json:"url"`
}

// Entries lists every adapter, by domain and then name.
func (c *Catalog) Entries() []Entry {
	out := make([]Entry, 0, len(c.Scanners))
	for _, s := range c.Scanners {
		e := Entry{Name: s.Name, Domain: s.Domain, Target: s.Target, Mode: s.Mode, Licence: s.Licence, Outcome: s.Outcome,
			Recall: "not measured yet", URL: s.URL}
		if s.Crawler() {
			e.Domain = "crawl"
		}
		switch {
		case s.Build != nil:
			e.Version = "built from a pinned commit"
		default:
			v := s.Image[strings.LastIndex(s.Image[:strings.Index(s.Image, "@")], ":")+1 : strings.Index(s.Image, "@")]
			e.Version = v
		}
		e.Reaches = s.reaches()
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (s *Scanner) reaches() string {
	how := targets[s.Target]
	switch {
	case s.Agent():
		return "the mirror, and its model through the egress proxy"
	case how.endpoint:
		return "the mirror only"
	case how.provider:
		return "only " + strings.Join(s.Egress, ", ") + " through the egress proxy"
	case s.Target == Cluster:
		return "only its cluster's API server, through the egress proxy"
	case s.Target == Repo && s.Network == "internet":
		return "the internet, for its vulnerability database or advisory lookups"
	default:
		return "nothing (no network)"
	}
}
