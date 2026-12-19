package scanners

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// App is a company app running in the mirror.
type App struct {
	Name string // what the company calls it (image or workload)
	URL  string // how the mirror reaches it, e.g. http://app-1:8080
}

// Plan is one check: what to read, which apps in the mirror to attack, and how long it may take.
type Plan struct {
	Mode     Mode
	Src      []string  // the company's folders (read-only)
	Apps     []App     // apps already running on Net
	Inputs   []Input   // what the other targets read (cloud, cluster, host, events, identity, saas, package, network, datastore, ai)
	Net      string    // the mirror's internal network ("" when no app runs)
	Docker   []string  // docker command, e.g. ["docker"] or ["sudo", "docker"]
	Work     string    // scratch folder for scanner output
	Cache    string    // where pinned assets are kept between checks
	HostNet  bool      // repo scanners that need the internet use the host network (a proxy on 127.0.0.1)
	Day      time.Time // which day's pool order to use (zero: today)
	Prover   *Prover   // proves web leads on the mirror (nil: they stay leads)
	Only     []string  // run only these scanners (by name); empty runs the whole mode
	Parallel int       // scanners at once (1: one after another; at most MaxParallel; AutoParallel picks it by default)
	HealDir  string    // where the virtual patch for each app with a proven hole is written ("": no heal)
	Log      io.Writer

	targets map[string]*targetList // each app's {targets} list, filled by the crawlers
	dbs     *dbs                   // each scanner's database, fetched at most once per check
	timings Timings                // how long each scanner took here before (nil: the catalog's estimates)
}

// Input is one thing a non-repo, non-web scanner reads. An input target (cloud, cluster, host, events, identity,
// saas, package) gets Path mounted read-only at /in; an endpoint target (network, datastore, ai) gets URL, an
// address inside the mirror. Allow adds host:port pairs the scanner may reach through the egress proxy (a cluster's
// API server); a provider target adds them to its entry's egress.
type Input struct {
	Target string
	Name   string // what the company calls it
	Path   string
	URL    string
	Allow  []string
}

func (in Input) check(net string) error {
	how, ok := targets[in.Target]
	switch {
	case !ok || in.Target == Repo || in.Target == Web:
		return fmt.Errorf("input %q: target %q is not an input target (repo and web have their own fields)", in.Name, in.Target)
	case strings.TrimSpace(in.Name) == "":
		return fmt.Errorf("an input for %s has no name", in.Target)
	case how.input:
		if in.Path == "" || in.URL != "" {
			return fmt.Errorf("input %q: a %s input is a file or folder (path), not an address", in.Name, in.Target)
		}
		if _, err := os.Stat(in.Path); err != nil {
			return fmt.Errorf("input %q: %v", in.Name, err)
		}
	case how.endpoint:
		if in.URL == "" || in.Path != "" {
			return fmt.Errorf("input %q: a %s input is an address in the mirror (url), not a path", in.Name, in.Target)
		}
		if net == "" {
			return fmt.Errorf("input %q: a %s scanner only runs against the mirror, and no mirror network is set", in.Name, in.Target)
		}
	}
	if len(in.Allow) > 0 && !how.provider && in.Target != Cluster {
		return fmt.Errorf("input %q: only cluster and provider inputs may allow egress", in.Name)
	}
	for _, a := range in.Allow {
		if !egressRe.MatchString(a) {
			return fmt.Errorf("input %q: allow %q is not host:port", in.Name, a)
		}
	}
	return nil
}

// Run is what one scanner run did.
type Run struct {
	Scanner string        `json:"scanner"`
	Mode    string        `json:"mode"`
	Target  string        `json:"target"`
	Status  string        `json:"status"` // done | failed | skipped
	Leads   int           `json:"leads"`
	Took    time.Duration `json:"took_ns"`
	Proven  int           `json:"proven,omitempty"` // leads the mirror proved
	Round   int           `json:"round"`            // 1, then each round that attacks what the last crawl found
	Crawl   bool          `json:"crawl,omitempty"`  // a crawler: it maps the app, it finds no holes
	Egress  string        `json:"egress,omitempty"` // an AI agent: where it went outside the mirror (only its model)
	Mapped  int           `json:"mapped,omitempty"` // new requests it added to the app's map
	Note    string        `json:"note,omitempty"`
}

// Result of one check.
type Result struct {
	Mode     Mode
	Findings []rules.Finding
	Runs     []Run
	Holes    []Hole    // every hole the mirror proved, once each
	Heals    []WebHeal // the virtual patch of each app with a proven hole, judged on the mirror
	Estimate time.Duration
	Took     time.Duration
	HealTook time.Duration // the heal runs after the check, outside its budget
}

// Job is one scanner against one target.
type Job struct {
	Scanner *Scanner
	Target  string // folder, file or URL
	Name    string // what the company calls the target
	input   int    // 1 + the index of its Input (0: a repo folder or a web app)
}

// Order is the run order for a day: core scanners by mode, then the daily pool, turned by one place each day.
func (c *Catalog) Order(m Mode, day time.Time) []*Scanner {
	var core, pool []*Scanner
	for _, s := range c.For(m) {
		if s.Rotate {
			pool = append(pool, s)
		} else {
			core = append(core, s)
		}
	}
	// the pool turns by one place a day: each scanner leads the line once every len(pool) days
	if n := len(pool); n > 1 {
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].Name < pool[j].Name })
		k := int(day.UTC().Unix()/86400) % n
		pool = append(pool[k:], pool[:k]...)
	}
	return append(core, pool...)
}

// Jobs lists what a check will run, in order, and how long it should take.
func (c *Catalog) Jobs(p Plan) ([]Job, time.Duration) {
	var jobs []Job
	var est time.Duration
	day := p.Day
	if day.IsZero() {
		day = time.Now()
	}
	only := map[string]bool{}
	for _, n := range p.Only {
		only[n] = true
	}
	for _, s := range c.Order(p.Mode, day) {
		if len(only) > 0 && !only[s.Name] {
			continue
		}
		switch s.Target {
		case Repo:
			for _, d := range p.Src {
				jobs = append(jobs, Job{Scanner: s, Target: d, Name: d})
				est += p.timings.Expect(s)
			}
		case Web:
			for _, a := range p.Apps {
				jobs = append(jobs, Job{Scanner: s, Target: a.URL, Name: a.Name})
				est += p.timings.Expect(s)
			}
		default:
			for i, in := range p.Inputs {
				if in.Target != s.Target {
					continue
				}
				t := in.Path
				if t == "" {
					t = in.URL
				}
				jobs = append(jobs, Job{Scanner: s, Target: t, Name: in.Name, input: i + 1})
				est += p.timings.Expect(s)
			}
		}
	}
	if cp := p.Mode.Cap(); est > cp {
		est = cp
	}
	return jobs, est
}

// Estimate says how long a check with this plan should take (never more than its mode allows).
func (c *Catalog) Estimate(p Plan) time.Duration {
	_, e := c.Jobs(p)
	return e
}

func randName() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "sn-scan-" + hex.EncodeToString(b)
}

// Execute runs every scanner of the plan's mode, one after another, inside the mode's time budget. A scanner whose
// estimate no longer fits is skipped and said so; a scanner that fails is said so and the next one still runs.
func (c *Catalog) Execute(ctx context.Context, p Plan) (*Result, error) {
	if len(p.Docker) == 0 {
		return nil, errors.New("no docker command")
	}
	for _, a := range p.Apps {
		u, err := url.Parse(a.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || p.Net == "" {
			return nil, fmt.Errorf("app %q: web scanners only run against an app in the mirror (http://alias:port)", a.Name)
		}
	}
	for _, in := range p.Inputs {
		if err := in.check(p.Net); err != nil {
			return nil, err
		}
	}
	if p.Log == nil {
		p.Log = io.Discard
	}
	p.Log = &syncWriter{w: p.Log} // runs at once (and a database fetch) write to it
	p.dbs = &dbs{}
	learned, err := LoadTimings(p.Cache)
	if err != nil {
		fmt.Fprintf(p.Log, "%s: planning with the catalog's estimates; what earlier checks learned could not be read (%v) and is written again after this one\n", p.Mode, err)
	}
	p.timings = learned
	jobs, est := c.Jobs(p)
	workers := min(max(p.Parallel, 1), MaxParallel)
	if workers > 1 { // with N at once the whole check takes about 1/N as long
		est = est / time.Duration(workers)
	}
	res := &Result{Mode: p.Mode, Estimate: est}
	if len(p.Apps) > 0 {
		if p.Work == "" {
			return nil, errors.New("no work folder")
		}
		dir, err := os.MkdirTemp(p.Work, "targets-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		if p.targets, err = targetLists(dir, p.Apps); err != nil {
			return nil, err
		}
	}
	budget := p.Mode.Cap()
	start := time.Now()
	var proved *proofs // one record for the check: apps are proved at once, each hole once, within MaxProofs
	if p.Prover != nil {
		proved = newProofs(p.Prover.Prove, MaxProofs)
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var mu sync.Mutex // keeps log lines whole
	one := func(j Job, round int) (r Run, fs []rules.Finding) {
		left := budget - time.Since(start)
		r = Run{Scanner: j.Scanner.Name, Mode: j.Scanner.Mode, Target: j.Name, Crawl: j.Scanner.Crawler(), Round: round}
		if need := p.timings.Expect(j.Scanner); need > left || ctx.Err() != nil {
			r.Status, r.Note = "skipped", fmt.Sprintf("no time left in the %s budget (%s left, needs about %s)",
				p.Mode, max(left, 0).Round(time.Second), need.Round(time.Second))
			if j.Scanner.Rotate {
				r.Note += "; it is in the daily pool, which turns by one place a day, so it runs first on a coming day"
			}
			return r, nil
		}
		if j.Scanner.Agent() {
			if _, err := j.Scanner.pickModel(); err != nil {
				r.Status, r.Note = "skipped", err.Error()
				return r, nil
			}
		}
		if j.Scanner.Target == Repo && len(j.Scanner.Files) > 0 && !hasFiles(j.Target, j.Scanner.Files) {
			r.Status, r.Note = "skipped", "nothing of its kind here ("+strings.Join(j.Scanner.Files, ", ")+")"
			return r, nil
		}
		limit := min(j.Scanner.timeout, left)
		mu.Lock()
		fmt.Fprintf(p.Log, "%s: %s on %s (round %d, up to %s)\n", p.Mode, j.Scanner.Name, j.Name, round, limit.Round(time.Second))
		mu.Unlock()
		t0 := time.Now()
		if j.Scanner.Crawler() {
			raw, err := c.runRaw(ctx, p, j, limit, nil, nil)
			r.Took = time.Since(t0)
			if err != nil {
				r.Status, r.Note = "failed", err.Error()+"; the scanners after it attack what is already mapped"
				return r, nil
			}
			t := p.targets[j.Target]
			n, err := t.add(crawlRequests(raw, t.base))
			if err != nil {
				r.Status, r.Note = "failed", err.Error()
				return r, nil
			}
			r.Status, r.Mapped = "done", n
			return r, nil
		}
		var egressNote, dbNote string
		leads, err := c.runOne(ctx, p, j, limit, &egressNote, &dbNote)
		r.Took = time.Since(t0)
		r.Egress = egressNote
		r.Note = dbNote
		if err != nil {
			r.Status, r.Note = "failed", err.Error()
			return r, nil
		}
		r.Status, r.Leads = "done", len(leads)
		if j.Scanner.Target == Web && proved != nil { // other apps' proofs go on at the same time
			r.Proven = proved.proveAll(ctx, j.Target, j.Name, leads)
		}
		fs = j.Scanner.Findings(leads, j.Name)
		if j.Scanner.Target == Web { // name the company's app, not its address inside the mirror
			short := strings.TrimSuffix(strings.TrimSuffix(j.Target, ":80"), ":443") // scanners drop default ports
			for k := range fs {
				res := strings.Replace(fs[k].Resource, j.Target, j.Name+" (mirror) ", 1)
				if res == fs[k].Resource {
					res = strings.Replace(res, short, j.Name+" (mirror) ", 1)
				}
				fs[k].Resource = clean(res, 580)
			}
		}
		return r, fs
	}
	// phase runs jobs with the workers, which take them in order: with one worker, one after another; with more,
	// that many at a time. Runs and findings come back in job order, whatever finished first.
	phase := func(js []Job, round int) {
		runs := make([]Run, len(js))
		found := make([][]rules.Finding, len(js))
		next := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					runs[i], found[i] = one(js[i], round)
				}
			}()
		}
		for _, i := range startOrder(js, p.timings, workers) {
			next <- i
		}
		close(next)
		wg.Wait()
		res.Runs = append(res.Runs, runs...)
		for _, fs := range found {
			res.Findings = append(res.Findings, fs...)
		}
	}
	// Round 1: the crawlers map every app, then every scanner runs, the web ones reading the whole map. While time
	// is left the check goes on by itself: each next round crawls again from the addresses the last round found,
	// and the scanners that read the map attack only what is new, until a round finds nothing new.
	var crawlers, others, readers []Job
	for _, j := range jobs {
		switch {
		case j.Scanner.Crawler():
			crawlers = append(crawlers, j)
		default:
			others = append(others, j)
			if j.Scanner.ReadsMap() {
				readers = append(readers, j)
			}
		}
	}
	phase(crawlers, 1)
	phase(others, 1)
	for round := 2; round <= MaxRounds && len(crawlers) > 0 && ctx.Err() == nil; round++ {
		grew := false
		for _, t := range p.targets {
			ok, err := t.nextRound(round)
			if err != nil {
				return nil, err
			}
			grew = grew || ok
		}
		if !grew {
			break
		}
		var crawl []Job
		for _, j := range crawlers {
			if p.targets[j.Target].hasSeeds() {
				crawl = append(crawl, j)
			}
		}
		phase(crawl, round)
		var attack []Job
		for _, j := range readers {
			if p.targets[j.Target].added > 0 {
				attack = append(attack, j)
			}
		}
		if len(attack) == 0 {
			break
		}
		phase(attack, round)
	}
	res.Findings = correlate(dedupe(res.Findings)) // one finding per bug, naming every scanner that saw it
	res.Took = time.Since(start)
	learned.learn(c, res.Runs)
	if err := learned.save(p.Cache); err != nil {
		fmt.Fprintf(p.Log, "%s: could not keep how long the scanners took (%v); the next check plans with what it had\n", p.Mode, err)
	}
	if proved != nil {
		res.Holes = proved.holes()
		if n := proved.over.Load(); n > 0 {
			fmt.Fprintf(p.Log, "%s: the proof budget (%d) was used up, riskiest first; %d more leads stay leads\n", p.Mode, MaxProofs, n)
		}
	}
	// heal: a virtual patch in front of each app's mirror copy, judged by the same attack and the app's own requests
	if p.HealDir != "" && p.Prover != nil && len(res.Holes) > 0 {
		t0 := time.Now()
		hctx, hcancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
		res.Heals = p.heal(hctx, res.Holes)
		hcancel()
		res.HealTook = time.Since(t0)
	}
	return res, nil
}

// MaxRounds caps the rounds of one check (crawl again from what was found, attack only what is new).
const MaxRounds = 8

// dedupe keeps one finding per lead and place when a deeper scanner reports what a quicker one already did (the
// same template or plugin): the deeper scanner's, which ran later and saw more, replaces the earlier one.
func dedupe(in []rules.Finding) []rules.Finding {
	idx := map[string]int{}
	var out []rules.Finding
	for _, f := range in {
		what := f.Title
		if _, rest, ok := strings.Cut(f.Title, ": "); ok {
			what = rest
		}
		where, _, _ := strings.Cut(f.Resource, " (+")
		k := what + "\x00" + where
		if i, ok := idx[k]; ok {
			out[i] = f
			continue
		}
		idx[k] = len(out)
		out = append(out, f)
	}
	return out
}

func (c *Catalog) runOne(ctx context.Context, p Plan, j Job, limit time.Duration, egressNote, dbNote *string) ([]Lead, error) {
	raw, err := c.runRaw(ctx, p, j, limit, egressNote, dbNote)
	if err != nil || raw == nil {
		return nil, err
	}
	if j.Scanner.Format == JSON {
		return parseFields(j.Scanner.Fields, raw)
	}
	return Parse(j.Scanner.Format, raw)
}

// runRaw runs one scanner and returns what it wrote; nil with no error means it ran cleanly and found nothing.
func (c *Catalog) runRaw(ctx context.Context, p Plan, j Job, limit time.Duration, egressNote, dbNote *string) ([]byte, error) {
	s := j.Scanner
	image, err := p.imageOf(ctx, s)
	if err != nil {
		return nil, err
	}
	out, err := os.MkdirTemp(p.Work, s.Name+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)
	if err := os.Chmod(out, 0o777); err != nil { // scanners run as their image's own user
		return nil, err
	}
	name := randName()
	args := []string{"run", "--rm", "--name", name, "--label", "securenetes.io/scan=1",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", strconv.Itoa(ScannerMemory),
		"-v", out + ":" + s.OutMount + ":rw"}
	repl := map[string]string{"{out}": s.OutMount}
	switch s.Target {
	case Repo:
		abs, err := filepath.Abs(j.Target)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", abs+":/src:ro")
		repl["{src}"] = "/src"
		if s.Network == "none" {
			args = append(args, "--network", "none")
		} else {
			args = append(args, proxyArgs(p.HostNet)...)
		}
		if s.DB != nil {
			if p.dbs == nil {
				p.dbs = &dbs{}
			}
			kept, note, err := p.dbs.get(ctx, &p, s, image)
			if err != nil {
				return nil, err
			}
			own, err := os.MkdirTemp(p.Work, s.Name+"-db-")
			if err != nil {
				return nil, err
			}
			defer os.RemoveAll(own)
			if err := copyDB(kept, own); err != nil {
				return nil, fmt.Errorf("copying its database: %w", err)
			}
			args = append(args, "-v", own+":"+s.DB.Mount+":rw")
			for _, e := range append(append([]string{}, s.DB.Env...), s.DB.ScanEnv...) {
				args = append(args, "-e", strings.ReplaceAll(e, "{db}", s.DB.Mount))
			}
			repl["{db}"] = s.DB.Mount
			if dbNote != nil {
				*dbNote = note
			}
		}
	case Web:
		args = append(args, "--network", p.Net)
		repl["{url}"] = j.Target
		if u, err := url.Parse(j.Target); err == nil {
			repl["{host}"] = u.Hostname()
		}
		if t := p.targets[j.Target]; t != nil {
			t.mu.Lock()
			if s.Crawler() {
				if t.seeds != "" {
					args = append(args, "-v", t.seeds+":"+SeedsMount+":ro")
					repl["{seeds}"] = SeedsMount
				}
			} else {
				args = append(args, "-v", t.urls+":"+TargetsMount+":ro", "-v", t.requests+":"+RequestsMount+":ro")
				repl["{targets}"], repl["{requests}"] = TargetsMount, RequestsMount
			}
			t.mu.Unlock()
		}
	default:
		if j.input == 0 || j.input > len(p.Inputs) {
			return nil, fmt.Errorf("a %s scanner ran without its input", s.Target)
		}
		in := p.Inputs[j.input-1]
		how := targets[s.Target]
		if how.endpoint {
			args = append(args, "--network", p.Net)
			repl["{url}"] = in.URL
			repl["{host}"] = hostOf(in.URL)
			break
		}
		abs, err := filepath.Abs(in.Path)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", abs+":"+InputMount+":ro")
		repl["{in}"] = InputMount
		allow := append(append([]string{}, s.Egress...), in.Allow...)
		if len(allow) == 0 {
			args = append(args, "--network", "none")
			break
		}
		// A provider (or a cluster's API server): the scanner sits on a network of its own with no way out, and
		// the egress proxy on it reaches exactly the allowed host:port pairs.
		netArgs, stop, report, err := p.providerEgress(ctx, out, allow)
		if err != nil {
			return nil, err
		}
		defer func() {
			if egressNote != nil {
				*egressNote = report()
			}
			stop()
		}()
		args = append(args, netArgs...)
	}
	if s.Asset != nil {
		dir, err := fetchAsset(ctx, p.Cache, s.Asset)
		if err != nil {
			return nil, err
		}
		args = append(args, "-v", dir+":"+s.Asset.Mount+":ro")
		repl["{assets}"] = s.Asset.Mount
	}
	var modelArgs, agentEnv []string
	if s.Agent() {
		m, err := s.pickModel()
		if err != nil {
			return nil, err
		}
		e, err := p.startEgress(ctx, out, m.Egress)
		if err != nil {
			return nil, err
		}
		defer func() {
			if egressNote != nil {
				*egressNote = e.report()
			}
			e.stop()
		}()
		var dockerArgs []string
		if dockerArgs, agentEnv, err = agentArgs(m, "http://"+e.alias+":3128", p.Apps, out); err != nil {
			return nil, err
		}
		args = append(args, dockerArgs...)
		modelArgs = m.Args
	}
	args = append(args, image)
	for _, a := range s.Args {
		if a == "{model}" {
			args = append(args, modelArgs...)
			continue
		}
		for k, v := range repl {
			a = strings.ReplaceAll(a, k, v)
		}
		args = append(args, a)
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(rctx, p.Docker[0], append(p.Docker[1:], args...)...)
	if len(agentEnv) > 0 { // the model's key reaches docker through its environment, never its command line
		cmd.Env = append(os.Environ(), agentEnv...)
	}
	tail := &lastBytes{max: 64 << 10} // what it said last, to explain a failure (both streams when it writes a file)
	printed := &capped{max: 64 << 20}
	cmd.Stdout, cmd.Stderr = tail, tail
	if s.Output == "-" {
		cmd.Stdout = printed
	}
	cmd.WaitDelay = 5 * time.Second // a killed CLI whose children still hold its output does not block the check
	runErr := cmd.Run()
	// a cancelled docker CLI leaves the container running: remove it whatever happened
	_ = exec.Command(p.Docker[0], append(p.Docker[1:], "rm", "-f", name)...).Run()
	if rctx.Err() != nil {
		return nil, fmt.Errorf("stopped after %s (its time limit)", limit.Round(time.Second))
	}
	var raw []byte
	if s.Output == "-" {
		if printed.over {
			return nil, fmt.Errorf("printed more than %d MB", printed.max>>20)
		}
		if raw = printed.buf.Bytes(); len(bytes.TrimSpace(raw)) == 0 {
			err = errors.New("printed nothing")
		}
	} else {
		raw, err = readOutput(out, s.Output)
		if err != nil && (s.Format == Sqlmap || s.Crawler()) && runErr == nil {
			return nil, nil // sqlmap writes only for a target it could inject, a crawler only what it found: none means none
		}
	}
	if err != nil && s.Output == "-" && !printed.over && runErr == nil && s.Format == JSON && s.Fields.Records == "" {
		// a JSON-lines tool prints nothing when it finds nothing: only a clean exit is "none". Some exit 0 after a
		// fatal error (projectdiscovery tools print FTL): that is a failure, never "nothing found"
		if bytes.Contains(tail.Bytes(), []byte("FTL")) {
			return nil, fmt.Errorf("printed nothing and stopped with an error: %s", clean(why(tail.String(), 300), 320))
		}
		return nil, nil
	}
	if err != nil {
		msg := why(tail.String(), 300)
		if runErr != nil {
			return nil, fmt.Errorf("%v: %s", runErr, clean(msg, 320))
		}
		return nil, fmt.Errorf("no output (%v): %s", err, clean(msg, 320))
	}
	if (s.Format == Nuclei || s.Crawler()) && len(bytes.TrimSpace(raw)) == 0 {
		// nuclei and katana write nothing when they find nothing, and also when they die: only a clean exit is "none"
		if runErr != nil || bytes.Contains(tail.Bytes(), []byte("FTL")) {
			return nil, fmt.Errorf("%v: %s", runErr, clean(why(tail.String(), 300), 320))
		}
		return nil, nil
	}
	if len(bytes.TrimSpace(raw)) == 0 && s.Output != "-" {
		// an empty report is never "nothing found": the scanner stopped before writing it, and says why
		return nil, fmt.Errorf("wrote an empty report: %s", clean(why(tail.String(), 300), 320))
	}
	return raw, nil
}

// hasFiles reports whether a folder holds a file whose name matches one of the patterns (vendored and VCS folders
// are not searched; the walk stops after 200,000 entries).
func hasFiles(root string, patterns []string) bool {
	found, seen := false, 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		seen++
		if err != nil || found || seen > 200000 {
			return filepath.SkipAll
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".securenetes":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for _, p := range patterns {
			name := d.Name()
			if strings.Contains(p, "/") { // a pattern with a folder matches the path from the top of the files
				name = filepath.ToSlash(rel)
			}
			if ok, _ := filepath.Match(p, name); ok {
				found = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}

// why is what a scanner said last, led by the line that says why it died when it crashed (a Go "fatal error:" or
// "panic:", or an "FTL" log line), which a crash buries under its register and goroutine dump.
func why(out string, n int) string {
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "fatal error:") || strings.HasPrefix(t, "panic:") || strings.Contains(t, "[FTL]") ||
			strings.HasPrefix(t, "runtime: ") {
			return lastRunes(t, n/2) + " ... " + lastRunes(out, n/2)
		}
	}
	return lastRunes(out, n)
}

func lastRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[len(r)-n:])
	}
	return s
}

// readOutput reads the scanner's report; a * in its name (e.g. */log for one folder per target) joins every match.
// The whole read stops past MaxParseBytes, so a runaway report never lands in memory whole (Parse refuses it anyway).
func readOutput(dir, name string) ([]byte, error) {
	if !strings.Contains(name, "*") {
		return readReport(filepath.Join(dir, name), MaxParseBytes)
	}
	m, err := filepath.Glob(filepath.Join(dir, name))
	if err != nil || len(m) == 0 {
		return nil, fmt.Errorf("no file matches %s", name)
	}
	sort.Strings(m)
	var all []byte
	for _, f := range m {
		b, err := readReport(f, MaxParseBytes-len(all))
		if err != nil {
			return nil, err
		}
		all = append(append(all, b...), '\n')
	}
	return all, nil
}

// readReport reads one report file of at most max bytes; a bigger file is an error, not a cut report.
func readReport(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("scanner output %s too large (max %d bytes)", filepath.Base(path), MaxParseBytes)
	}
	return b, nil
}

// lastBytes keeps the last max bytes written to it.
type lastBytes struct {
	buf []byte
	max int
}

func (l *lastBytes) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	if over := len(l.buf) - l.max; over > 0 {
		l.buf = append(l.buf[:0], l.buf[over:]...)
	}
	return len(p), nil
}

func (l *lastBytes) Bytes() []byte  { return l.buf }
func (l *lastBytes) String() string { return string(l.buf) }

// capped keeps what a scanner prints, up to max bytes.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

// proxyArgs passes the machine's proxy and extra CA to a scanner that fetches its database, so it works behind a
// company proxy. With hostNet the scanner shares the host's network (needed when the proxy listens on 127.0.0.1).
func proxyArgs(hostNet bool) []string {
	var a []string
	if hostNet {
		a = append(a, "--network", "host")
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			a = append(a, "-e", k+"="+v)
		}
	}
	if ca := os.Getenv("SSL_CERT_FILE"); ca != "" {
		if abs, err := filepath.Abs(ca); err == nil {
			if _, err := os.Stat(abs); err == nil {
				a = append(a, "-v", abs+":/etc/securenetes-ca.crt:ro", "-e", "SSL_CERT_FILE=/etc/securenetes-ca.crt",
					"-e", "REQUESTS_CA_BUNDLE=/etc/securenetes-ca.crt")
			}
		}
	}
	return a
}

// fetchAsset clones a pinned tag once into the cache (shallow, no hooks, no prompts) and reuses it.
func fetchAsset(ctx context.Context, cache string, a *Asset) (string, error) {
	if cache == "" {
		return "", errors.New("no cache folder for scanner assets")
	}
	key := strings.NewReplacer("https://", "", "/", "_", ":", "_").Replace(a.Git) + "@" + strings.ReplaceAll(a.Ref, "/", "_")
	dir := filepath.Join(cache, key)
	if st, err := os.Stat(filepath.Join(dir, ".sn-complete")); err == nil && !st.IsDir() {
		return dir, nil
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(cache, ".fetch-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", "-c", "core.hooksPath=/dev/null", "clone", "--quiet", "--depth", "1",
		"--branch", a.Ref, "--", a.Git, filepath.Join(tmp, "repo"))
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("could not fetch %s at %s: %s", a.Git, a.Ref, clean(errb.String(), 200))
	}
	_ = os.RemoveAll(filepath.Join(tmp, "repo", ".git"))
	if err := os.WriteFile(filepath.Join(tmp, "repo", ".sn-complete"), []byte(a.Ref+"\n"), 0o644); err != nil {
		return "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(filepath.Join(tmp, "repo"), dir); err != nil {
		return "", err
	}
	return dir, nil
}

// ScannerMemory is the memory each scanner container may use.
const ScannerMemory = 3 << 30

// FitParallel is how many scanners this Docker host can run at once without starving them: its memory, less 1 GiB
// for the mirror's apps and the heal, over ScannerMemory each; at least 1, at most want. mem is 0 when Docker did
// not say (then want stands).
func FitParallel(docker []string, want int) (fit int, mem int64) {
	if want <= 1 || len(docker) == 0 {
		return want, 0
	}
	out, err := exec.Command(docker[0], append(docker[1:], "info", "--format", "{{.MemTotal}}")...).Output()
	if err != nil {
		return want, 0
	}
	mem, err = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || mem <= 0 {
		return want, 0
	}
	fit = int((mem - 1<<30) / ScannerMemory)
	return min(max(fit, 1), want), mem
}

// MaxParallel is the most scanners one check runs at once.
const MaxParallel = 16

// AutoParallel is how many scanners run at once when the check chooses (the default): as many as this Docker
// host's memory holds by FitParallel's rule, no more than its CPUs and at most MaxParallel. A host whose Docker does
// not say its memory and CPUs (in 20 seconds) runs one at a time: an unknown machine is never loaded blind. mem and
// cpus are what Docker said (0 when it did not).
func AutoParallel(docker []string) (n int, mem int64, cpus int) {
	if len(docker) == 0 {
		return 1, 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, docker[0], append(docker[1:], "info", "--format", "{{.MemTotal}} {{.NCPU}}")...).Output()
	if err != nil {
		return 1, 0, 0
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return 1, 0, 0
	}
	m, err1 := strconv.ParseInt(f[0], 10, 64)
	c, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || m <= 0 || c <= 0 {
		return 1, 0, 0
	}
	n = int((m - 1<<30) / ScannerMemory)
	return min(max(n, 1), c, MaxParallel), m, c
}
