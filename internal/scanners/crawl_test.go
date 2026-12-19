package scanners

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func crawler() *Scanner {
	return &Scanner{Name: "crawl", Mode: "deep", Target: Web, Image: "a/b:1@sha256:" + strings.Repeat("a", 64),
		Args: []string{"crawl", "-list", "{seeds}"}, Output: "c.jsonl", Format: URLs, Estimate: "1m", Timeout: "2m",
		Licence: "MIT", URL: "https://x"}
}

func reader() *Scanner {
	return &Scanner{Name: "reader", Mode: "deep", Target: Web, Image: "a/b:1@sha256:" + strings.Repeat("a", 64),
		Args: []string{"reader", "-l", "{requests}", "-u", "{targets}"}, Output: "r.jsonl", Format: Nuclei,
		Estimate: "1m", Timeout: "2m", Rule: "SCN930", Domain: "web", Techniques: []string{"T1190"}, Solution: "fix",
		Licence: "MIT", URL: "https://x", Outcome: OutcomeHeal}
}

func TestCatalogCrawlerEntries(t *testing.T) {
	if _, err := build([]*Scanner{crawler(), reader()}); err != nil {
		t.Fatal(err)
	}
	if !crawler().Crawler() || !reader().ReadsMap() || good().ReadsMap() {
		t.Fatal("crawler / map reader not told apart")
	}
	for name, mut := range map[string]func(*Scanner){
		"crawler with a rule":       func(s *Scanner) { s.Rule = "SCN931" },
		"crawler with a technique":  func(s *Scanner) { s.Techniques = []string{"T1190"} },
		"crawler reads the map":     func(s *Scanner) { s.Args = []string{"{requests}"} },
		"crawler on the repo":       func(s *Scanner) { s.Target = Repo; s.Network = "none"; s.Args = []string{"{src}"} },
		"crawler without a licence": func(s *Scanner) { s.Licence = "" },
		"crawler with files":        func(s *Scanner) { s.Files = []string{"*.go"} },
	} {
		s := crawler()
		mut(s)
		if _, err := build([]*Scanner{s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := reader()
	r.Args = []string{"{seeds}"}
	if _, err := build([]*Scanner{r}); err == nil {
		t.Error("a scanner that is not a crawler got {seeds}")
	}
}

// A crawler's output reaches the attacking scanners only for the app it crawled: same scheme, host and port, no
// static files, and a POST only with a raw request whose Host is the app.
func TestCrawlRequestsKeepsOnlyTheApp(t *testing.T) {
	base, _ := url.Parse("http://app-1:80")
	raw := strings.Join([]string{
		"http://app-1:80/a?x=1#top",
		"http://app-1/b",                // default port: the same app
		"http://evil.example/steal?x=1", // off the app
		"https://app-1:80/a",            // another scheme
		"http://app-1:8080/a",           // another port
		"http://user:pw@app-1:80/a",     // user info
		"http://app-1:80/logo.png",      // static
		`{"request":{"method":"GET","endpoint":"http://app-1:80/c?y=2","raw":"GET /c?y=2 HTTP/1.1\r\nHost: app-1:80\r\n\r\n"}}`,
		`{"request":{"method":"POST","endpoint":"http://app-1:80/note","raw":"POST /note HTTP/1.1\r\nHost: app-1:80\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nmsg=a"}}`,
		`{"request":{"method":"POST","endpoint":"http://app-1:80/login","raw":"POST /login HTTP/1.1\r\nHost: evil.example\r\n\r\nuser=a"}}`,
		`{"request":{"method":"POST","endpoint":"http://app-1:80/nobody"}}`,
		`{"request":{"method":"DELETE","endpoint":"http://app-1:80/a","raw":"DELETE /a HTTP/1.1\r\nHost: app-1\r\n\r\n"}}`,
		`{"request":{"method":"GET","endpoint":"http://app-1:80/d","raw":"GET /d HTTP/1.1\r\nHost: evil.example\r\n\r\n"}}`,
		`not json {`,
	}, "\n")
	got := crawlRequests([]byte(raw), base)
	var seen []string
	for _, r := range got {
		seen = append(seen, r.Method+" "+r.Endpoint)
		if !rawFits(r.Raw, r.Method, base) {
			t.Errorf("%s %s: raw request does not fit: %q", r.Method, r.Endpoint, r.Raw)
		}
	}
	want := []string{"GET http://app-1:80/a?x=1", "GET http://app-1/b", "GET http://app-1:80/c?y=2",
		"POST http://app-1:80/note", "GET http://app-1:80/d"}
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("kept:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
	// the GET whose raw request named another host is rebuilt as a plain GET of the app, never sent elsewhere
	if !strings.Contains(got[4].Raw, "Host: app-1:80") {
		t.Fatalf("rebuilt request: %q", got[4].Raw)
	}
}

// fakeWebDocker is a crawler that finds a little more each round (from where it is told to start) and a scanner
// that keeps a copy of the map it was given, so the rounds are tested without Docker.
func fakeWebDocker(t *testing.T, dir string) []string {
	t.Helper()
	script := filepath.Join(dir, "docker")
	body := `#!/bin/sh
[ "$1" = rm ] && exit 0
out=""; seeds=""; reqs=""; prev=""
for a in "$@"; do
  case "$prev" in -v) case "$a" in
    *:/out:rw) out="${a%%:/out:rw}";;
    *:/sn/seeds.txt:ro) seeds="${a%%:/sn/seeds.txt:ro}";;
    *:/sn/requests.jsonl:ro) reqs="${a%%:/sn/requests.jsonl:ro}";;
  esac;; esac
  prev="$a"
done
case "$*" in
  *crawl*)
    cp "$seeds" "` + dir + `/seeds-$(ls ` + dir + ` | grep -c '^seeds-')"
    : > "$out/c.jsonl"
    grep -qx 'http://app-1:80' "$seeds" && printf 'http://app-1:80/a?x=1\nhttp://app-1:80/b\nhttp://off.example/z\n' >> "$out/c.jsonl"
    grep -qx 'http://app-1:80/b' "$seeds" && printf 'http://app-1:80/c?y=2\nhttp://app-1:80/a?x=1\n' >> "$out/c.jsonl"
    grep -qx 'http://app-1:80/c?y=2' "$seeds" && printf 'http://app-1:80/b\n' >> "$out/c.jsonl"
    ;;
  *reader*)
    cp "$reqs" "` + dir + `/requests-$(ls ` + dir + ` | grep -c '^requests-')"
    : > "$out/r.jsonl";;
esac
exit 0
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{script}
}

// Round 1 crawls from the app and attacks the whole map; each next round crawls on from what the last one found
// and attacks only what is new; the check stops by itself when a round finds nothing new.
func TestExecuteCrawlsInRoundsUntilNothingNew(t *testing.T) {
	dir := t.TempDir()
	c, err := build([]*Scanner{reader(), crawler()})
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Mode: Deep, Docker: fakeWebDocker(t, dir), Work: t.TempDir(), Cache: t.TempDir(), Net: "sn-mirror",
		Apps: []App{{Name: "shop", URL: "http://app-1:80"}}}
	res, err := c.Execute(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var runs []string
	for _, r := range res.Runs {
		runs = append(runs, r.Scanner+" "+r.Status)
		if r.Crawl != (r.Scanner == "crawl") || r.Round == 0 {
			t.Fatalf("run: %+v", r)
		}
	}
	// the crawler runs first even though the catalog lists it second; round 3's crawl finds nothing new, so no
	// scanner runs again and no round 4 starts
	if got := strings.Join(runs, ", "); got != "crawl done, reader done, crawl done, reader done, crawl done" {
		t.Fatalf("runs: %s", got)
	}
	if res.Runs[0].Mapped != 2 || res.Runs[2].Mapped != 1 || res.Runs[4].Mapped != 0 || res.Runs[3].Round != 2 {
		t.Fatalf("mapped: %+v", res.Runs)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := read("seeds-0"); s != "http://app-1:80\n" {
		t.Fatalf("round 1 seeds: %q", s)
	}
	if s := read("seeds-1"); s != "http://app-1:80/a?x=1\nhttp://app-1:80/b\n" {
		t.Fatalf("round 2 seeds: %q", s)
	}
	r1, r2 := read("requests-0"), read("requests-1")
	if strings.Count(r1, "\n") != 3 || !strings.Contains(r1, `"endpoint":"http://app-1:80"`) ||
		!strings.Contains(r1, "/a?x=1") || !strings.Contains(r1, "/b") || strings.Contains(r1, "off.example") {
		t.Fatalf("round 1 map:\n%s", r1)
	}
	if strings.Count(r2, "\n") != 1 || !strings.Contains(r2, "/c?y=2") {
		t.Fatalf("round 2 attacks only what is new:\n%s", r2)
	}
}

func TestReplayRequests(t *testing.T) {
	g := with("http://app-1:80", "GET", "/search", "q", "<x>")
	if g.Method != "GET" || g.URL != "http://app-1:80/search?q=%3Cx%3E" || g.Body != "" || g.String() != g.URL {
		t.Fatalf("GET: %+v", g)
	}
	p := with("http://app-1:80/?old=1", "POST", "/login", "user", "a'b")
	if p.Method != "POST" || p.URL != "http://app-1:80/login" || p.Body != "user=a%27b" ||
		p.String() != "POST http://app-1:80/login with user=a%27b" {
		t.Fatalf("POST: %+v", p)
	}
	for m, want := range map[string]string{"": "GET", "get": "GET", "POST": "POST", "PUT": "", "DELETE": ""} {
		if got := replayMethod(m); got != want {
			t.Errorf("replayMethod(%q) = %q", m, got)
		}
	}
	// a lead the mirror cannot replay stays a lead, and nothing is sent for it
	pr := &Prover{Docker: []string{"/nonexistent"}, Net: "x"}
	if ev := pr.Prove(context.Background(), "http://app-1:80", Lead{Kind: "xss", Method: "PUT", Path: "/a", Param: "q"}); ev != "" {
		t.Fatalf("PUT proved: %q", ev)
	}
	if ev := pr.Prove(context.Background(), "http://app-1:80", Lead{Kind: "xss", Method: "POST", Param: "q"}); ev != "" {
		t.Fatalf("POST without a page proved: %q", ev)
	}
}

func TestNucleiDASTNamesTheFieldItAttacked(t *testing.T) {
	raw := `{"template-id":"reflected-xss","info":{"name":"Reflected XSS","severity":"medium","tags":["xss","dast"]},"url":"http://app-1:80/note","path":"/note","matched-at":"http://app-1:80/note","is_fuzzing_result":true,"fuzzing_method":"POST","fuzzing_parameter":"msg","fuzzing_position":"body"}
{"template-id":"lfi-keyed","info":{"name":"LFI","severity":"high","tags":["dast","lfi"]},"url":"http://app-1:80/file?name=a.txt","path":"/file","matched-at":"http://app-1:80/file?name=../../etc/passwd","is_fuzzing_result":true,"fuzzing_method":"GET","fuzzing_parameter":"name","fuzzing_position":"query"}
{"template-id":"header-xss","info":{"name":"Header XSS","severity":"medium","tags":["xss","dast"]},"url":"http://app-1:80/","path":"/","matched-at":"http://app-1:80/","is_fuzzing_result":true,"fuzzing_method":"GET","fuzzing_parameter":"User-Agent","fuzzing_position":"header"}`
	leads, err := Parse(Nuclei, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Lead{}
	for _, l := range leads {
		byID[l.ID] = l
	}
	if l := byID["reflected-xss"]; l.Kind != "xss" || l.Method != "POST" || l.Path != "/note" || l.Param != "msg" ||
		l.Where != "POST http://app-1:80/note (msg)" {
		t.Fatalf("POST field: %+v", l)
	}
	if l := byID["lfi-keyed"]; l.Kind != "file" || l.Method != "GET" || l.Param != "name" ||
		l.Where != "GET http://app-1:80/file?name=a.txt (name)" {
		t.Fatalf("query field (named where it was crawled, not by the payload): %+v", l)
	}
	if l := byID["header-xss"]; l.Kind != "" || l.Param != "" { // a header is not replayed: it stays a lead
		t.Fatalf("header: %+v", l)
	}
}

// The virtual patch is one rule per page, field and kind; a field the app only ever showed numbers in may hold only
// a number; a page or field that cannot be written into a rule safely refuses the whole patch.
func TestVirtualPatchRules(t *testing.T) {
	holes := []Hole{
		{Lead: Lead{Kind: "sql", Path: "/item", Param: "id"}},
		{Lead: Lead{Kind: "xss", Path: "/item", Param: "id"}},
		{Lead: Lead{Kind: "sql", Path: "/item", Param: "id"}}, // two scanners, one hole
		{Lead: Lead{Kind: "redirect", Method: "GET", Path: "/go", Param: "to"}},
		{Lead: Lead{Kind: "exec", Method: "POST", Path: "/ping", Param: "host"}},
	}
	seen := fieldValues([]crawled{
		{Method: "GET", Endpoint: "http://app-1/item?id=1"},
		{Method: "GET", Endpoint: "http://app-1/item?id=22"},
		{Method: "GET", Endpoint: "http://app-1/go?to=/"},
		{Method: "POST", Endpoint: "http://app-1/ping", Raw: "POST /ping HTTP/1.1\r\nHost: app-1\r\n\r\nhost=app"},
	})
	if got := seen["/ping\x00host"]; len(got) != 1 || got[0] != "app" {
		t.Fatalf("form values: %v", seen)
	}
	rules, err := patchRules(holes, seen)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"@streq /item"`, `ARGS:id "@detectSQLi"`, `ARGS:id "@detectXSS"`, `ARGS:to "@rx ^\s*(?:`,
		`ARGS:host "@rx [;&|`, `msg:'Securenetes virtual patch: sql through id'`} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %s in:\n%s", want, rules)
		}
	}
	if n := strings.Count(rules, `ARGS:id "!@rx ^-?[0-9]{1,18}$"`); n != 1 {
		t.Errorf("numeric allow-list for id: %d times", n)
	}
	if strings.Contains(rules, `ARGS:to "!@rx`) || strings.Contains(rules, `ARGS:host "!@rx`) {
		t.Errorf("an allow-list for a field that showed text:\n%s", rules)
	}
	if strings.Count(rules, "@detectSQLi") != 1 || strings.Contains(rules, "\nSecRuleEngine") {
		t.Errorf("a hole twice, or the patch switches the engine:\n%s", rules)
	}
	for _, bad := range []Lead{{Kind: "xss", Path: `/a" "x`, Param: "q"}, {Kind: "xss", Path: "/a", Param: "q r"},
		{Kind: "xss", Path: "a", Param: "q"}, {Kind: "ssrf", Path: "/a", Param: "q"}} {
		if _, err := patchRules([]Hole{{Lead: bad}}, nil); err == nil {
			t.Errorf("%+v: written into a rule", bad)
		}
	}
	for raw, want := range map[string]string{"HTTP/1.1 403 Forbidden\r\nX: y\r\n\r\n": "403", "\r\nHTTP/2 200\r\n": "200", "": "", "garbage": ""} {
		if got := status(raw); got != want {
			t.Errorf("status(%q) = %q", raw, got)
		}
	}
}

func TestFitParallelToTheDockerHost(t *testing.T) {
	dir := t.TempDir()
	fake := func(out string) []string {
		p := filepath.Join(dir, "docker-"+strings.ReplaceAll(out, " ", ""))
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho '"+out+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return []string{p}
	}
	gib := int64(1 << 30)
	for _, c := range []struct {
		out       string
		want, fit int
	}{
		{fmt.Sprint(7 * gib), 4, 2},  // 7 GiB: 6 GiB for scanners, 3 each
		{fmt.Sprint(64 * gib), 8, 8}, // a big host runs every one asked for
		{fmt.Sprint(2 * gib), 4, 1},  // never below one
		{"not a number", 4, 4},       // Docker did not say: as asked
		{fmt.Sprint(7 * gib), 1, 1},  // one is one
	} {
		if got, _ := FitParallel(fake(c.out), c.want); got != c.fit {
			t.Errorf("%s, want %d: %d (expected %d)", c.out, c.want, got, c.fit)
		}
	}
	// auto: memory and CPUs both bound it; a host that says nothing clear runs one at a time
	for _, c := range []struct {
		out string
		n   int
	}{
		{fmt.Sprint(64*gib) + " 32", 16}, // 63 GiB holds 21, 32 CPUs: MaxParallel
		{fmt.Sprint(64*gib) + " 4", 4},   // memory for 21, only 4 CPUs
		{fmt.Sprint(7*gib) + " 8", 2},    // 8 CPUs, memory for 2
		{fmt.Sprint(2*gib) + " 8", 1},    // never below one
		{fmt.Sprint(64 * gib), 1},        // CPUs not said
		{"lots 8", 1},                    // memory not a number
		{fmt.Sprint(64*gib) + " 0", 1},   // no CPUs said
	} {
		if got, _, _ := AutoParallel(fake(c.out)); got != c.n {
			t.Errorf("auto on %q: %d (expected %d)", c.out, got, c.n)
		}
	}
	if got, mem, _ := AutoParallel(nil); got != 1 || mem != 0 {
		t.Errorf("auto with no docker: %d %d", got, mem)
	}
	if got := why("noise\nfatal error: runtime: cannot allocate memory\nrax 0x0\nrbx 0x1", 300); !strings.HasPrefix(got, "fatal error: runtime: cannot allocate memory ... ") {
		t.Errorf("crash reason not first: %q", got)
	}
}
