package main

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/dash"
	"github.com/mzpworkspace/securenetes/internal/scanners"
)

func TestCatalogueListsEveryAdapterSortedAndStable(t *testing.T) {
	var a, b, errb bytes.Buffer
	if code := run([]string{"catalogue", "--json"}, &a, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if code := run([]string{"catalogue", "--json"}, &b, &errb); code != 0 || a.String() != b.String() {
		t.Fatalf("catalogue output is not stable (exit %d)", code)
	}
	var doc struct {
		Count    int              `json:"count"`
		Adapters []scanners.Entry `json:"adapters"`
	}
	if err := json.Unmarshal(a.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	cat, err := scanners.Load()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Count != len(cat.Scanners) || len(doc.Adapters) != doc.Count {
		t.Fatalf("count %d, adapters %d, catalogue %d", doc.Count, len(doc.Adapters), len(cat.Scanners))
	}
	if !sort.SliceIsSorted(doc.Adapters, func(i, j int) bool {
		x, y := doc.Adapters[i], doc.Adapters[j]
		return x.Domain < y.Domain || (x.Domain == y.Domain && x.Name < y.Name)
	}) {
		t.Fatal("adapters are not sorted by domain, then name")
	}
	for _, e := range doc.Adapters {
		if e.Version == "" || e.Licence == "" || e.Reaches == "" || e.Recall == "" || !strings.HasPrefix(e.URL, "https://") {
			t.Errorf("incomplete entry %+v", e)
		}
		if e.Domain != "crawl" && e.Outcome == "" {
			t.Errorf("%s has no outcome", e.Name)
		}
	}
	var txt bytes.Buffer
	if code := run([]string{"catalogue"}, &txt, &errb); code != 0 || !strings.HasPrefix(txt.String(), "SOLUTION: ") {
		t.Fatalf("text output: exit %d %q", code, txt.String()[:min(80, txt.Len())])
	}
	var help bytes.Buffer
	run([]string{"help"}, &help, &help)
	if !strings.Contains(help.String(), "catalogue [--json]") {
		t.Fatal("usage does not list catalogue")
	}
}

// Every domain a scanner may file findings under must be one the dashboard takes, or its reports are refused.
func TestScannerDomainsAreDashboardDomains(t *testing.T) {
	for d := range scanners.Domains {
		if !dash.KnownDomain(d) {
			t.Errorf("scanner domain %q is not taken by the dashboard (internal/dash)", d)
		}
	}
}
