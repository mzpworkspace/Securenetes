package main

import (
	"fmt"

	"github.com/mzpworkspace/securenetes/internal/scanners"
)

const catalogueUsage = "securenetes catalogue [--json]"

// cmdCatalogue lists every adapter Securenetes can run: domain, target, version, licence, where it may reach,
// what its findings end in, and its measured recall (or that it is not measured yet). The capability is shown, not
// claimed.
func cmdCatalogue(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"json"}, usage: catalogueUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	if len(o.pos) != 0 {
		return 0, usageErr(catalogueUsage)
	}
	cat, err := scanners.Load()
	if err != nil {
		return 0, err
	}
	entries := cat.Entries()
	if o.b["json"] {
		jsonOut(c.stdout, map[string]any{"adapters": entries, "count": len(entries)})
		return 0, nil
	}
	fmt.Fprintf(c.stdout, "SOLUTION: %d adapters run through one engine; every finding is proven on the mirror where it can be and ends in heal, jail or plan.\n\n", len(entries))
	domain := ""
	for _, e := range entries {
		if e.Domain != domain {
			domain = e.Domain
			fmt.Fprintf(c.stdout, "%s\n", domain)
		}
		out := e.Outcome
		if out == "" {
			out = "-"
		}
		fmt.Fprintf(c.stdout, "  %-20s %-9s %-7s %-22s outcome %-5s recall: %s\n      licence %s; reaches %s\n",
			e.Name, e.Target, e.Mode, e.Version, out, e.Recall, e.Licence, e.Reaches)
	}
	return 0, nil
}
