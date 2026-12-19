package agent

import (
	"context"
	"strings"
	"testing"
)

// The AI claim parser is the report_finding branch of run: model-supplied JSON becomes a Claim only when the
// reproduce command is present and inside the 4000-character cap, and the hunt's finding budget is not spent.
func FuzzClaimParser(f *testing.F) {
	f.Add([]byte(`{"title":"t","technique":"T1000","reproduce":"cat /root/.sn-canary","fix":"f"}`))
	f.Add([]byte(`{"reproduce":""}`))
	f.Add([]byte(`{"title":"t"}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		res := &Result{Claims: []Claim{}}
		finished := false
		_, isErr := run(context.Background(),
			Block{Type: "tool_use", Name: "report_finding", Input: input},
			&fakeBox{}, DefaultBudget(), res, &finished)
		if finished {
			t.Fatal("report_finding marked the hunt finished")
		}
		if isErr {
			if len(res.Claims) != 0 {
				t.Fatalf("rejected claim was recorded: %+v", res.Claims)
			}
			return
		}
		if len(res.Claims) != 1 {
			t.Fatalf("accepted claim count %d, want 1", len(res.Claims))
		}
		c := res.Claims[0]
		if strings.TrimSpace(c.Reproduce) == "" || len(c.Reproduce) > 4000 {
			t.Fatalf("accepted claim breaks the reproduce cap: %q", c.Reproduce)
		}
	})
}

// Every tool-input branch: nothing a model names may run a command over the 4000-character cap, and only an
// accepted finish may mark the hunt finished.
func FuzzToolInput(f *testing.F) {
	f.Add("run_command", []byte(`{"command":"id"}`))
	f.Add("browse", []byte(`{"url":"https://example.com"}`))
	f.Add("finish", []byte(`{}`))
	f.Add("nope", []byte(`{}`))
	f.Fuzz(func(t *testing.T, name string, input []byte) {
		res := &Result{Claims: []Claim{}}
		finished := false
		_, isErr := run(context.Background(),
			Block{Type: "tool_use", Name: name, Input: input},
			&fakeBox{}, DefaultBudget(), res, &finished)
		for _, cmd := range res.Ran {
			if len(cmd) > 4000 {
				t.Fatalf("ran a %d-character command over the 4000 cap", len(cmd))
			}
		}
		if name == "finish" && !isErr && !finished {
			t.Fatal("accepted finish did not mark the hunt finished")
		}
		if name != "finish" && finished {
			t.Fatalf("tool %q marked the hunt finished", name)
		}
	})
}
