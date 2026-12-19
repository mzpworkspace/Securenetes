// Command securenetes is the Securenetes plugin: one Go binary, many packs. Switched on (`securenetes on PATH`)
// it analyzes the folder, selects the packs that fit, scans, heals a copy, tests the heal in the mirror, locks
// the closed holes and applies the heal. Every command leads with SOLUTION.
//
// Paid features are unlocked by a signed licence; without one you are on the Free plan.
// Exit codes: 0 ok, 1 a heal / the mirror failed, 2 --fail-on hit or bad usage, 3 a locked rule came back,
// 4 your plan does not include that.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mzpworkspace/securenetes/internal/aikey"
	"github.com/mzpworkspace/securenetes/internal/exploited"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/internal/rules"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

var version = "dev"

const usage = `SOLUTION: run ` + "`securenetes on <folder>`" + ` to switch everything on.

usage: securenetes [--license TOKEN|FILE] [--lock FILE] COMMAND ...

  on       PATH... [--apply]            analyze, select packs, scan, heal, defend, mirror, lock, apply
  normal   PATH... [--parallel auto|N]  the whole loop (on) with the 15-minute check: holes, proof on the mirror, heal, lock
  deep     PATH... [--parallel auto|N]  the same with the 1-hour check: crawl each app, fuzz every request, round after round
  ultra    PATH... [--parallel auto|N]  the same with the 6-hour check: every tool, the deepest crawl, until nothing new
  guard    on PATH... [--apply --context C --image I]   on guard: lock, the check on every change, live
           defence and the admission gate, switched on to fit this infra (guard status PATH: what is on)
  auto     PATH...                      which packs fit this infra, and what each finds
  scan     PATH... [--json --fail-on L --cve]   Kubernetes holes + attack paths (solution first)
  cicd     PATH... [--fix]              CI/CD pipeline holes (GitHub Actions, GitLab CI)
  deps     PATH... [--fix --offline]    vulnerable npm / composer / pip packages (OSV)
  kev      update|status|CVE...         which CVEs attackers use: CISA KEV + FIRST EPSS (exit 2: one is exploited)
  fix      PATH... [-o OUT --in-place]  healed manifests + regression lock
  switch   OLD NEW                      what a change added, removed or brought back
  lock     BEFORE AFTER                 lock rules that a fix removed completely
  viz      PATH... [-o FILE]            HTML attack graph
  graph    PATH...                      infra graph + attack paths (JSON)
  chokepoints PATH...                   fewest fixes that cut every attack path
  intel    PATH... [--tool A B C | --tools | --heal]   ATT&CK view and the heal plan
  coverage [--cicd]                     OWASP Kubernetes / CI/CD Top 10 scoreboard
  knowledge build [--scan P --import F] build the knowledge index
  ask      "QUESTION"                   answer from the index, fixes first
  report   --k8s P --cicd P --deps P    Markdown PR report, solution first
           [--hosts P --aws P]          also collected hosts (and their network) and AWS accounts
  catalogue [--json]                    every adapter: domain, target, version, licence, reach, outcome, recall
  sweep    PATH... [--mode M]           open-source scanners in turn: normal 15 min, deep 1 h, ultra 6 h;
           [--app IMAGE=PORT] [--plan]  web apps are rebuilt in the mirror and attacked only there
  mirror   PATH... [-o OUT]             canaried copy of the manifests for the twin
  verify   PATH... [--twin-context C]   dual-gate check of the heal before it ships
  prove    PATH...                      attack, heal and re-attack real duplicates in Docker (apps, databases, hosts, AWS)
  collect  host [--out DIR] [--role R]  read this Linux host (and its network) into a snapshot, read-only
  collect  aws [--region R|all] [--profile P] [--out DIR]   read one AWS account into a snapshot, read-only
  hunt     HOST.snhost.json...          parallel LLM hunters attack the mirror on their own (the AI from ai connect)
  respond  PATH... [--compromised W]    fight back live: runtime defences, quarantine, respawn
  purple   CONTAINER [--start-falco]    run ATT&CK emulations in a mirror container while Falco watches:
           [--falco NAME --json]        blocked, seen or missed per technique (exit 2: one was missed)
  certify  PATH...                      Mirror Proof Certificate: proven heals, signed by Securenetes, public link
  certificate verify FILE               check a certificate offline
  gate     [--port --cert --key]        admission webhook server
  license  status|activate|pull         plan this machine is on
  ai       status|connect|disconnect   pick a number: Claude (subscription or API key), ChatGPT, Gemini, DeepSeek, Securenetes AI
  comment  REPORT.md                    create / update the one Securenetes PR comment (GitHub Action)
  mcp [--http 127.0.0.1:PORT]           serve the tools to AI agents (Model Context Protocol, stdio or HTTP;
                                        --hosted: the public door, knowledge tools only)
  api      serve                        control plane: GitHub App webhooks, install binding, reports
  version`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// globals pulls --license / --lock out of the arguments (they may come before or after the command).
func globals(args []string) (rest []string, lic, lock string, lockGiven bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, has := a, "", false
		if j := strings.IndexByte(a, '='); j > 0 && strings.HasPrefix(a, "--") {
			name, val, has = a[:j], a[j+1:], true
		}
		if name != "--license" && name != "--lock" {
			rest = append(rest, a)
			continue
		}
		if !has {
			if i+1 >= len(args) {
				return nil, "", "", false, usageErr(name + " needs a value")
			}
			i++
			val = args[i]
		}
		if name == "--license" {
			lic = val
		} else {
			lock, lockGiven = val, true
		}
	}
	return rest, lic, lock, lockGiven, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	aikey.Apply() // a model connected once is found by every command (a variable set for this run wins)
	return runWith(args, stdout, stderr, license.Load)
}

// runFree runs a command on the Free plan whatever licence this machine holds: the MCP group's runner. A plan's
// guard lives inside the company's infrastructure, never behind MCP.
func runFree(args []string, stdout, stderr io.Writer) int {
	return runWith(args, stdout, stderr, func(string) license.Entitlement { return license.Limited("") })
}

func runWith(args []string, stdout, stderr io.Writer, entitle func(lic string) license.Entitlement) int {
	args, lic, lock, lockGiven, err := globals(args)
	if err != nil {
		return exitFor(err, stderr)
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stderr, usage)
		if len(args) == 0 {
			return exitFailOn
		}
		return exitOK
	}
	if lock == "" {
		lock = heal.LockFile
	}
	c := &ctx{ent: entitle(lic), lic: lic, lock: lock, stdout: stdout, stderr: stderr}
	exploited.SetDir(kevDir()) // what attackers use (CISA KEV, FIRST EPSS): read only when a finding names a CVE
	cmd, rest := args[0], args[1:]
	var code int
	switch cmd {
	case "version", "--version":
		fmt.Fprintln(stdout, "securenetes", version)
		return exitOK
	case "rules":
		ids := make([]string, 0, len(rules.All))
		for _, r := range rules.All {
			ids = append(ids, r.ID)
		}
		_ = json.NewEncoder(stdout).Encode(ids)
		return exitOK
	case "on":
		code, err = cmdOn(c, rest, lockGiven)
	case "normal", "deep", "ultra":
		code, err = cmdMode(c, cmd, rest, lockGiven)
	case "guard":
		code, err = cmdGuard(c, rest)
	case "auto":
		code, err = cmdAuto(c, rest)
	case "scan":
		code, err = cmdScan(c, rest)
	case "fix":
		code, err = cmdFix(c, rest)
	case "switch":
		code, err = cmdSwitch(c, rest)
	case "lock":
		code, err = cmdLock(c, rest)
	case "viz":
		code, err = cmdViz(c, rest)
	case "graph":
		code, err = cmdGraph(c, rest)
	case "chokepoints":
		code, err = cmdChokepoints(c, rest)
	case "intel":
		code, err = cmdIntel(c, rest)
	case "coverage":
		code, err = cmdCoverage(c, rest)
	case "cicd":
		code, err = cmdCICD(c, rest)
	case "deps":
		code, err = cmdDeps(c, rest)
	case "report":
		code, err = cmdReport(c, rest)
	case "sweep":
		code, err = cmdSweep(c, rest)
	case "catalogue", "catalog":
		code, err = cmdCatalogue(c, rest)
	case "knowledge":
		code, err = cmdKnowledge(c, rest)
	case "ask":
		code, err = cmdAsk(c, rest)
	case "mirror":
		code, err = cmdMirror(c, rest)
	case "verify":
		code, err = cmdVerify(c, rest)
	case "prove":
		code, err = cmdProve(c, rest)
	case "collect":
		code, err = cmdCollect(c, rest)
	case "hunt":
		code, err = cmdHunt(c, rest)
	case "respond":
		code, err = cmdRespond(c, rest)
	case "purple":
		code, err = cmdPurple(c, rest)
	case "gate":
		code, err = cmdGate(c, rest)
	case "license":
		code, err = cmdLicense(c, rest, lic)
	case "ai":
		code, err = cmdAI(c, rest)
	case "kev":
		code, err = cmdKEV(c, rest)
	case "billing":
		code, err = 0, refuse("run the hosted server with the Enterprise edition: `securenetes-enterprise serve` "+
			"(it moved out of the open core, ADR 0003).", "`securenetes billing` is not part of the open core")
	case "certify":
		code, err = cmdCertify(c, rest)
	case "certificate":
		code, err = cmdCertificate(c, rest)
	case "api":
		code, err = cmdAPI(c, rest)
	case "comment":
		code, err = cmdComment(c, rest)
	case "mcp":
		code, err = cmdMCP(c, rest)
	default:
		fmt.Fprintf(stderr, "SOLUTION: run `securenetes help` for the commands.\n    problem:  unknown command %q\n", cmd)
		return exitFailOn
	}
	if err != nil {
		return exitFor(err, stderr)
	}
	return code
}
