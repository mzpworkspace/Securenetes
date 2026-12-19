package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/guard"
	"github.com/mzpworkspace/securenetes/internal/heal"
	"github.com/mzpworkspace/securenetes/pkg/license"
)

const guardUsage = "securenetes guard on PATH... [--apply --context CTX] [--image IMAGE] [--json] | securenetes guard status PATH"

// cmdGuard keeps Securenetes on guard inside the company for as long as it has a plan. `guard on` runs the whole
// loop with the lock kept beside the code, then switches on what fits this infra: the check on every change (CI),
// live defence and the admission gate in the cluster. The cluster changes only with --apply --context, and only
// after the heal passed the mirror.
func cmdGuard(c *ctx, args []string) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "on":
			return guardOn(c, args[1:])
		case "status":
			return guardStatus(c, args[1:])
		}
	}
	return 0, usageErr("guard needs on or status: " + guardUsage)
}

// repoRoot is the git top of the first path, else that folder itself: where the lock, the check and the
// workflow live, so every CI and every teammate finds them.
func repoRoot(first string) (string, error) {
	abs, err := filepath.Abs(first)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(abs); err != nil {
		return "", err
	} else if !st.IsDir() {
		abs = filepath.Dir(abs)
	}
	for d := abs; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d, nil
		}
		if filepath.Dir(d) == d {
			return abs, nil
		}
	}
}

// kubeContext is a kubeconfig context name: never an option, never anything a shell would read.
var kubeContext = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_@:./-]{0,252}$`)

func guardOn(c *ctx, args []string) (int, error) {
	o, err := parse(spec{bools: []string{"online", "apply", "json"}, strs: map[string]string{"out": "", "twin-context": "",
		"docker": "", "context": "", "image": ""}, minPos: 1, usage: guardUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	if err := c.ent.Require("gate"); err != nil { // the guard is a plan's: it stays on while the company pays
		return 0, err
	}
	if k := o.str("context"); k != "" && !kubeContext.MatchString(k) {
		return 0, refuse("pass the kubeconfig context name, as `kubectl config get-contexts -o name` shows it.",
			fmt.Sprintf("%q is not a context name.", k))
	}
	if o.b["apply"] && o.str("context") == "" {
		return 0, refuse("add --context CTX: the cluster the guard goes on (the real one, never guessed).",
			"--apply changes the real cluster, so it must be named.")
	}
	repo, err := repoRoot(o.pos[0])
	if err != nil {
		return 0, err
	}
	if o.s["out"] == "" {
		o.s["out"] = filepath.Join(repo, guard.Dir, guard.Out)
	}
	lockPath := c.lock
	if lockPath == heal.LockFile { // not given: keep it in the repo, where the check reads it
		lockPath = filepath.Join(repo, heal.LockFile)
	}
	// The loop locks into its output first. Only a heal that is in the real files is locked in the repo: until then
	// the old hole is still there, and the check must not call it one that came back.
	c.lock = filepath.Join(o.str("out"), heal.LockFile)
	r := onLoop(c, o, true)
	for _, s := range r.Stages {
		if s.Status == "failed" {
			r.add("guard", "failed", "not switched on: the loop must pass first ("+s.Name+": "+s.Summary+")")
			return finishOn(c, r, o), nil
		}
	}
	if r.Applied {
		all := heal.LoadLock(lockPath)
		for k := range heal.LoadLock(c.lock) {
			all[k] = true
		}
		if err := heal.SaveLock(all, lockPath); err != nil {
			r.add("guard", "failed", "could not lock the applied heal in the repo: "+err.Error())
			return finishOn(c, r, o), nil
		}
	}
	guardWatch(c, o, &r, repo, lockPath)
	if r.Packs["kubernetes"] != nil && r.Packs["kubernetes"]["status"] == "on" {
		guardFight(o, &r)
		guardGate(c, o, &r)
	}
	r.Headline = guardHeadline(r, o)
	return finishOn(c, r, o), nil
}

// guardWatch: the check every change goes through, written into the repo for every CI it has.
func guardWatch(c *ctx, o opts, r *onResult, repo, lockPath string) {
	var p guard.Paths
	for _, root := range o.pos {
		abs, err := filepath.Abs(root)
		if err != nil {
			r.add("watch", "failed", err.Error())
			return
		}
		rel, err := filepath.Rel(repo, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			r.add("watch", "failed", root+" is outside the repo "+repo+": run guard on from inside one repo")
			return
		}
		on := func(n string) bool { return r.Packs[n] != nil && r.Packs[n]["status"] == "on" }
		if on("kubernetes") {
			p.K8s = append(p.K8s, rel)
		}
		if on("cicd") {
			p.CICD = append(p.CICD, rel)
		}
		if on("deps") {
			p.Deps = append(p.Deps, rel)
		}
		if on("hosts") {
			p.Hosts = append(p.Hosts, rel)
		}
		if on("cloud") {
			p.AWS = append(p.AWS, rel)
		}
	}
	script, err := guard.CheckScript(p, version)
	if err != nil {
		r.add("watch", "skipped", "hosts and cloud accounts are checked again by `securenetes on` after each `collect`; "+
			"nothing here for CI to read ("+err.Error()+")")
		return
	}
	var written, detail []string
	put := func(rel string, data []byte, mode os.FileMode) bool {
		if err := guard.Write(filepath.Join(repo, rel), data, mode); err != nil {
			r.add("watch", "failed", err.Error())
			return false
		}
		written = append(written, filepath.ToSlash(rel))
		return true
	}
	if !put(guard.Script, script, 0o755) || !put(guard.Ignore, guard.IgnoreFile(), 0o644) {
		return
	}
	if st, err := os.Stat(filepath.Join(repo, ".github")); err == nil && st.IsDir() {
		if !put(guard.Workflow, guard.GitHubWorkflow(version), 0o644) {
			return
		}
		detail = append(detail, "GitHub: every pull request and push runs the check and comments the report; add your "+
			"company key as the repository secret SECURENETES_API_KEY (renewing keeps the same key)")
	}
	others := 0
	for _, f := range []string{".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml"} {
		if exists(filepath.Join(repo, f)) {
			others++
			detail = append(detail, f+": add one step, `sh .securenetes/guard.sh`, with Securenetes installed and "+
				"SECURENETES_API_KEY set (your pipeline file is yours, so it is not edited)")
		}
	}
	if others == 0 && !exists(filepath.Join(repo, ".github")) {
		detail = append(detail, "no CI found in this repo: run `sh .securenetes/guard.sh` in your CI on every change")
	}
	rel, _ := filepath.Rel(repo, lockPath)
	n := len(heal.LoadLock(lockPath))
	if !r.Applied {
		detail = append(detail, "the holes this heal closes are locked here once it is in your real files: review it, "+
			"then run again with --apply")
	}
	if n > 0 {
		written = append(written, filepath.ToSlash(rel))
	}
	detail = append([]string{"commit " + strings.Join(written, ", ")}, detail...)
	r.add("watch", "done", fmt.Sprintf("every change is checked: a new high hole or any of the %d locked holes "+
		"coming back fails it", n), detail...)
}

func kubectl(ctxName string, stdin []byte, args ...string) (string, error) {
	cx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cx, "kubectl", append([]string{"--context", ctxName}, args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if cx.Err() != nil {
		return out.String(), errors.New("kubectl did not answer in 2 minutes")
	}
	return out.String(), err
}

// mirrorPassed: the real cluster changes only after the heal passed the mirror.
func mirrorPassed(r *onResult) bool { return r.MirrorPassed != nil && *r.MirrorPassed }

// guardFight puts live defence on the cluster: only the policies that block or watch (auto.yaml) go on without a
// person; quarantine and anything destructive (approval.yaml) always wait for one.
func guardFight(o opts, r *onResult) {
	dir := filepath.Join(o.str("out"), "runtime")
	auto := filepath.Join(dir, "auto.yaml")
	var waiting []string
	for _, m := range []string{"audit", "approval"} {
		if f := filepath.Join(dir, m+".yaml"); exists(f) {
			waiting = append(waiting, "needs a person before it goes on: "+f)
		}
	}
	switch {
	case !exists(auto):
		r.add("fight", "skipped", "no runtime defence here that may go on without a person", waiting...)
	case !o.b["apply"]:
		r.add("fight", "skipped", "live defence ready in "+auto+": run again with --apply --context CTX to put it on "+
			"the cluster", waiting...)
	case !mirrorPassed(r):
		r.add("fight", "failed", "not put on the cluster: the heal and these defences must pass the mirror first "+
			"(start the mirror and run again)", waiting...)
	default:
		out, err := kubectl(o.str("context"), nil, "apply", "-f", auto)
		if err != nil {
			r.add("fight", "failed", "install Tetragon and KubeArmor in "+o.str("context")+" (their policies are what "+
				"blocks the attack), then run again: "+tailStr(out, 300), waiting...)
			return
		}
		r.add("fight", "done", "live defence is on in "+o.str("context")+": it blocks and watches while an attack happens",
			append(strings.Split(strings.TrimSpace(out), "\n"), waiting...)...)
	}
}

// guardGate puts the admission gate on the cluster: every new change to a workload or a role is checked before it
// runs. It starts with failurePolicy Ignore, so the gate being down never stops the cluster.
func guardGate(c *ctx, o opts, r *onResult) {
	img := o.str("image")
	if img == "" {
		r.add("gate", "skipped", "admission gate: build Securenetes' image (its Dockerfile) into your registry, then run "+
			"again with --image REGISTRY/securenetes:TAG")
		return
	}
	b, err := guard.Gate(img)
	if err != nil {
		r.add("gate", "failed", err.Error())
		return
	}
	f := filepath.Join(o.str("out"), "guard", "gate.yaml")
	if err := guard.Write(f, append([]byte("# "+guard.Marker+": written by `securenetes guard on`\n"), b...), 0o644); err != nil {
		r.add("gate", "failed", err.Error())
		return
	}
	switch {
	case !o.b["apply"]:
		r.add("gate", "skipped", "admission gate ready in "+f+": run again with --apply --context CTX to put it on the cluster")
		return
	case !mirrorPassed(r):
		r.add("gate", "failed", "not put on the cluster: the heal must pass the mirror first (start the mirror and run again)")
		return
	}
	k := o.str("context")
	if out, err := kubectl(k, nil, "get", "crd", "certificates.cert-manager.io"); err != nil {
		r.add("gate", "failed", "install cert-manager in "+k+" (the gate's TLS certificate comes from it), then run "+
			"again: "+tailStr(out, 200))
		return
	}
	token, problem := license.Token(c.lic)
	if _, err := license.Verify(token, time.Now(), nil); token == "" || err != nil {
		if err != nil {
			problem = err.Error()
		}
		r.add("gate", "failed", "run `securenetes license pull` on this machine, then run again: the gate needs the "+
			"licence ("+problem+")")
		return
	}
	out, err := kubectl(k, nil, "apply", "-f", f)
	if err != nil {
		r.add("gate", "failed", "the cluster refused the gate: "+tailStr(out, 300))
		return
	}
	// the licence goes from this process to the cluster on stdin: never a file, an argument or a log line
	secret, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]string{"name": "securenetes-license", "namespace": "securenetes"},
		"data":     map[string]string{"license": base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(token)))}})
	if out2, err := kubectl(k, secret, "apply", "-f", "-"); err != nil {
		r.add("gate", "failed", "the cluster refused the licence secret: "+tailStr(out2, 300))
		return
	}
	r.add("gate", "done", "admission gate is on in "+k+": every new workload or role is checked before it runs "+
		"(failurePolicy Ignore until you tune it)", strings.Split(strings.TrimSpace(out), "\n")...)
}

func guardHeadline(r onResult, o opts) string {
	var on, todo []string
	for _, s := range r.Stages {
		switch {
		case s.Name == "watch" && s.Status == "done":
			on = append(on, "the check on every change")
		case s.Name == "fight" && s.Status == "done":
			on = append(on, "live defence")
		case s.Name == "gate" && s.Status == "done":
			on = append(on, "the admission gate")
		case (s.Name == "fight" || s.Name == "gate") && s.Status == "skipped" && strings.Contains(s.Summary, "--apply"):
			todo = append(todo, s.Name)
		}
	}
	if len(on) == 0 {
		return ""
	}
	h := "Securenetes is on guard: " + strings.Join(on, ", ") + " (lock: " + func() string {
		for _, s := range r.Stages {
			if s.Name == "lock" {
				return s.Status
			}
		}
		return "off"
	}() + ")"
	if len(todo) > 0 {
		h += "; to put " + strings.Join(todo, " and ") + " on the cluster, run `securenetes guard on " +
			strings.Join(o.pos, " ") + " --apply --context CTX`"
	}
	return h
}

// guardStatus shows what is on guard in a repo: plan, lock, the check and its CI, and what waits for the cluster.
func guardStatus(c *ctx, args []string) (int, error) {
	o, err := parse(spec{minPos: 1, usage: guardUsage}, args, nil)
	if err != nil {
		return 0, err
	}
	repo, err := repoRoot(o.pos[0])
	if err != nil {
		return 0, err
	}
	lockPath := c.lock
	if lockPath == heal.LockFile {
		lockPath = filepath.Join(repo, heal.LockFile)
	}
	mark := func(ok bool) string {
		if ok {
			return "ON  "
		}
		return "OFF "
	}
	script := guard.Ours(filepath.Join(repo, guard.Script))
	plan := c.ent.Plan
	if c.ent.Paid() {
		plan += ", licence until " + time.Unix(c.ent.ExpiresAt, 0).UTC().Format("2006-01-02") + " (license pull renews it)"
	}
	switch {
	case !c.ent.Allows("gate"):
		fmt.Fprintf(c.stdout, "SOLUTION: the guard comes with a plan: %s; then run `securenetes license pull` and "+
			"`securenetes guard on %s`.\n", planAndUp("gate"), o.pos[0])
	case !script:
		fmt.Fprintf(c.stdout, "SOLUTION: run `securenetes guard on %s` to switch the guard on.\n", o.pos[0])
	default:
		fmt.Fprintln(c.stdout, "SOLUTION: the guard is on in this repo; keep the files below committed.")
	}
	n := len(heal.LoadLock(lockPath))
	fmt.Fprintf(c.stdout, "  plan      %s\n", plan)
	fmt.Fprintf(c.stdout, "  %s lock      %d holes locked in %s\n", mark(n > 0), n, lockPath)
	fmt.Fprintf(c.stdout, "  %s check     %s\n", mark(script), filepath.Join(repo, guard.Script))
	fmt.Fprintf(c.stdout, "  %s github    %s\n", mark(guard.Ours(filepath.Join(repo, guard.Workflow))), filepath.Join(repo, guard.Workflow))
	out := filepath.Join(repo, guard.Dir, guard.Out)
	fmt.Fprintf(c.stdout, "  %s defence   %s (put on the cluster by guard on --apply)\n",
		mark(exists(filepath.Join(out, "runtime", "auto.yaml"))), filepath.Join(out, "runtime", "auto.yaml"))
	fmt.Fprintf(c.stdout, "  %s gate      %s (put on the cluster by guard on --apply)\n",
		mark(guard.Ours(filepath.Join(out, "guard", "gate.yaml"))), filepath.Join(out, "guard", "gate.yaml"))
	if !c.ent.Allows("gate") {
		return exitNotEntitled, nil
	}
	if !script {
		return exitFail, nil
	}
	return exitOK, nil
}
