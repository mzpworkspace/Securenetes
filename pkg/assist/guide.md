# What Securenetes is
keywords: what is securenetes, about, kya hai, product, overview, kaam kya karta hai
SOLUTION: Securenetes finds every hole in your infrastructure, proves the fix on a mirror (a duplicate of your systems), heals it, locks it so it never comes back, and fights attacks live.
It covers Kubernetes, CI/CD, code dependencies (JavaScript, PHP, Python), databases, Linux hosts and the network between them, AWS and web apps. Containers, Google Cloud, Azure, Windows, Active Directory and IoT have a heal plan today; their readers are being built. Where Securenetes cannot read part of your infrastructure yet, it says so and still gives the heal plan; it never marks that part as covered.
Attacks only ever hit the mirror, never your live systems. A fix ships only when the attack worked, the re-attack failed and the service stayed healthy.

# Get a company key
keywords: key, snk, sign up, signup, register, account, start, get started, kaise shuru, chabi, free key
SOLUTION: open https://securenetes.storive.in/pay, give your company name and work email, and you get a company key that starts with snk_ on the spot.
One key per email. The key is shown once, so save it in a password manager. Right now every feature is open to everyone with no limits.
Next: on each machine run `securenetes license login` and paste the key.

# Lost key or new machine
keywords: lost key, forgot key, key kho gaya, new machine, sign in with email, email code, 6 digit code, otp, rotate key, new key
SOLUTION: on https://securenetes.storive.in/pay choose "Sign in with email". A 6-digit code goes to the email the key was made with; it works once, for 10 minutes.
It opens the dashboard, where the owner can make a new company key (Overview, the notice at the top). The old key stops at once on every machine and in CI, so put the new one everywhere: `securenetes license login` on each machine and the CI secret SECURENETES_API_KEY.
At most 5 codes an hour. If no code arrives, check spam, then write to mhdali@storive.in.

# Install Securenetes
keywords: install, download, setup, build, binary, docker image, kaise install, linux, mac, windows
SOLUTION: on Linux or macOS run `curl -fsSL https://securenetes.storive.in/install.sh | sh`. It downloads the release binary for your machine, checks its SHA-256 against the release's SHA256SUMS and installs it. On Windows download securenetes-windows-amd64.exe from the latest release on GitHub (Ideolect/Securenetes).
Or build it with Go 1.27.5+: `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes` and `sudo install securenetes /usr/local/bin/`. The container: `docker build -t securenetes .` (24 MB, non-root).
Then: `securenetes license login` (paste your snk_ key) and `securenetes on .` in the folder with your infrastructure files.

# Log in on a machine
keywords: license login, licence, login, activate, license status, license pull, days left, expired licence
SOLUTION: run `securenetes license login` and paste your snk_ key. It is read from stdin and kept with mode 0600, and the licence is pulled at once.
`securenetes license status` shows the plan and days left; `securenetes license pull` renews the licence. In CI set the secret SECURENETES_API_KEY instead.

# First run: the whole loop
keywords: first run, on, securenetes on, run, scan my company, start scan, kaise chalaye, how to use, loop
SOLUTION: in the folder that holds your infrastructure files (Kubernetes manifests, CI files, package files), run `securenetes on .`.
It works out what you run, switches on the packs that fit, finds the holes, heals a copy (your files are not touched), checks the heal on the mirror, locks it, and prints the one command to apply it for real.
Each stage prints OK, or `--` with the reason and the fix when it cannot run here. Apply only after the mirror passed: `securenetes on . --apply`.

# Apply a fix to the real files
keywords: apply, --apply, fix real, heal, real files, production, changes, kab apply kare
SOLUTION: run `securenetes on . --apply` after a run where the mirror stage passed.
Without --apply nothing real changes: the heal goes to a copy. Live hosts change only with --apply, and a heal may change only what it declares. Anything that could cut traffic or restart a service asks first.

# The mirror stage says -- or Docker is missing
keywords: mirror, docker, docker daemon not reachable, mirror skipped, sn-mirror, mirror-plane, kubernetes twin, -- mirror, docker nahi
SOLUTION: the mirror needs Docker on the machine. Install Docker, make sure `docker ps` works for your user (or set SN_DOCKER="sudo docker"), then run `securenetes on .` again.
For the Kubernetes API-server mirror run `tools/mirror-plane.sh start` (context sn-mirror). Without Docker, Securenetes still finds and heals, and says plainly that the mirror did not run; `--apply` waits until it has.

# Quick, deep and ultra checks
keywords: normal, deep, ultra, modes, 15 minutes, 1 hour, 6 hours, how long, time, fast scan
SOLUTION: `securenetes normal PATH` is the 15-minute check, `securenetes deep PATH` the 1-hour check (crawl each app, fuzz every request), `securenetes ultra PATH` the 6-hour check (every tool, the deepest crawl).
All three run only against the mirror, prove each hole with a canary, heal it and lock the healed rules. `--parallel auto` uses all CPU cores.

# Exit codes
keywords: exit code, exit 1, exit 2, exit 3, exit 4, failed, error code, ci failed
SOLUTION: 0 ok; 1 a heal or the mirror failed; 2 a --fail-on level was hit (or a CVE is exploited in the wild); 3 a locked hole came back; 4 your plan does not include that.
For 3, the change in front of you brought back a hole that a fix had closed: undo that part of the change. For 1, read the stage that printed the failure; it leads with the solution.

# Dashboard: sign in
keywords: dashboard, app, sign in dashboard, login dashboard, open dashboard, team token, snm, cannot sign in
SOLUTION: open https://securenetes.storive.in/app and sign in with your company key (snk_, owner) or a team token (snm_) the owner or an admin gave you.
The browser keeps only a session cookie. If sign-in fails, check you pasted the whole key; if it was rotated, sign in with email on the pay page and use the new key.

# Dashboard is empty: send the first report
keywords: dashboard empty, no data, no repos, nothing shows, push, report push, send report, first report, khaali
SOLUTION: the dashboard fills when a check sends its findings. Run `securenetes report --k8s . --cicd . --deps . --push` on a machine where you ran `securenetes license login`.
For hosts and AWS: `securenetes report --hosts collected/ --aws collected/ --push`. To see exactly what would be sent first: `securenetes report --k8s . --push-dry-run`.
Only findings, the attack graph, choke points, techniques and locks travel, never a file or a value from one.

# Add the check to CI (GitHub Actions)
keywords: ci, github actions, pull request, workflow, action, pipeline, every change, pr comment
SOLUTION: add .github/workflows/securenetes.yml to your repo with the Securenetes action on pull_request, and set the repository secret SECURENETES_API_KEY.
Every pull request then gets one Securenetes comment with the holes, solution first, and a lock check: a change that brings back a closed hole fails. The code never leaves your CI; only findings are sent.
`securenetes guard on .` writes the CI check, the lock and the live defence for you; `securenetes guard status .` shows what is on.

# Invite your team
keywords: team, invite, member, seats, colleague, admin, viewer, token, add user
SOLUTION: in the dashboard open Team, enter a name and work email, pick Viewer or Admin, and press Invite. A team token (snm_) is shown once: give it to them privately; they sign in at /app with it.
Owners and admins can remove a member at any time; the token stops at once.

# Linux hosts
keywords: host, linux, server, ssh, sudo, collect host, vm, ec2, ubuntu, debian
SOLUTION: on the host run `sudo securenetes collect host`. It reads the host read-only (no hashes or keys) into <hostname>.snhost.json.
Then `securenetes prove <hostname>.snhost.json` rebuilds the host on the same OS release in the mirror, attacks it, runs the heal script, attacks again and checks health. Send it to the dashboard with `securenetes report --hosts collected/ --push`.

# AWS accounts
keywords: aws, cloud, s3, iam, ec2 security group, collect aws, amazon
SOLUTION: run `securenetes collect aws --region ap-south-1` (or `--region all`) with any read-only AWS credentials. It reads the account into aws-<account>.snaws.json without secrets.
`securenetes prove aws-<account>.snaws.json` rebuilds it in an AWS API twin, runs the heal script and reads it back. The proof is at configuration level; Securenetes says so.

# Connect your infrastructure
keywords: connect, add, integrate, integration, onboard, onboarding, what can i connect, kaise jodu, connect kaise kare, sources
SOLUTION: open Connect in the dashboard. Pick what fits your company (Startup, SaaS, Infra, Bank) and open a card: each one shows what to run, what Securenetes reads and what access it needs.
Ready today: Code and CI/CD, Dependencies, Kubernetes, Linux servers and network, AWS, Databases (in Kubernetes, on servers, in AWS), Web apps and APIs, and the live guard. Everything runs on your side and only reads; no password, key or data leaves your network.

# Connect a database
keywords: database, db, postgres, postgresql, mysql, redis, mongodb, sql, database connect, database kaise add, data
SOLUTION: Securenetes checks a database where it is deployed. For databases in Kubernetes run `securenetes report --k8s k8s/ --push`, then `securenetes prove k8s/`: PostgreSQL and Redis run as real copies in the mirror with canary data, get attacked, healed and attacked again.
Databases on servers or in AWS: their open ports and paths are checked with `collect host` and `collect aws`. Your data is never read. Reading a database by its address (users, grants, which tables hold personal data) is not built yet.

# Connect a live Kubernetes cluster
keywords: live cluster, kubectl, kubeconfig, eks, gke, aks, cluster connect, running cluster, production cluster
SOLUTION: export the cluster read-only without Secrets, then send it: `kubectl get deploy,sts,ds,job,cronjob,pod,svc,ing,sa,role,rolebinding,clusterrole,clusterrolebinding,netpol -A -o yaml > cluster.yaml` and `securenetes report --k8s cluster.yaml --push`.
The built-in view role is enough. Fixes are proven on the mirror first; the cluster changes only with `guard on --apply --context NAME`, which has not been run on a real cluster yet.

# Identity: Active Directory, Entra ID and Okta
keywords: identity, active directory, entra, azure ad, okta, sso, iam users, users and groups, ldap, persona, identity provider
SOLUTION: Securenetes does not read identity providers yet. Active Directory, Entra ID and Okta show as "Collector needed" under Connect, Coming next, with their heal plan; they are never marked as covered.
AWS IAM users, roles, MFA and keys are read today with `securenetes collect aws`. Tell us which identity provider you need first through Contact on the website.

# Banks and fintech
keywords: bank, banking, fintech, rbi, cert-in, pci, pci dss, dpdp, compliance, nbfc, payments company, regulated
SOLUTION: start with Linux servers and network, databases, AWS and the live guard (Connect, Bank and fintech). Every finding maps to MITRE ATT&CK with its heal.
RBI, CERT-In, PCI DSS and DPDP control mapping is planned, not built yet, so Securenetes does not claim compliance. Data never leaves your network: every reader runs on your side and only reads.

# Google Cloud, Azure, Windows and Active Directory
keywords: gcp, google cloud, azure, windows, active directory, ad, iot, ot, containers, not supported, collector needed
SOLUTION: these show as "collector needed" today with their full heal plan; Securenetes does not read them yet and never marks them as covered.
Use the heal plan now, and `securenetes auto .` to see which parts of your infrastructure each pack covers.

# Live defence and fight back
keywords: live, runtime, attack now, under attack, waf, quarantine, respawn, ebpf, tetragon, kubearmor, fight back, respond
SOLUTION: `securenetes respond .` writes the runtime defences: the edge WAF, kernel enforcement, quarantine and clean respawn, each checked on the mirror's API server first.
Defences that only block or watch run on their own. Quarantine and respawn ask first. Under attack right now: run `securenetes respond . --compromised <workload>` and follow the order it prints.

# Mirror Proof Certificate
keywords: certificate, certify, proof, audit, compliance proof, verify certificate
SOLUTION: `securenetes certify .` issues the Mirror Proof Certificate when every heal has been attacked again on the mirror and held. It is signed and has a public page.
Anyone can check it offline with `securenetes certificate verify <file>`. It says plainly that the tests ran on your side, on your mirror.

# Use it from an AI agent (MCP)
keywords: mcp, claude code, cursor, gemini cli, codex, ai agent, plugin, model context protocol
SOLUTION: put the securenetes binary on PATH, then add it to your agent: `claude mcp add --transport stdio securenetes -- securenetes mcp` (Claude Code), or `securenetes mcp config cursor`, or `securenetes mcp config` for every agent.
The agent can scan, heal into a copy and prove; it never applies to real files, it gives you the --apply command.

# AI hunters
keywords: ai hunters, ai connect, hunt, claude, chatgpt, openai, gemini, deepseek, api key, model
SOLUTION: connect a model once with `securenetes ai connect` (Claude recommended, or ChatGPT, Gemini, DeepSeek). `deep` and `ultra` then run AI hunters against the mirror only.
A hunter's claim counts only when Securenetes re-runs the attack itself and sees the planted canary. Without a model the hunters stay off and the run says so.

# Ask about a rule or a technique
keywords: rule, sn0, attack technique, mitre, att&ck, heal plan, tool, mimikatz, bloodhound, intel
SOLUTION: `securenetes intel --tool NAME NAME` gives one heal plan against several attack tools; `securenetes ask "your question"` answers from the knowledge index, fixes first.
In the dashboard, every bug shows its rule, ATT&CK technique and solution.

# Price and plans
keywords: price, cost, pricing, plan, paid, free, kitna, subscription, payment, invoice, gst
SOLUTION: right now Securenetes is free for everyone: every feature, no limits, nothing to pay. Get a key on https://securenetes.storive.in/pay.
If paid plans come back later, you will be told before anything changes.

# Is it safe to run
keywords: safe, production, risk, damage, break, delete, data, privacy, code leaves, my data
SOLUTION: yes. Attacks only ever hit the mirror; your live systems are never attacked. Nothing real changes without --apply, and destructive responses always ask first.
Your code and files stay on your machine; only findings, the graph and locks are sent to the dashboard, and only when you use --push. Use Securenetes only on systems you own or are allowed to test.

# Talk to a person
keywords: contact, support, help, human, email, phone, call, stuck, problem, bug in securenetes, atak gaya
SOLUTION: write to mhdali@storive.in (or ruwadenterprisess@gmail.com), or call +91 92658 46644. Say what you ran, what it printed, and your OS.
Never send your key or a password; nobody from Securenetes will ask for them.
