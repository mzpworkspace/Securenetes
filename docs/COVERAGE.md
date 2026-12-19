# Coverage: red, blue and purple

What Securenetes covers today, and what it does not yet. A row says **covered** only when a shipped adapter or a
shipped engine does it and a test in this repo checks it. Adapter tests read fixtures written from each tool's own
output code; the first real run of a new adapter is the CI run with Docker, and a tool that fails there stays
listed as failed in the check's own report. Nothing here is a plan dressed up as a feature.

- **Red**: find the hole and prove it on the mirror (the company's apps rebuilt on an isolated network).
- **Blue**: harden and defend: fixes, policies and runtime defences, each checked on the mirror before use.
- **Purple**: attack the mirror again after the defence goes in, and check that the defence really stops or sees it.

## Red: finding holes

| Area | Status | Adapters (shipped) and engine |
|---|---|---|
| Code (SAST) | covered | `semgrep` (many languages), `gosec` (Go) |
| Mobile app code | covered | `mobsfscan` (Android and iOS source) |
| Leaked keys | covered | `gitleaks`, `trufflehog` (read only, nothing verified online), `trivy` (secret scanner) |
| Packages with known CVEs | covered | `trivy`, `grype`, `osv-scanner`, engine `deps` (npm, Composer, pip) |
| Infrastructure as code | covered | `checkov`, `kics`, `trivy` (misconfig) |
| Kubernetes manifests | covered | `kube-linter`, engine rules SN001 to SN042 (OWASP Kubernetes Top 10, all 10 risks) |
| Build pipelines | covered | `zizmor` (GitHub Actions), engine `cicd` pack (OWASP Top 10 CI/CD) |
| Web apps on the mirror | covered | `zap-baseline`, `zap-full`, `zap-full-ajax`, `nuclei-quick`, `nuclei-dast`, `nuclei-full`, `nuclei-dast-high`, `wapiti`, `wapiti-all`, `sqlmap`, `sqlmap-max`, `nikto`, `dalfox` |
| Crawling the web app | covered | `katana`, `katana-deep` (crawlers, no findings of their own) |
| AI attack agents | covered | `pentest-swarm`, `pentest-swarm-full` (every claim replayed by the mirror before it counts) |
| Open ports and services | covered | `nmap-vuln` (on the mirror only), `naabu` (network target: hosts and segments of the network mirror) |
| Exploited in the wild | covered | engine `exploited` (CISA KEV, EPSS): leads attackers use go first |
| Proof | covered | engine `prove`: SQL, XSS, file, command and redirect holes replayed with Securenetes's own oracle |
| Container images of the apps | partial | `trivy` reads the files; image CVEs only with `--cve` on manifests (`images`), not yet on the images the mirror runs |
| API schemas (OpenAPI, GraphQL) | missing | dalfox and nuclei can read OpenAPI, but no entry feeds them a schema yet |
| TLS settings of live endpoints | missing | web scanners only ever reach the mirror, which usually serves plain HTTP |
| Mobile app binaries (APK, IPA) | missing | only source code is read |
| C and C++ code | partial | `semgrep` only; no C-specific scanner with a maintained image |
| Live Kubernetes cluster and cloud accounts | partial | engine snapshots (`aws`, `host`) are read and rebuilt on the mirror; no cluster or cloud posture adapter yet |

## Blue: hardening and defence

| Area | Status | How |
|---|---|---|
| Kubernetes fixes | covered | engine `heal`: fixes on a copy, re-scanned to prove the hole is gone |
| Web virtual patches | covered | ModSecurity rules on the OWASP Core Rule Set, replayed on the mirror before use |
| Admission control | covered | engine `gate`: blocks risky objects cluster-wide |
| Runtime defence | covered | engine `respond`: KubeArmor, Tetragon, NetworkPolicy quarantine, WAF, respawn, each validated on the mirror's API server |
| Host and AWS heal plans | covered | engine `intel` heal plans per ATT&CK technique; every scanner technique must have one (test) |
| Detection rules (Falco, Sigma) | missing | defences block; there is no detection content yet for what they do not block |
| Hardening benchmarks (CIS) | missing | no kube-bench or host benchmark adapter on the mirror yet |

## Purple: checking the defence

| Area | Status | How |
|---|---|---|
| Attack, heal, attack again | covered | engine `prove` on the mirror (Kubernetes, Linux hosts, network segments, AWS twin) |
| Defence still lets the app work | covered | every request the crawl saw is replayed with and without the virtual patch |
| Detection checked by emulated attacks | partial | engine `purple`: 7 ATT&CK emulations run in a Linux mirror container while Falco (default rules) watches; each marked blocked, seen or missed from the engine's own alert for that rule and container. Real run: the CI mirror job (`TestRealPurpleWithFalco`). Not yet: Kubernetes-level, cloud and Windows techniques, and other engines (Tetragon, KubeArmor audit) |

## Next builds, strongest first

1. Purple, wider: more techniques (Kubernetes, cloud), run inside `on` for every host mirror, and the runtime
   defences of `respond` checked the same way.
2. Image scanning on the mirror: scan every image the mirror runs (OS packages and libraries), not only the repo.
3. API schemas: feed OpenAPI and GraphQL schemas to the web scanners that read them.
4. Blue benchmarks: CIS checks for the mirror's Kubernetes and Linux hosts.

`TestCoverageNamesEveryShippedScanner` fails when a shipped scanner is missing from this page, or when this page
names a scanner that does not ship.
