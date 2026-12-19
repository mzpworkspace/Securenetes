# Release gate

How a Securenetes release checks itself before it is published. (Key handling and repository controls are Ideolect's
operations and live in its internal ops repository.)


Every release (`release.yml`) now runs the just-built binary on this repository before publishing, failing the
release on high or critical findings:

- `securenetes cicd .github/workflows --fail-on high` — the workflows themselves (action pinning, permissions,
  secrets usage).
- `securenetes scan deploy --fail-on high` — the deployment manifests this repo ships. Known mediums today:
  SN027 and SN036 in `deploy/` (customer templates; the image is the documented `YOUR_ORG` placeholder).
- `govulncheck` (pinned) over all Go packages: Go modules are this repo's only dependencies. The npm, Composer
  and pip files under `examples/deps` are test fixtures, vulnerable on purpose, so no deps check runs over them
  (offline it would check no advisory at all, and online it would always fail).

Not yet covered: secrets-in-history scanning (task T38, not built yet). Until T38 lands, the gate makes no
claim about history — push protection (above) is the current control there.

