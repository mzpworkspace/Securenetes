# Run the public MCP door on your own server

**SOLUTION:** replace `mcp.example.com` with your domain, then run `securenetes mcp --http 127.0.0.1:7777 --hosted --trust-proxy` on the server behind Caddy
(automatic HTTPS). Any AI agent then adds `https://mcp.example.com/mcp` with no install.

The public door is Free and limited on purpose. It offers only the tools that read no file and no system:
`securenetes_intel` (one combined heal plan against attack tools, mapped to ATT&CK) and `securenetes_coverage`.
Finding, mirror-testing and healing a company's own holes runs on the company's machine (`securenetes mcp`, stdio
or `--http 127.0.0.1:PORT`), so its code never leaves it.

What it does by itself: MCP Streamable HTTP on `/mcp` (one JSON-RPC message per POST, JSON answer, no session),
`/healthz`, 60 calls a minute per client address (burst 20), 8 tool calls at once (busy answers 503 with
Retry-After), 1 MB per request, graceful stop on SIGTERM.

## 1. DNS

`A` record `mcp` → the server's Elastic IP. Check: `getent hosts mcp.example.com`.

## 2. Security group

Inbound TCP 80 and 443 from anywhere (Caddy needs 80 for the certificate). Port 7777 stays closed: the server
listens on 127.0.0.1 only.

## 3. Binary, user, service (on the server)

```sh
# from your laptop: build and copy (the same binary as billing, if it already runs there)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o securenetes ./cmd/securenetes
scp securenetes you@server:/tmp/securenetes

# on the server
sudo install -m 0755 /tmp/securenetes /usr/local/bin/securenetes
id securenetes || sudo useradd --system --home /var/lib/securenetes --create-home securenetes
sudo cp deploy/mcp/securenetes-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now securenetes-mcp
curl -s http://127.0.0.1:7777/healthz              # {"ok":true}
```

Use `GOARCH=arm64` on a Graviton (t4g) server.

## 4. Caddy (HTTPS)

Install Caddy (https://caddyserver.com/docs/install), then add to `/etc/caddy/Caddyfile`:

```
mcp.example.com {
	reverse_proxy 127.0.0.1:7777
}
```

```sh
sudo systemctl reload caddy
curl -s https://mcp.example.com/healthz             # {"ok":true}
```

## 5. Check from any machine

```sh
curl -s https://mcp.example.com/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"securenetes_intel","arguments":{"tools":["Mimikatz"]}}}'
claude mcp add --transport http securenetes-hosted https://mcp.example.com/mcp
```

## Size

The hosted tools are light (20–50 MB of memory per process). One small instance (2 vCPU, 2 GB) runs it beside
billing. Grow it only when CPU stays above 60%.
