# DNS Sinkhole

A Pi-hole-style DNS sinkhole written in Go. It runs as your network's DNS
server, blocking malware domains, ad/tracker hosts, and known C2 (command &
control) servers using community-maintained blocklists — and forwards everything
else to upstream resolvers. Ships with a live web dashboard, SQLite query log,
response caching, and automatic blocklist updates.

## Features

- **DNS server** on UDP + TCP, port 53. Handles A, AAAA, CNAME, MX, TXT (and any
  other type by forwarding). Blocked answers are `0.0.0.0` / `::` or `NXDOMAIN`.
- **Blocklist engine** — downloads community lists (Steven Black hosts, URLhaus
  malware, Phishing Army, …), parses `hosts` and `domains` formats, deduplicates
  across lists, and serves **O(domain-labels)** lookups with parent-domain
  wildcard matching (a block on `doubleclick.net` blocks `*.doubleclick.net`).
- **Whitelist / blacklist / regex** overrides with a clear priority order.
- **Query log** in SQLite with analytics: totals, % blocked, top domains, top
  clients, queries-over-time.
- **Response cache** with proper TTL handling (min/max clamps) to cut latency and
  upstream load.
- **Web dashboard** (embedded, zero external assets) showing live stats, charts,
  a live query log, per-list block counts, and a "would this domain be blocked?"
  checker.
- **Automatic updates** on a configurable schedule, plus on-demand from the UI.
- **Deploy** via static binary, Docker, or systemd.

## Architecture

```
                +-------------------+
  DNS clients   |   dnsserver       |   miekg/dns UDP+TCP listener
  (your LAN) -->|  - block decision |---> blocklist.Engine (whitelist/
                |  - cache lookup   |       blacklist/regex/community)
                |  - forward        |---> cache.Cache (TTL-aware)
                |  - log            |---> upstreams (1.1.1.1 / 8.8.8.8)
                +---------+---------+
                          | async query log
                          v
                   store (SQLite)  <----+  web dashboard (net/http,
                                        |  embedded static SPA, JSON API)
                   blocklist.Updater ---+  downloads + rebuilds on schedule
```

Lookup priority (first match wins): **regex-allow → whitelist → regex-block →
blacklist → community blocklists → allow**.

## Quick start

```sh
go build -o sinkhole ./cmd/sinkhole
sudo ./sinkhole -config config.yaml      # :53 needs privilege (see below)
```

Then point a device's DNS at the host's IP and browse to
`http://<host>:8080` for the dashboard.

**Dev without root / on Windows:** set `dns.listen: "127.0.0.1:5353"` (use a
high port like `15353` on Windows, where 5353 is reserved for mDNS) and query
with `dig @127.0.0.1 -p 15353 example.com`.

### Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-config` | `config.yaml` | Config file path |
| `-lists-dir` | `lists` | Where downloaded blocklists are cached on disk |

## Configuration

See [config.yaml](config.yaml) for the fully commented reference. Key sections:

- `dns.upstreams` — resolvers used for allowed queries.
- `dns.block_mode` — `zero` (`0.0.0.0`/`::`) or `nxdomain`.
- `blocklists.sources` — list of `{name, url, enabled, format}`; `format` is
  `hosts` or `domains`.
- `whitelist` / `blacklist` — exact domains or `*.wildcard` entries.
- `regex_rules` — `{pattern, action}` where action is `block` or `allow`.
- `cache` — `min_ttl` / `max_ttl` clamp cached TTLs.
- `logging.retention` — how long query rows are kept.

Changes to lists can be toggled live from the dashboard; edits to `config.yaml`
take effect on restart.

## Web dashboard & API

UI: `http://<host>:8080`. JSON API:

| Endpoint | Description |
|----------|-------------|
| `GET /api/summary?window=24h` | Headline stats + cache + blocklist totals |
| `GET /api/top-blocked` / `top-allowed` | Top domains |
| `GET /api/clients` | Busiest clients with blocked counts |
| `GET /api/timeline` | Queries-over-time buckets |
| `GET /api/recent` | Latest 100 query log rows |
| `GET /api/lists` | Blocklists with live block counts |
| `POST /api/lists/toggle` | `{name, enabled}` — enable/disable a list |
| `POST /api/lists/update` | Force re-download all lists |
| `GET /api/check?domain=x` | Would this domain be blocked, and by what? |

## Deployment

### As the network's primary DNS (router DHCP)

1. Give the sinkhole host a **static IP** (e.g. `192.168.1.2`).
2. In your router's DHCP settings, set the **primary DNS** to that IP. Remove any
   secondary DNS, or set it to the same IP — a secondary pointing at a public
   resolver lets devices bypass filtering.
3. Renew leases (or reboot devices). Verify with `nslookup ads.doubleclick.net`
   → should resolve to `0.0.0.0`.

### Docker

```sh
# Point logging.database at /data/sinkhole.db in config.yaml first.
docker compose up -d --build
```

`NET_BIND_SERVICE` is granted so it can bind `:53` without running as root. Data
(SQLite log + cached lists) lives in the `sinkhole-data` volume.

### systemd (Linux / Raspberry Pi)

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin sinkhole
sudo mkdir -p /opt/sinkhole && sudo cp sinkhole config.yaml /opt/sinkhole/
sudo cp deploy/sinkhole.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sinkhole
journalctl -u sinkhole -f
```

The unit grants `CAP_NET_BIND_SERVICE` so the unprivileged user can bind `:53`.

### Raspberry Pi specifics

- Cross-compile from a dev box: `GOOS=linux GOARCH=arm64 go build -o sinkhole ./cmd/sinkhole`
  (use `GOARCH=arm GOARM=7` for 32-bit Pi OS).
- **Free port 53:** Raspberry Pi OS / Ubuntu run `systemd-resolved`, which holds
  `:53`. Disable its stub listener:
  ```sh
  sudo sed -i 's/#DNSStubListener=yes/DNSStubListener=no/' /etc/systemd/resolved.conf
  sudo systemctl restart systemd-resolved
  ```
  Then make sure `/etc/resolv.conf` points the Pi itself at `127.0.0.1` *or* an
  upstream — **not** at the sinkhole, to avoid a loop (see below).
- Put the SQLite db and lists on the SD card sparingly; WAL mode is enabled to
  reduce writes, and the query log auto-prunes per `logging.retention`.

## Troubleshooting

**DNS resolution loop / nothing resolves.** The sinkhole's *own* upstreams in
`config.yaml` must be public resolvers (`1.1.1.1`, `8.8.8.8`), never itself or a
router that points back at the sinkhole. Likewise the host's `/etc/resolv.conf`
must not list the sinkhole as its resolver if the sinkhole depends on the host
for name resolution.

**A website is broken / over-blocked (false positive).** Use the dashboard's
domain checker to find which list blocks it, then add the domain to `whitelist`
(or a `regex_rules` allow). Whitelist beats every blocklist.

**Ads still showing.** Many devices/browsers use DoH/DoT (encrypted DNS) that
bypasses your DNS server. Disable "Secure DNS" in the browser, and block outbound
`:853` (DoT) and known DoH endpoints at the router. Also confirm clients actually
use the sinkhole (`nslookup` from the client).

**Port 53 already in use.** Another resolver (`systemd-resolved`, `dnsmasq`,
Internet Connection Sharing on Windows) owns it. Stop it or free the stub
listener as shown above.

**High memory with many lists.** Each unique domain is one map entry (~tens of
bytes). The default Steven Black list (~150k domains) is a few MB — fine even on
a Pi. Disable lists you don't need from the dashboard.

## Development

```sh
go test ./...     # engine, parser, and cache unit tests
go vet ./...
go build ./...
```

## License

MIT.
