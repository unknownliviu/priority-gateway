# priority-gateway

A small reverse proxy for a local LLM server that you share with other people
over [Tailscale](https://tailscale.com). The server can only run a few requests
at once; the gateway decides who gets the next free slot, you (the **owner**) or
your **guests**, and keeps guests away from the server's admin routes.

It works in front of llama.cpp's `llama-server`, Ollama, KoboldCpp, or any
server speaking the OpenAI, Anthropic, llama.cpp or Ollama HTTP APIs on a
loopback port.

## What it does

- **Scheduling.** At most `parallelism` requests reach the server at once; the
  rest wait in the gateway, one queue per side. Two modes, switchable while
  running: owner first (`priority`), or half the slots each (`fair`).
- **Identity from Tailscale.** Each peer is classified by asking the local
  `tailscaled` who owns the connecting address. Client headers are never
  trusted; forwarding headers are stripped.
- **Guest tokens.** When `guest_tokens` is set, a non-owner peer must also
  present one of its tokens (`Authorization: Bearer <token>` or
  `x-api-key`) or every proxied route answers 401. With
  `upstream_api_key` set, the gateway replaces the client's credential
  with the server's key before forwarding, so guests never hold it.
  Empty `guest_tokens` keeps the historical behaviour: Tailscale
  identity alone classifies guests.
- **Guest limits.** Guests reach only generation and model-description routes,
  their output length is capped, and each remote device has a connection limit.
- **Owner protection.** A request from this machine that carries a foreign
  `Origin` or a `Host` that is not this machine is refused, so a web page in
  your browser cannot drive the model (or the gateway's controls) as you.
- **Behaves under load.** Responses stream as they arrive; a client that stops
  reading its answer is cut off and its slot freed; on restart, open and queued
  requests finish first, and with systemd socket activation new clients wait in
  the kernel queue instead of being refused.

## Requirements

- Linux.
- Rust (stable, 2021 edition) to build.
- Tailscale, to serve other devices. Without it the gateway still works for
  clients on this machine.
- `bash`, `curl` and `jq` for the helper scripts; `journalctl`/`systemctl` for
  `guest-watch`.

## Quick start

```sh
cargo build --release
cp config.example.toml config.toml   # set upstream and parallelism
./target/release/priority-gateway config.toml
```

Then point your clients at the gateway (`http://127.0.0.1:8081` by default)
instead of at the server. Logs go to stderr; set `RUST_LOG=debug` for more.

## Configuration

[`config.example.toml`](config.example.toml) lists every setting with its
default and what it does. Only `listen` and `upstream` are required. The ones
to look at first:

| Setting | What to set it to |
| --- | --- |
| `listen` | Loopback, plus this machine's Tailscale addresses (`tailscale ip`) to serve the tailnet. |
| `upstream` | The server, `http://127.0.0.1:<port>`. Must be a loopback IP literal. Make the server itself listen on loopback only, or clients can go around the gateway. |
| `parallelism` | Exactly the server's slot count (llama.cpp `--parallel`). Higher and the server queues requests itself, first come first served, so priority is lost. Can also be changed live with [`scripts/gateway-parallelism`](scripts/gateway-parallelism). |
| `mode` | `priority` or `fair` (see below). |
| `min_owner_reserve` | Owner slots held back from guest borrowing in `fair` mode (default `1` when `parallelism >= 2`, `0` otherwise). |
| `owner_logins`, `owner_node_names`, `guest_node_names` | Who counts as the owner (see below). |
| `guest_max_output_tokens` | The longest answer a guest may ask for. |

The config is checked at start; the gateway exits with a message naming the bad
setting.

## Modes

- **priority** (default): the owner takes every free slot first. Guests run
  only when no owner request is running or waiting and `idle_hold_secs` (45)
  have passed since the owner's last request finished, so a guest does not slip
  in between two of your requests.
- **fair**: owner and guests each get half the slots; the owner gets the odd one.
  When one side has nothing queued and has neither started nor finished a
  request for `lend_after_secs` (5), its unused share is lent to the other side,
  except that up to `min_owner_reserve` owner slots (default `1` when
  `parallelism >= 2`) are held back from guest borrowing so the owner can return
  without waiting for a full guest burst to drain. An actively running owner is
  not stripped of its share. The loan comes back with the next request that
  finishes. Needs `parallelism >= 2`; with 1 the gateway warns and runs in
  priority mode.

Running requests are never cancelled when a slot changes hands; only who gets
the next free slot changes.

Switch mode or adjust `parallelism` while running with
[`scripts/gateway-mode`](scripts/gateway-mode) and
[`scripts/gateway-parallelism`](scripts/gateway-parallelism):

```sh
scripts/gateway-mode                 # print the mode
scripts/gateway-mode fair            # or: priority, toggle
scripts/gateway-parallelism          # print current parallelism
scripts/gateway-parallelism 4        # update live and persist to config.toml
scripts/gateway-parallelism --no-persist 4   # update live only (e.g. ExecStartPost)
```

Updates take effect at once and (unless `--no-persist` is passed) are written
atomically back to the config, so they survive a restart. Both scripts find the
gateway at `PRIORITY_GATEWAY_URL` (default `http://127.0.0.1:8081`) and the
config at `PRIORITY_GATEWAY_CONFIG` (default
`~/.config/priority-gateway/config.toml`). Changing settings needs the control
token the gateway writes at each start to
`$XDG_RUNTIME_DIR/priority-gateway/control-token` (mode 0600, so only your user
can change them); if that directory is not writable the gateway starts anyway
with live updates turned off.

## Owner and guests

A peer is the owner if:

1. it connects from loopback or one of this machine's own Tailscale addresses,
   or
2. Tailscale says the connecting device is:
   - not listed in `guest_node_names`, and
   - listed in `owner_node_names`, **or** logged in as the same Tailscale user
     as this machine, **or** logged in as one of `owner_logins`.

Everyone else is a guest: devices shared into your tailnet from other accounts,
tagged devices you did not list, and any peer whose lookup fails. Lookups are
cached for 10 minutes.

Node names are MagicDNS names. A short name (`laptop`) means that name in this
tailnet, so a device shared in from another tailnet cannot match it whatever
hostname it reports; a name with dots is matched as a full MagicDNS name
(`laptop.tailXXXX.ts.net`).

- `guest_node_names` demotes devices that log in with your account, for example
  a family member's laptop.
- `owner_node_names` promotes devices that have no user, such as tagged servers.

With `tailnet_only = true` (default) the gateway drops any connection that is
not from loopback, 100.64.0.0/10 or fd7a:115c:a1e0::/48. If `tailscaled` is
unreachable, every non-loopback peer is a guest until it comes back.

## What guests can reach

The server behind the gateway usually has no API key, and some of its routes
show every prompt and answer or load and unload models. Guests get only:

- generation: `/v1/chat/completions`, `/v1/completions`, `/v1/messages`,
  `/v1/messages/count_tokens`, `/v1/responses`, `/chat/completions`,
  `/completions`, `/completion`, `/tokenize`, `/detokenize`, `/apply-template`,
  `/api/chat`, `/api/generate`, `/api/v1/generate`,
  `/api/extra/generate/stream`, `/api/extra/tokencount`
- model descriptions: `/models`, `/v1/models`, `GET /models/<id>`,
  `GET /v1/models/<id>`, `/api/tags`, `/api/show`, `/api/version`,
  `/api/v1/models`, `/api/extra/version`, `/version`, `/props`, `/v1/props`,
  `/health`, `/healthz`

Anything else gets 404, is logged as `refused: route not open to guests`, and
is counted in `refused_guest_route`. If a guest's client breaks, look for that
line: it names the route the client needed.

Some cheap non-GPU reads and metadata/UI routes skip the inference queue so a
health poll, token count, or owner dashboard tab never takes a GPU slot:
`GET /health`, `/healthz`, `/props`, `/v1/models`, `/v1/models/<id>`,
`/models`, `/models/<id>`, `/v1/messages/count_tokens`, `/tokenize`, and
owner-only diagnostics/UI routes (`/metrics`, `/slots`, `/web/*`, etc.).
Identity, guest route allowlists, and browser `Origin`/`Host` checks run before
bypass dispatch, so guests can only reach the routes listed above (never
`/slots` or `/metrics`).

**Output cap.** If a guest's generation asks for more than
`guest_max_output_tokens` (65536), or for a zero, negative, non-numeric, or
null limit, the limit is lowered to the cap. If the request names no limit for
that route, the cap is added in the field that route uses (`max_tokens`,
`max_output_tokens`, `n_predict`, `max_length`, or Ollama's
`options.num_predict`). When the cap is enabled (`> 0`), compressed guest
generation bodies (`Content-Encoding`) are refused with 415 and malformed or
non-object JSON payloads are refused with 400. This stops a reply that never
ends from holding a guest slot until the context is full. Set it to 0 to turn
the cap off. The owner is never capped.

## Guest status page

Guests can check whether a slot is free before sending a request:

- `GET /gateway/queue.html` — a plain page that polls the queue and says
  "A slot is free" or "Busy". Guests paste their guest token on the page;
  it stays in the browser tab and is only sent to `/gateway/queue`.
- `GET /gateway/queue` — JSON with only guest-relevant counts: `mode`,
  `parallelism`, `inflight_guest`, `inflight_owner`, `guest_waiting`,
  `guest_queue_limit`, `busy`, `owner_idle_secs`, `idle_hold_secs`, and
  `guest_max_output_tokens`. Guests need a valid `guest_tokens` entry
  (`Authorization: Bearer <token>`, when configured); the owner needs
  none. It never exposes `/gateway/status`'s counters or identities.

## Status and logs

```sh
curl -s http://127.0.0.1:8081/gateway/status | jq
```

This only answers loopback clients. It shows the mode, `parallelism`,
`min_owner_reserve`, queue limits (`owner_queue_limit`, `guest_queue_limit`),
requests in flight and waiting per side, how long each in-flight request has
run (`inflight_ages`), open connections, and counters: admitted, rejected
because the queue was full, upstream errors, `client_stalls`, guest outputs
capped, refused guest routes and refused web pages.

The log has one line per admitted and finished request, with the peer address,
its role, the path, how long it waited and how long it ran. Request and
response bodies are never logged. Repeated refusals are rate-limited so a peer
cannot flood the journal.

A full queue gets 429, a dead upstream 502, an upstream timeout 504, and an
owner request from a web page or under a foreign `Host` 403.

## Running as a systemd user service

```sh
cargo build --release
install -Dm755 target/release/priority-gateway ~/.local/bin/priority-gateway
install -Dm600 config.example.toml ~/.config/priority-gateway/config.toml
$EDITOR ~/.config/priority-gateway/config.toml

mkdir -p ~/.config/systemd/user/priority-gateway.service.d
cp systemd/priority-gateway.service systemd/priority-gateway.socket ~/.config/systemd/user/
cp systemd/priority-gateway.service.d/*.conf ~/.config/systemd/user/priority-gateway.service.d/
$EDITOR ~/.config/systemd/user/priority-gateway.socket   # same addresses as `listen`

systemctl --user daemon-reload
systemctl --user enable --now priority-gateway.socket priority-gateway.service
```

To keep it running when you are not logged in: `loginctl enable-linger $USER`.

What the files do:

- [`priority-gateway.service`](systemd/priority-gateway.service) runs the
  binary with a hardened sandbox (read-only home and system, no capabilities).
- [`priority-gateway.socket`](systemd/priority-gateway.socket) holds the
  listening sockets open across restarts. `FreeBind=yes` lets it bind the
  Tailscale addresses before Tailscale is up. When the gateway is started this
  way it serves the sockets systemd passes and warns if they differ from
  `listen`.
- [`socket.conf`](systemd/priority-gateway.service.d/socket.conf) ties the
  service to the socket and gives it 200 s to stop, enough for `drain_secs`
  (180).
- [`control.conf`](systemd/priority-gateway.service.d/control.conf) gives the
  service a writable `$XDG_RUNTIME_DIR/priority-gateway` for the control token,
  which the sandbox would otherwise make read-only.

`systemctl --user restart priority-gateway` is graceful: the gateway stops
accepting, finishes every open and queued request (up to `drain_secs`), then
exits. Clients that connect in the meantime wait in the socket's backlog and
are served by the new process, so a busy restart can make them wait as long as
the longest running request. Check for `drained` in
`journalctl --user -u priority-gateway`.

Without socket activation, install only the service file (no socket unit, no
`socket.conf`). The gateway then binds `listen` itself, so the Tailscale
addresses must exist when it starts.

## guest-watch

[`scripts/guest-watch`](scripts/guest-watch) is a small watchdog for when you
share the model with someone. It polls the gateway and exits with a one-line
reason as soon as guests look stuck: a guest queued too long with none
admitted, a request in flight for too long, the gateway counting more requests
in flight than the server is running, repeated guest failures in the journal,
or the gateway gone (a graceful restart is waited out). Run it in a terminal or
from anything that notifies you when a command exits.

```sh
cp scripts/guest-watch.conf.example scripts/guest-watch.conf   # set GUEST_PEERS
scripts/guest-watch
```

It defaults to llama.cpp's `/slots` for the server-side count. See
[`guest-watch.conf.example`](scripts/guest-watch.conf.example) for other
servers and for the thresholds.

## Security notes

- Guests are limited to the routes above, but the prompts they send there still
  run. Share only with people you trust with your hardware.
- The gateway only refuses a non-loopback `upstream`. Make sure the server
  itself listens on loopback only.
- The gateway trusts whatever answers on the upstream port. On a machine shared
  with other local users, someone else could take that port while your server
  is down.
- Mode/parallelism updates and `/gateway/status` answer loopback clients only
  (with `Host` and `Origin` checks), and updates also need the control token.

## Tests

```sh
cargo test
```

One test talks to the real `tailscaled` and is skipped when
`/run/tailscale/tailscaled.sock` does not exist.
