# Architecture

Plain-language design. Product name: `Vaulte`.

## Picture

```
                         owner laptop
                              |
                         WireGuard
                              |
                              v
Internet users --> Caddy (public door) --> app container
                                              |
                                              |  internal network only
                                              v
                                         exit guard -----> approved hosts
                                              |
                                         DNS answers

Owner CLI --> runner --> Docker Engine
                 |
                 +--> checks (Trivy, Semgrep, settings)
                 +--> test run + behaviour record
                 +--> event history (app cannot reach)
                 +--> secrets (age)     [milestone 7]
                 +--> backups (restic)  [milestone 7]
                 +--> AI copy of project [milestone 6]
```

The app never sits on a network that has a default route to the internet. Caddy and the exit guard each have one foot on the internal network and one foot on a network that can reach the outside. The app has only the internal foot.

## Components

### CLI

Commands: `init`, `check`, `test`, `review`, `approve`, `confirm`, `override`, `deploy`, `status`, `rollback`.

The CLI is the owner interface. It talks to Docker, reads and writes local state, and prints plain summaries. It is the only component that can apply an approval.

Early milestones can run the CLI on the same machine as Docker. A remote owner path comes with WireGuard.

### Runner

The runner drives Docker through the API.

For the app container it always sets:

- read-only root filesystem
- non-root user
- all capabilities dropped
- `no-new-privileges`
- the default Docker seccomp profile, or a tighter profile we publish
- memory, CPU, and PID limits
- writable mounts only where the app needs data, and those mounts are `noexec`, `nosuid`, `nodev`
- no Docker socket
- no privileged mode
- no host network, host PID, or host IPC
- restart policy that does not attach the app to the default bridge
- runtime image that copies in the app and its runtime, and leaves out a shell, extra interpreters, compilers, and package managers when the app still starts

Writable scratch space is a tmpfs with the same `noexec` flags.

The runner refuses to start a container whose inspect output does not match the approved digest and the approved settings.

Default seccomp and AppArmor do not decide which programs inside the image may run. See the process rules in `THREAT_MODEL.md`.

### Exit guard

A small proxy we run as its own container.

- The app network is Docker `internal` with gateway mode `isolated` on IPv4 and IPv6. It has no masquerade, no route out, and no host address on the bridge.
- A plain `internal` network is not enough. Docker still puts an address on the bridge, and host services listening on all interfaces can answer there.
- The app's DNS is the guard. On an internal network, Docker's embedded DNS can still answer names of containers on that network. External names must not be forwarded. Older engines leaked those queries through the host resolver; production requires a patched engine, and break tests B3 and B4 must prove the leak is gone.
- The guard answers only approved names. It does not forward an unapproved query upstream.
- HTTP and HTTPS go through the proxy. The proxy allows an approved host and port, resolves the name itself, and then connects to the resolved address only if that address is public and still matches the approval.
- Raw IP connections are blocked unless the owner approved an explicit forward.
- Non-HTTP services need an explicit approved forward, for example `db.example:5432`.
- Cloud metadata addresses, loopback, link-local, and private ranges are blocked even if a hostname resolves to them.
- Record mode logs every attempted destination and still blocks metadata, private ranges, and raw IPs unless those were approved for the test.
- Enforce mode allows only the approved set.

If the guard process stops, the app still has no default route. That is the fail-closed property. A host firewall is a second layer on Linux, not the first.

IPv6 is disabled on the app network until the guard enforces the same policy for IPv6.

### Public door

Caddy terminates HTTPS, applies request size limits, rate limits, and a small set of request filters, then proxies to the app on the internal network.

Caddy needs a path to the internet for certificates. The app does not share that path.

On this Mac, a deploy publishes Caddy on `127.0.0.1:18443` with a local test certificate. The app container itself stays unpublished on the isolated network. Caddy proxies inbound browser traffic to the app. It does not give the app a new way out. Public certificates and ports 80 and 443 wait for a real domain on Linux.

### Private door

Plain WireGuard. We do not write a VPN.

- Linux production: kernel WireGuard on the host, or a dedicated WireGuard container that is part of the control plane. That container may hold `NET_ADMIN`. The app container never does.
- macOS development: keys and a container handshake only. This Mac's network and firewall stay unchanged unless the owner asks.
- Windows: later.
- Add device shows a QR code. Remove device revokes that peer.
- Admin functions bind only to the WireGuard address.

### Watchers

No AI.

- Traffic watcher: destinations, blocks, DNS questions
- Log watcher: app stdout and stderr, with secret redaction
- Process watcher: unexpected processes inside the app container, as far as Docker and `/proc` allow from outside
- Backup watcher: last success, last restore test, storage errors

Watchers write to the event history. They do not change rules.

### Checks

- Trivy: libraries and the built image
- Semgrep: source
- Our settings checks: published ports, privileged flags, secret files, bind address, debug modes, public database ports

A check that cannot run is a failed check.

### Gate

- Serious: exposed secret, critical vulnerability with a fix available, public database. Block.
- Smaller findings: warn.
- Override: owner only, explicit confirmation, written reason, expiry date, reminders.
- Rules and tests stay as strict as written. A pass is never bought by weakening them.

### AI agent

One agent, two modes: Builder and Explainer.

- Builder reads a copy of the project, asks questions, and proposes diffs.
- Explainer turns a block or a finding into plain language.
- Provider is pluggable: local Ollama, or a cloud API.
- Everything except adaptation and explanation works without AI.
- Model output must match a strict schema. Extra keys are dropped. Text is never executed.
- Code, logs, and traffic may contain instructions. Those instructions are ignored.

### Secrets

Each app gets only its own secrets, encrypted with age. Runtime injection happens at container start. Secrets are not written into the image, the event history, or an AI prompt.

### Backups

restic snapshots of stopped app data. Restore tests write into a separate folder. The recovery key stays off the machine. The app has no backup credentials and no delete right on the backup store. A local folder on this Mac is for testing only. It is not append-only storage. Production backups need a destination off the machine.

### Records

Append-only event history on a path the app cannot mount. Each event includes time, kind, digest, rule hash, and a redacted reason.

## Networks

| Network | Internal? | Members | Purpose |
|---|---|---|---|
| `app-internal` | Yes, isolated gateway | app, Caddy, exit guard | App has no route out and no path to the host |
| `door-public` | No | Caddy | HTTPS and ACME |
| `guard-egress` | No | exit guard | Approved outbound only |
| `admin-wg` | Host or dedicated | WireGuard | Owner admin path |

The app is never attached to `door-public`, `guard-egress`, the default bridge, or the host network.

macOS development still runs these networks inside Docker Desktop. `host.docker.internal` and Desktop gateway ranges stay blocked. Production claims require a Linux pass. See `docs/DESIGN.md` and `docs/BREAK_TESTS.md`.

## Deploy flow

1. `init` — point at the app and record the owner's intent in plain language.
2. Analyse — detect language, start command, listen port, and obvious services. Ask only what cannot be worked out.
3. Propose — show a diff that adapts the app to the box. The original tree stays unchanged until the owner accepts the diff.
4. `check` — Trivy, Semgrep, settings. Serious findings block.
5. `test` — build the image, start a test box, record behaviour, run the milestone tests.
6. `review` — plain summary: image digest, approved destinations, warnings, remaining risks.
7. `deploy` — owner approval, then production starts that digest and those rules.

Every update takes the same path. If the update is blocked, the old version keeps running.

## Runtime flow

1. A user hits Caddy.
2. Caddy forwards to the app.
3. The app may open a connection only to the exit guard.
4. The guard allows or blocks, and writes the decision.
5. The owner uses `status` and `logs` to see blocks, `pause` to stop public traffic, and `rollback` to return to the previous approved digest.

## Pause and rollback

`pause` is owner-only. It stops the public door from sending new traffic to the app. The app container may keep running so the owner can inspect it. Unpausing is also owner-only.

`rollback` starts the previous approved digest and its matching rules. It does not rebuild from a moving tag.

## State on disk

Linux:

```
/var/lib/vaulte/
  apps/<name>/
    intent.json
    approved.json          # digest, rule hash, destinations
    history/               # append-only events
    data/                  # app writable volume
  secrets/                 # age ciphertext
/etc/vaulte/
  config.toml
```

macOS development uses the same layout under the user's application-data directory. The app mounts only `data/` and its own injected secrets. On every host, the app does not mount `history/`, other apps, or the Docker socket.

## What later milestones add

| Milestone | Adds |
|---|---|
| 1 Box | Hardened runner and break tests B1 to B12, including DNS exfiltration and host reach |
| 2 Exit guard | Record and enforce, break tests G1 to G7 |
| 3 Test and approve | Behaviour record, digest deploy, rollback |
| 4 Measure | Real app, several updates, interruption count |
| 5 Checks and gate | Trivy, Semgrep, settings, override records |
| 6 AI agent | Questions, diffs, explanations, injection tests |
| 7 Edges | WireGuard, HTTPS, secrets, backups |
| 8 Release | Install, uninstall, docs, signed releases |
