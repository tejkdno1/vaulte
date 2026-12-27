# Vaulte

A guarded box for one self-hosted app.

You bring the app and say, in plain language, what you want deployed. The system reads the app, asks only what it cannot work out, adapts it to run inside the box, tests it, shows a plain summary, and deploys only after you approve. While it runs, anything you did not approve is blocked and explained.

**Promise:** Nothing goes live with a serious problem we can detect unless you knowingly allow it, and the running app can only reach what you approved.

This product is not unhackable. Containers share a kernel. A determined attacker, a host compromise, or a bug in Docker itself can still break out. The design raises the cost of common mistakes and common attacks, and it fails closed when a guard is down.

## Who it is for

A developer who hosts their own app and is not a security specialist.

## What it does not cover

Say these openly, every time:

- Stolen passwords used normally, and flaws in the app's own business logic.
- Large DDoS attacks. Those need an upstream provider.
- Someone who controls the host machine.
- Compromise of the box itself. Parked for later. Assumptions are written in `THREAT_MODEL.md`.
- Apps that cannot run in a Linux container.
- Blocking every program an attacker might run after they already control the app process. See `THREAT_MODEL.md`.
- Windows, for now.
- Native Windows containers.

## Status

Milestone 7: secrets, backups, localhost HTTPS, and a container WireGuard check started on this Mac with fake data. A real domain and a Linux WireGuard door are not proven.

Linux is untested. Nothing is approved for production.

A Mac pass is a development result only. Production claims wait for a Linux pass of the matching tests.

Owner decisions so far:

- Production: Linux only
- Development: macOS
- Windows: later
- License: decide at release
- Name: Vaulte
- Linux test run: skipped for now
- Production approval: none

Read next:

- `THREAT_MODEL.md` — who we defend against, what we assume, what we do not claim
- `docs/ARCHITECTURE.md` — components, networks, deploy and runtime flows
- `docs/DESIGN.md` — repo layout, platform limits, crate plan, risks
- `docs/BREAK_TESTS.md` — tests that try to violate a security rule
- `docs/MILESTONE_1.md` — the box
- `docs/MILESTONE_2.md` — the exit guard
- `docs/MILESTONE_3.md` — test, review, approve, deploy, rollback
- `docs/MILESTONE_4.md` — sample app updates
- `docs/MILESTONE_5.md` — checks and gate
- `docs/MILESTONE_6.md` — AI agent
- `docs/MILESTONE_7.md` — secrets, backups, HTTPS, and WireGuard
- `docs/COORDINATION.md` — memory between boxes. Links stay closed until you approve them later
- `docs/LINUX_TESTS.md` — what must be tested on Linux
- `docs/UNTESTED.md` — tests and live checks that have not been run
- `examples/todo/` — the milestone 4 sample to-do app

## Get the source

```
git clone https://github.com/tejkdno1/keepstead.git vaulte
cd vaulte
cargo build -p vaulte
```

Boxes, approvals, secrets, keys, and memory stay on the machine that runs Vaulte. They live in `.vaulte/` and in the host key folder. They are not part of this repository.

## Supported hosts

Production is a Linux server with Docker Engine 28 or later.

macOS with Docker Desktop is for development. The same Linux containers and break tests run there. A control is claimed for production only after it passes on Linux.

Linux is untested. Nothing is approved for production.

Windows comes later.

## Run the tests

On this small Mac, run one group at a time:

```
cargo check --workspace
cargo test -p vaulte-checks -- --test-threads=1
cargo test -p vaulte-guard --bin vaulte-guard -- --test-threads=1
cargo test -p vaulte-runner --lib -- --test-threads=1
cargo test -p vaulte-runner --lib memory -- --test-threads=1
cargo test -p vaulte-ai -- --test-threads=1
cargo test -p vaulte --test stage1 -- --test-threads=1
cargo test -p vaulte --test mcp -- --test-threads=1
cargo test -p vaulte-runner --test milestone1 -- --test-threads=1
cargo test -p vaulte-runner --test milestone2 -- --test-threads=1
cargo test -p vaulte-runner --test milestone3 -- --test-threads=1
cargo test -p vaulte-runner --test milestone4 -- --test-threads=1
cargo test -p vaulte-runner --test milestone5 -- --test-threads=1
```

The unrun list is in `docs/UNTESTED.md`. The full suite still needs Docker and the scanner images:

```
scripts/install-scanners.sh
```

## Open the terminal interface

From this folder, with a real terminal:

```
cargo run -p vaulte
```

Or after `cargo build -p vaulte`:

```
./target/debug/vaulte
```

That opens the home screen. Arrow keys, Enter, and Esc work. The input line accepts `/status`, `/review`, `/traffic`, `/help`, and `/quit` with no API key. Questions wait until AI is set up. After that, a question is previewed first. Type `/send` only after you have read the preview. Approving an update or starting the approved version needs you to choose Approve or Start, then type `APPROVE`. `NO_COLOR=1` turns colour off.

The same owner actions also stay available on the CLI.

## Connect Cursor or Claude Code

Coding agents can talk to Vaulte over MCP. This does not need `VAULTE_AI_API_KEY`. Build the binary first, because compile output on stdout would break the MCP connection:

```
cargo build -p vaulte
```

Cursor reads `.cursor/mcp.json`. Claude Code reads `.mcp.json`. Both start:

```
./target/debug/vaulte mcp
```

from this folder. Build the binary before the agent connects.

The agent can list boxes, read status, review, traffic, one box's memory, and app source, and change files in the recorded app folder. Secrets, `.env` files, data, and logs stay hidden. The agent can request a link. It cannot confirm, approve, deploy, override, or change rules. After a file change, you still test, review, and type `APPROVE` before anything goes live.

## Memory

Vaulte keeps one authenticated memory on the host. Boxes cannot read or write it. Show one box with `vaulte memory`. A coding agent with a shell on this Mac can still act as you; a typed confirm word does not stop that. Link records can be stored, but no path between boxes is open yet. Design notes are in `docs/COORDINATION.md`.

## Try the sample to-do app

Docker must be running. From this folder:

```
cargo run -p vaulte -- stop
cargo run -p vaulte -- test --app examples/todo/versions/v0
cargo run -p vaulte -- review
```

Copy the tested image digest, then:

```
cargo run -p vaulte -- approve --digest sha256:PASTE_DIGEST_HERE --accept-learned
cargo run -p vaulte -- deploy
```

Open https://127.0.0.1:18443 with the local test certificate.

Updates with no new destinations use `cargo run -p vaulte -- confirm` after the test. The exact commands for the five updates are in `examples/todo/README.md`.
