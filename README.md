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
- `docs/LINUX_TESTS.md` — what must be tested on Linux
- `docs/UNTESTED.md` — tests and live checks that have not been run
- `examples/todo/` — the milestone 4 sample to-do app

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
cargo test -p vaulte-ai -- --test-threads=1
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
