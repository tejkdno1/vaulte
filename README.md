# keepstead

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

Milestone 1: the box. One Python fixture runs in a hardened container on an isolated internal network. Break tests B1 to B12 each have a control that removes the matching protection.

There is no exit guard yet. In this milestone, "cannot reach the internet" means the app network has no route out.

Owner decisions so far:

- Production: Linux only
- Development: macOS
- Windows: later
- License: decide at release
- Name: keepstead

Read next:

- `THREAT_MODEL.md` — who we defend against, what we assume, what we do not claim
- `docs/ARCHITECTURE.md` — components, networks, deploy and runtime flows
- `docs/DESIGN.md` — repo layout, platform limits, crate plan, risks
- `docs/BREAK_TESTS.md` — tests that try to violate a security rule
- `docs/MILESTONE_1.md` — what this milestone built and how to run it

## Supported hosts

Production is a Linux server with Docker Engine 28 or later.

macOS with Docker Desktop is for development. The same Linux containers and break tests run there. A control is claimed for production only after it passes on Linux.

Windows comes later.

## Run the milestone 1 tests

Docker must be running. Then:

```
cargo test --workspace -- --test-threads=1 --nocapture
```
