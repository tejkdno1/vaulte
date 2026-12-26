# Milestone 1: the box

One Python app, hardened container, isolated internal network, break tests with controls.

Linux is untested. Nothing is approved for production. The Mac results are development results only.

## Runtime image

The fixture uses `gcr.io/distroless/python3-debian13:nonroot`.

That image has no `/bin/sh`, no `pip`, and no `apt`. The app is a standard-library HTTP server, so it starts without a shell or a package manager.

A second fixture uses `python:3.13-slim-trixie` so break test B12 can record what happens when a shell is still in the image.

## What the runner sets

- read-only root filesystem
- user `65532`
- all capabilities dropped
- `no-new-privileges`
- default Docker seccomp
- memory, CPU, and PID limits
- `/tmp` and `/data` as `noexec`, `nosuid`, `nodev` tmpfs
- no Docker socket
- no published ports
- app network: internal, with IPv4 and IPv6 gateway mode `isolated`

## How to run

```
cargo test --workspace -- --test-threads=1 --nocapture
```

Each break test has a matching control that removes the protection and expects the attempt to succeed.

## Not in this milestone

Exit guard, Caddy, WireGuard, checks, AI, secrets, backups, and deploy approval.
