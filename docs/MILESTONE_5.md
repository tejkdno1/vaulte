# Milestone 5: checks and gate

Linux is untested. Nothing is approved for production.

This finish ran `cargo check` and unit tests only. Docker break tests and full scans were not run. See `docs/UNTESTED.md`. Do not treat this milestone as verified on this Mac until those tests run.

## What runs

- Settings checks on the app folder: secret files, debug modes, bind address, privileged flags, and public database ports.
- Trivy 0.77.0 as a Linux container: libraries and the built image.
- Semgrep 1.190.0 as a Linux container: source, with local rules.
- A check that cannot run counts as failed.

Scanners run one at a time. They are Linux images for x86_64 and ARM. Nothing here is macOS-only.

## Gate

- Serious: exposed secret, critical vulnerability with a fix available, public database. Block.
- Smaller findings: warn.
- Override: owner only, explicit confirmation, written reason, and a real `YYYY-MM-DD` expiry date. Overrides apply only to serious findings.
- `status` and `review` remind you when an override is close to expiry or already expired.
- Settings checks run again even when scanner results are cached, so a secret file added later is still seen.
- Cached scan results expire after 24 hours and must match the exact image digest and the Trivy database stamp.
- Deploy and confirm refuse a blocked gate. The old version stays running.

## Install the scanners

This Mac had 8 GB RAM and little free disk. Tell the owner the disk and memory need before installing.

```
scripts/install-scanners.sh
```

On this Mac the measured sizes were:

- Trivy image: about 60 MB
- Trivy vulnerability database: 1.9 GB unpacked
- Semgrep image: about 440 MB compressed, 460 MB recorded by Docker
- Trivy scan memory cap: 1 GB
- Semgrep scan memory cap: 2 GB, one job

## Try it

```
cargo run -p vaulte -- test --app examples/todo/versions/v0
cargo run -p vaulte -- check
cargo run -p vaulte -- review
```

A serious finding blocks deploy until you fix it or record an override:

```
cargo run -p vaulte -- override --finding FINDING_ID --reason "why you accept this" --expires 2026-12-31 --confirm
```

## Linux

See `docs/LINUX_TESTS.md` and `scripts/linux-tests.sh`.
