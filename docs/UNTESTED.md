# Tests not run

Linux is untested. Nothing is approved for production.

This file lists tests and live checks that were written or already existed, but were not run on this Mac catch-up. An unrun test is not a pass. A feature named here is not verified.

This pass ran the Mac suite one group at a time: `cargo check`, unit tests, milestone 1 to 5 Docker break tests, and the live CLI checks that can run here. A live cloud model call was not run.

## Ran on this Mac in this pass

- `cargo check --workspace`
- Unit tests: `vaulte-checks` 17, `vaulte-guard` 2, `vaulte-runner --lib` 13, `vaulte-ai` 10
- Live Cursor MCP attach to `vaulte mcp`: list boxes, status, review, traffic, list files, read `app.py`, write and read a temporary file, then remove that file. `.env` stayed hidden.
- Milestone 1 Docker break tests: 26 passed
- Milestone 2 Docker break tests: 20 passed
- Milestone 3 Docker break tests: 18 passed, including rollback after a later code fix
- Milestone 4 Docker break tests: 9 passed, against the HTTPS door on `127.0.0.1:18443`
- Milestone 5 Docker break tests: 19 passed
- Live sample to-do `test`, `check`, `review`, `status`, `override` refusals, `deploy` before approval refused, `confirm`, HTTPS page load, `rollback`, and `stop`
- Live `approve --keep-rules` of the tested digest
- Fake `vaulte ask`, `explain`, and `accept` against a copy of the sample to-do app. The original sample folder stayed unchanged.
- Live fake `DEMO_SECRET` deploy. The app reported `secret=present`. The value was absent from the image, logs, `docker inspect`, and encrypted secret files. The decrypted copy existed only in `run-secrets` while the app was running, and `stop` removed it.
- Live inspect after HTTPS deploy: the app had no host port, Caddy was published on `127.0.0.1` only, the LAN address could not open 18443, the app could not reach `1.1.1.1:443`, Caddy did not open a CONNECT tunnel, approved `example.com` still worked through the guard, and unapproved `example.org` was blocked. App mounts were `/data` and, when a secret was set, read-only `/run/secrets`. Backup paths and the age identity were not mounted.
- Live restic backup of stopped sample to-do data, restore into `/tmp/vaulte-restore-todo`, SQLite dump match, restore without the age identity, restic password, or decrypted secrets
- `restore-live` without `--confirm` refused
- `restore-live --confirm` while stopped replaced live data; the SQLite dump still matched
- Backup and `restore-live --confirm` refused while the app was running
- Backup destination inside app data refused
- `scripts/linux-tests.sh` refused to run on this Mac
- WireGuard handshake between two containers. This Mac's default route was left unchanged. No host UDP 51820 listener.
- A Trivy database download was attempted. The database was already current until 2026-12-27, so the stamp did not change.

## Failed, then fixed, then re-run

- Milestone 3 rollback failed because a previous digest's check cache was not reused. After the gate used that digest's own cache, milestone 3 passed.
- Milestone 4 still expected HTTP on port 18080 after deploy moved to HTTPS on 18443. The tests were updated to HTTPS without dropping the original assertions. Milestone 4 then passed.
- Milestone 5 first run: 12 passed, 7 failed. A failed check could be replaced by an older successful cache for the same digest, so C4 allowed a deploy that should have been blocked. Later failures followed from leftover port 18443. After a failed check stayed failed, C4 passed and the full milestone 5 suite passed.
- Live `rollback` to a missing previous image refused, but it had already rewritten `approved.json`. After the fix, a missing previous image left the current approval and running digest unchanged. A later live rollback from v1 back to v0 succeeded.

## Docker break tests

Milestone 1 to 5 Docker break tests were run on this Mac in this pass. A Mac pass is still a development result only.

## Full scans and live CLI, not run in this pass

- A live check after the 24-hour cache expiry. The latest checks in this pass are still inside that window.
- A live check after a real Trivy database update. The download left the current database stamp unchanged.
- Override reminders from a live `status` or `review` of the sample to-do app. That app had no serious finding, so a live override could not be recorded. Override allow, refuse, and reminder text were covered by the milestone 5 Docker tests and the unit tests.
- `vaulte ask` or `vaulte explain` with `--confirm-send` against a real cloud model. This Mac used `VAULTE_AI_PROVIDER=fake` and had no API key.
- Separate Docker break-test functions for secret injection. The live fake-secret deploy above was run instead.
- A Linux deploy that mounts decrypted secrets

## Other hosts and later work, not run

- `scripts/linux-tests.sh` on Linux
- AppArmor and host firewall checks listed in `docs/LINUX_TESTS.md`
- CI workflow
- Public HTTPS on ports 80 and 443, a real domain, and a public CA certificate
- Host WireGuard on Linux, admin bound only to the WireGuard address, and a client on another machine
- An off-machine restic destination
- Append-only backup storage
- A real reboot or crash recovery, beyond leftover `run-secrets` cleanup on stop and CLI start
- Milestone 8
- Live Claude Code attached to `vaulte mcp`. Cursor did attach and call the Vaulte tools on this Mac.
- A container break test that tries to mount `.vaulte/memory` from inside a box. Host path checks ran.
- A live app-to-app link path. This step stores link records only.
- Cross-box AI questions.
