# Tests not run

Linux is untested. Nothing is approved for production.

This file lists tests and live checks that were written or already existed, but were not run after the milestone 6 finish and the milestone 7 secrets start on this Mac. An unrun test is not a pass. A feature named here is not verified.

This pass ran `cargo check`, unit tests, and a local restic backup and restore of the sample to-do data. Docker break tests and a live cloud model call were not run.

## Ran on this Mac in this pass

- Live gate: `fixtures/check-vuln` blocked because of Django critical vulnerabilities with a fix, including CVE-2021-35042. Scanners ran. This was not a missing-scanner or memory failure.
- Live gate: `fixtures/check-vuln-fixed` allowed. Warnings did not block.
- Fake `vaulte ask` preview and `--confirm-send` for `examples/todo/versions/v0`. The preview had no passwords, keys, or data files.
- Live todo test, check, confirm, and deploy with a fake `DEMO_SECRET`. The app reported `secret=present` without printing the value. The value was absent from the image, logs, `docker inspect`, ordinary state files, and a later test run.
- Live replace and delete of that fake secret, then redeploy.
- `cargo check --workspace`
- Unit tests: `vaulte-checks`, `vaulte-runner --lib`, `vaulte-ai`
- Local restic backup of stopped sample to-do data, restore into `/tmp/vaulte-restore-todo`, SQLite dump match, live data left untouched
- `restore-live` without `--confirm` refused
- Backup destination inside app data refused
- Leftover decrypted `run-secrets` removed on the next CLI start while the app was not running

## Docker break tests, not run

Milestone 1, `crates/runner/tests/milestone1.rs`:

- `app_still_works_normally`
- B1 to B12 and each control
- `inspect_hardened_settings`

Milestone 2, `crates/runner/tests/milestone2.rs`:

- G1 to G7 and each control
- T1, T2, and the record-mode tests
- `guarded_app_still_works_normally`

Milestone 3, `crates/runner/tests/milestone3.rs`:

- A1 to A9 and each control
- Review, approve, confirm, deploy, and rollback tests

Milestone 4, `crates/runner/tests/milestone4.rs`:

- P1 to P4 and the P1 control
- Sample to-do folder, data survival, confirm, and keep-rules tests
- Documented P5 has no separate test function; it is only described in `docs/BREAK_TESTS.md`

Milestone 5, `crates/runner/tests/milestone5.rs`:

- C1 to C7 and each control
- C8 invalid expiry and its control
- C9 secret added after a clean check and its control
- `confirm_refuses_a_blocked_gate_and_keeps_the_old_version`

## Full scans and live CLI, not run in this pass

- A live check after the 24-hour cache expiry
- A live check after a Trivy database update
- `vaulte review`, `override`, `approve`, `confirm`, `deploy`, `status`, `rollback`, `stop` against the sample to-do app
- Override reminders from a live `status` or `review`
- `vaulte ask` or `vaulte explain` with `--confirm-send` against a real cloud model
- `vaulte accept` against the sample to-do app
- Docker break tests for secret injection
- A Linux deploy that mounts decrypted secrets

## Other hosts and later work, not run

- `scripts/linux-tests.sh` on Linux
- AppArmor and host firewall checks listed in `docs/LINUX_TESTS.md`
- CI workflow
- Milestone 7 WireGuard and HTTPS
- An off-machine restic destination
- Append-only backup storage
- `restore-live --confirm` against live app data
- A real reboot or crash recovery, beyond the leftover-file cleanup on CLI start
- Docker inspect proving the app cannot mount the backup store
- Milestone 8
