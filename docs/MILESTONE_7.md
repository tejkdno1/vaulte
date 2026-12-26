# Milestone 7: secrets and backups

Linux is untested. Nothing is approved for production.

This start covers secrets and restic backups. WireGuard and HTTPS are not started.

## What secrets do

Each app gets its own age identity and its own encrypted files. The `age` 1.4.0 tool does the cryptography.

Secret values are read from stdin. They are not taken as command arguments, not printed, and not written into the image, the event history, or an AI prompt.

Test runs do not inject production secrets. Deploy decrypts them at container start and mounts them read-only at `/run/secrets`. Stop deletes the decrypted copies. The CLI also deletes leftover decrypted copies after a crash or reboot, when the app container is no longer running.

The age identity is stored apart from the ciphertext:

`~/Library/Application Support/Vaulte/identities/<app-key>/age-identity`

Encrypted secrets stay in `.vaulte/<app>/secrets/`.

A secret file left in the app folder is still a serious check finding.

Someone with a full copy of this disk can read the secrets, because both the identity and the ciphertext are on this Mac until you export the identity. FileVault helps if the Mac is lost or stolen while switched off or locked out.

## What backups do

The `restic` 0.20.0 tool stores snapshots. Backups run only while the app is stopped, so the copy is not taken mid-write. SQLite files are copied with `sqlite3 .backup`.

The snapshot includes app data and encrypted secrets. It does not include the age identity, the restic password, or decrypted `run-secrets`.

The app container mounts only `/data` and `/run/secrets`. It has no path to the backup repository or the restic password.

A local folder on this Mac is for testing only. It is ordinary storage. It is not append-only. If this Mac dies, that test folder dies with it. Real backups need a destination off this machine, such as separate storage from a VPS provider or another cloud. Set that destination with `--dest` or `VAULTE_BACKUP_DEST`.

Restore writes into a separate folder and verifies the files. Live data is left untouched. Overwriting live data needs `restore-live --confirm`, and the app must be stopped.

## Commands

```
read -rs SECRET_VALUE
printf '%s' "$SECRET_VALUE" | cargo run -p vaulte -- secret-set --app examples/todo/versions/v0 --name DEMO_SECRET
unset SECRET_VALUE
cargo run -p vaulte -- secret-list --app examples/todo/versions/v0
cargo run -p vaulte -- secret-delete --app examples/todo/versions/v0 --name DEMO_SECRET --confirm
cargo run -p vaulte -- secret-identity-path --app examples/todo/versions/v0
cargo run -p vaulte -- secret-export-identity --app examples/todo/versions/v0 --out /path/off/this/mac/todo.age-identity
```

Replace a secret by running `secret-set` again with the same name, then redeploy.

Do not paste a secret into chat.

```
cargo run -p vaulte -- stop
cargo run -p vaulte -- backup --app examples/todo/versions/v0
cargo run -p vaulte -- restore --app examples/todo/versions/v0 --out /tmp/vaulte-restore-todo
cargo run -p vaulte -- backup-paths --app examples/todo/versions/v0
```

Use a different `--dest` when the repository lives off this Mac:

```
cargo run -p vaulte -- backup --app examples/todo/versions/v0 --dest /path/on/off-machine/storage/todo-restic
```

## Recovery on a new machine

1. Install Vaulte, Docker, `age` 1.4.0, and `restic` 0.20.0.
2. Copy the restic repository from the off-machine destination.
3. Put the restic password file back at the path shown by `backup-paths`. Mode 0600.
4. Run `restore` into a separate folder and check the files.
5. Put app data back only after you confirm that restore with `restore-live --confirm`.
6. Put the age identity back with `secret-identity-path`, or copy it to that path. Without the identity, encrypted secrets stay locked.
7. Test, check, approve, and deploy again. Do not skip the gate.

Keep these off this Mac, in two places if you can:

- The age identity. It can unlock the secrets.
- The restic password. It can unlock the backups.
- The backup repository itself, on storage that is not this Mac.

If you lose the restic password, the backups cannot be opened. If you lose the age identity, encrypted secrets cannot be recovered even when the backup restores the ciphertext.

## Disk and memory

`age` 1.4.0 is a small Homebrew bottle: 20.6 MB installed. It needs almost no extra RAM.

`restic` 0.20.0 is 37.9 MB installed. A local test snapshot of the sample to-do data is small. It needs little extra RAM.

## Tests

A live deploy with a fake `DEMO_SECRET` showed the sample app could read it. The value did not appear in the image, container logs, `docker inspect`, ordinary state files, or a test run. Replace and delete were run live.

A local restic backup and restore of the sample to-do data was run on this Mac. See `docs/UNTESTED.md` for what was not run.
