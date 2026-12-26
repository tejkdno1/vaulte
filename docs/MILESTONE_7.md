# Milestone 7: secrets only

Linux is untested. Nothing is approved for production.

This start covers secrets only. WireGuard, HTTPS, and backups are not started.

## What secrets do

Each app gets its own age identity and its own encrypted files. The `age` 1.4.0 tool does the cryptography.

Secret values are read from stdin. They are not taken as command arguments, not printed, and not written into the image, the event history, or an AI prompt.

Test runs do not inject production secrets. Deploy decrypts them at container start and mounts them read-only at `/run/secrets`. Stop deletes the decrypted copies.

The age identity is stored apart from the ciphertext:

`~/Library/Application Support/Vaulte/identities/<app-key>/age-identity`

Encrypted secrets stay in `.vaulte/<app>/secrets/`.

A secret file left in the app folder is still a serious check finding.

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

## Recovery

If this Mac dies and you have no copy of the age identity, the encrypted secrets cannot be recovered. Copy the identity off this machine. A full copy of this disk includes both the identity and the ciphertext, so that copy can read the secrets.

## Disk and memory

`age` 1.4.0 is a small Homebrew bottle: 20.6 MB installed. It needs almost no extra RAM.

## Tests

A live deploy with a fake `DEMO_SECRET` showed the sample app could read it. The value did not appear in the image, container logs, `docker inspect`, ordinary state files, or a test run. Replace and delete were run live. See `docs/UNTESTED.md` for what was not run.
