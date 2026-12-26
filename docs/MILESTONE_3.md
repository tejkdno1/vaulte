# Milestone 3: test and approve

Linux is untested. Nothing is approved for production.

## Rules

- Record mode is for test runs only. A test run uses fake data and a test key.
- Production deploy uses enforce mode only.
- The review lists new outside destinations first and does not hide them.
- A learned destination stays blocked until you approve it.
- Deploy starts the exact tested image digest with the approved rules.
- Any change needs a new test and a new approval.
- If the tested image changed and there are no new destinations, `vaulte confirm` approves that exact tested image, keeps the current rules, and deploys it. No digest copy is needed.
- A new destination still needs a full approval.
- A failed deploy keeps the old version running.
- Rollback starts the previous approved digest and its rules.

## Try it

Docker must be running.

```
cargo run -p vaulte -- test
cargo run -p vaulte -- review
```

Copy the tested image digest from the review, then:

```
cargo run -p vaulte -- approve --digest sha256:PASTE_DIGEST_HERE --accept-learned
cargo run -p vaulte -- deploy
cargo run -p vaulte -- status
```

To try a change that adds a destination:

```
cargo run -p vaulte -- test --variant v2
cargo run -p vaulte -- review
cargo run -p vaulte -- deploy
```

That deploy should fail, and the old version should keep running. Approve the new digest, then deploy again.

```
cargo run -p vaulte -- rollback
cargo run -p vaulte -- stop
```
