# Milestone 2: the exit guard

The app stays on the isolated internal network. The exit guard is the only path out.

Linux is untested. Nothing is approved for production.

## Modes

- Record mode is for tests only. Already approved destinations may still reach the real host. Unapproved destinations are answered locally, logged, and not sent to the internet. That local answer cannot simulate the real certificate, status, body, availability, or side effects of the destination. Record mode still blocks raw IPs, private addresses, loopback, link-local, Docker gateways, and cloud metadata.
- Enforce mode allows only the approved host and port set, plus any explicit raw IP forward.

## Rules

- Unapproved names are refused and not forwarded upstream.
- The guard resolves an approved name itself and answers only with a public address.
- HTTP and HTTPS go through the proxy. The proxy pins the checked public address for that connection.
- Raw IP connections are blocked unless an explicit forward was approved.
- If the guard stops, the app still has no route out.
- Every block is logged with a reason.

## How to run

```
cargo test --workspace -- --test-threads=1 --nocapture
```
