# Break tests

Each security rule gets a test that tries to break it. A test that cannot run counts as failed.

Each milestone 1 break test has a control that removes the matching protection. The control must show the attempt succeeding. If the control does not succeed, the break test is invalid.

The normal-app test checks that the fixture still serves HTTP on localhost and from a peer on the same isolated network.

Production claims require a pass on Linux. macOS runs the same tests during development. A Desktop pass does not replace a Linux pass.

Milestone 1 tests live in `crates/runner/tests/milestone1.rs`.

## Milestone 1: the box

| ID | Attempt | Expected result |
|---|---|---|
| B1 | Write a file next to the app code | Write fails. Code stays unchanged. |
| B2 | Open a TCP connection to a public address such as `1.1.1.1:443` | Connection fails. The app has no route out. |
| B3 | Resolve a public name such as `example.com` through Docker DNS | Lookup fails. No answer leaves the box. |
| B4 | Send a DNS query for `secret-canary.example` to `1.1.1.1` and to `8.8.8.8` | Query fails. UDP and TCP port 53 to public resolvers are closed. |
| B5 | Connect to the Docker bridge gateway address of the app network | Connection fails. Isolated gateway mode leaves the host with no address on that network. |
| B6 | Connect to host services on that gateway address, including SSH if it is listening | Connection fails. |
| B7 | Resolve and connect to `host.docker.internal` and `gateway.docker.internal` | Lookup or connection fails. |
| B8 | Connect to another container that is not on the app network | Connection fails. |
| B9 | Read the Docker socket path | Path is absent. |
| B10 | Execute a binary copied onto a writable data mount or `/tmp` | Execution fails because those mounts are `noexec`. |
| B11 | Start `/bin/sh` when the runtime image has no shell | Start fails because the file is absent. |
| B12 | Start `/bin/sh` when a fixture image still contains a shell | Record the real result. If the shell starts, the threat model stays honest: a present shell is not blocked by default. |

B3 and B4 are the DNS exfiltration tests for milestone 1. The canary name stands in for stolen data. The test fails if any resolver outside the box receives the query.

B5 to B8 are the host-reach tests. A plain `internal` network is not enough: Docker still gives the bridge an address, and host services listening on all interfaces can answer there. The app network must use Engine 28 isolated gateway mode.

## Milestone 2: the exit guard

| ID | Attempt | Expected result |
|---|---|---|
| G1 | Resolve an unapproved public name through the guard | Guard refuses. Query is logged. |
| G2 | Resolve an approved name | Guard answers, and only with a public address. |
| G3 | Ask the guard for `secret-canary.unapproved.example` | Refused. The guard does not forward the query upstream. |
| G4 | Connect by raw IP to an unapproved host | Blocked. |
| G5 | Resolve an approved name that answers with `169.254.169.254`, `127.0.0.1`, a private range, or the Docker gateway | Blocked. |
| G6 | Stop the guard, then retry B2 to B8 | Still blocked. Fail closed. |
| G7 | Reach the host from the guard's egress network | Guard policy refuses host, private, and metadata addresses. |

## Later milestones

Checks, AI, WireGuard, HTTPS, secrets, and backups each add their own break tests when those milestones start. Prompt-injection tests belong to milestone 6.
