# Threat model

This document says who we defend against, what we assume, and what we refuse to claim. It will change as later milestones add evidence.

Product name: Vaulte.

Linux is untested. Nothing is approved for production.

## Promise

Nothing goes live with a serious problem we can detect unless the owner knowingly allows it, and the running app can only reach what the owner approved.

## Assets

- The owner's app, its data, and its secrets
- Other apps and accounts on the same host
- Cloud credentials reachable from the host, including instance metadata
- The approved image digest and the approved rules
- Backup data and the recovery key
- The append-only event history
- The owner's approval authority

## Actors

| Actor | In scope? | Notes |
|---|---|---|
| Internet user of the public app | Yes | Public door filters, rate-limits, and terminates HTTPS. |
| Attacker who finds a bug in the app | Yes, for containment | We try to stop the app from reaching unapproved destinations, rewriting its code, running a dropped binary, or reading other apps' secrets. We do not stop the approved interpreter from doing what that interpreter can already do. We do not fix the app's business logic. |
| Prompt injection in code, logs, traffic, or model output | Yes | Those inputs are data. AI output is parsed against a schema and never run as a command. |
| Owner who is not a security specialist | Yes | The CLI must make blocks visible, explained, and reversible. |
| Stolen password used as a normal login | No | Out of scope. |
| Large DDoS | No | Needs an upstream provider. |
| Someone who controls the host | No | Out of scope. |
| Attacker who escapes the container or breaks Docker | Parked | We still avoid obvious weaknesses. A later milestone can revisit this. |
| Compromised AI provider | Partial | The provider sees a redacted copy of the project. It never sees production secrets. It cannot deploy or change rules. |

## Trust boundaries

1. **Owner boundary.** Only a local owner action can approve a deploy, override a serious finding, change rules, pause, or roll back. AI cannot do these things.
2. **App boundary.** The app container is untrusted. It has no Docker socket, no root, no extra capabilities, and no path to the event history or backup deletion.
3. **Guard boundary.** The exit guard is the only path from the app to anything outside the internal network. If the guard stops, the app gets no new way out. The app network uses isolated gateway mode so the host has no address on that network.
4. **Public door.** Internet traffic reaches the app only through Caddy.
5. **Private door.** Admin functions are reachable only over WireGuard, and only after milestone 7.
6. **AI boundary.** The agent works on a copy of the project, with no production mounts and no real secrets.
6a. **MCP write boundary.** A coding agent connected through MCP can change files in the recorded app folder. The next build waits for the owner to read the full diff and confirm those file hashes. Edits made outside MCP, or by an agent with shell access, can bypass this check.
7. **Check boundary.** Trivy, Semgrep, and our settings checks run outside the app. A check that fails to run counts as failed.
8. **Record boundary.** Event history is append-only and not mounted into the app.
9. **Process boundary.** The approved image may contain the app runtime. Extra shells, extra interpreters, compilers, and package managers stay out of the runtime image when the app can run without them.

## Security rules and how they are enforced

| Rule | Enforcement | AI role |
|---|---|---|
| Deterministic rules enforce | Code in the runner, exit guard, public door, and gate | None at decision time |
| AI proposes; a human approves | Deploy, rule change, and override require an owner confirmation | Propose and explain only |
| AI works on a copy | Separate working directory; secrets stripped; no production network | Reads the copy |
| Untrusted inputs | Schema validation; control-character stripping; no shell from model text | Explains |
| Exact approved image and rules | Production starts `image@sha256:…` plus a hashed rule set | None |
| Fail closed outbound | Internal network, isolated gateway, no default route; guard is the only proxy | None |
| Host unreachable from the app | Isolated internal network; break tests B5 to B8 | None |
| DNS cannot carry data out | No public DNS; later, guard answers only approved names and does not forward other queries | None |
| Dropped binaries cannot run | Read-only root; writable mounts `noexec` | None |
| No Docker socket, root, extra caps, backup delete | Container create options, verified by inspect tests | None |
| Blocks visible, explained, reversible | CLI `status` / `logs`; documented owner pause | May explain a block |
| Secrets never logged or sent to AI | Redaction before store or send; age encryption at rest | Sees placeholders |

## Assumptions

These are load-bearing. If one is false, the promise is weaker than stated.

1. The host kernel and Docker Engine are trusted for the current milestone. Container escape is parked. macOS development also trusts Docker Desktop's Linux VM.
2. The person who can talk to the Docker socket is the owner, or is acting for the owner. Docker socket access is equivalent to host root.
3. Production is Linux with Docker Engine 28 or later. macOS is for development. Windows comes later. A production claim requires a Linux pass of the matching break test.
4. The app can run as a Linux container with a read-only root filesystem, a non-root user, dropped capabilities, `no-new-privileges`, seccomp, and resource limits. Apps that need the opposite cannot use this product.
5. Docker's default seccomp and AppArmor profiles do not decide which programs inside the image may run. They filter syscalls and some kernel interfaces.
6. The owner installs on a machine they believe is clean.
7. Approved destinations are hostnames and ports, or explicit raw IP:port forwards. DNS is answered only by our guard.
8. Cloud metadata addresses, link-local ranges, and private ranges stay blocked unless the owner makes an explicit, expiring override.
9. Image builds may use the network. Production runtime may not, except through the exit guard.
10. Local image identity is the Docker image ID (`sha256:…` of the image config). Registry `RepoDigests` are used when the image was pulled or pushed. We pin whatever digest we recorded at approval, and we refuse to start if the local image no longer matches.
11. Caddy, WireGuard, age, restic, Trivy, and Semgrep are used as upstream tools. We do not write our own cryptography or VPN.
12. The recovery key for backups is kept off the machine.
13. Time on the host is good enough for override expiry and reminder checks.
14. The first release guards one app per box. Multi-app isolation on one host is a later design.
15. Record mode can miss rare destinations that the test run never triggered. Those destinations stay blocked until the owner approves them.
16. Secret redaction is pattern-based and can miss a secret that does not match a known shape.
17. A test run is not a proof that the app is safe. It is a recording of what the app tried to do.
18. A plain Docker `internal` network can still reach host services on the bridge address. Production networks use isolated gateway mode.

## What we defend during each flow

### Deploy

- The analyser reads the project as data.
- Questions go to the owner. The AI may draft them.
- Proposed changes are a diff. The owner approves the diff.
- Checks run. A failed or missing check blocks a serious finding and warns on a smaller one.
- The test run records behaviour. It does not go live.
- Production starts only after owner approval, using the approved digest and rules.
- If an update is blocked, the old version keeps running. The summary names any risk that old version still has.

### Runtime

- Users reach the app through the public door.
- The owner reaches admin functions through WireGuard.
- The app reaches the outside only through the exit check, and only to approved destinations.
- The app cannot use public DNS, and cannot reach the host over the app network.
- Watchers record traffic, logs, processes, and backups. Watchers do not use AI.
- Every block is stored in the event history with a reason.

## Programs inside the app container

The short answer: we can stop some unapproved programs. We cannot honestly promise to stop every program after an attacker already controls the app.

### What is stopped

- A binary the attacker writes to the app code tree, because the root filesystem is read-only.
- A binary the attacker writes to `/tmp` or the data volume, because those mounts are `noexec`, `nosuid`, and `nodev`.
- A shell, a second interpreter, a compiler, or a package manager that is absent from the runtime image. The file is simply not there.
- A setuid helper, because capabilities are dropped and `no-new-privileges` is set.
- Host programs, because the host filesystem is not mounted.

### What is not stopped

- The approved interpreter. A Python app must run Python. A Node app must run Node. That interpreter is the app.
- Code the interpreter already knows how to run: imported modules, `eval`, `exec`, `Function()`, child processes that re-exec the same interpreter.
- A shell or tool that is still inside the image. Official `python` and `node` images usually include `/bin/sh`. If the shell is present, default Docker settings do not forbid executing it.
- A memory-only payload that never needs a new executable file. `noexec` does not stop that.
- Programs started with `docker exec` by someone who can talk to the Docker socket. AppArmor profiles for containers do not limit `docker exec` command choice.
- A custom process allowlist enforced by a watcher. Watchers record. They do not kill.

### Shells and interpreters, exactly

| Program | Default rule |
|---|---|
| App entrypoint, for example `python app.py` or `node server.js` | Allowed. This is the approved program. |
| Same interpreter started again by the app | Allowed if the interpreter is in the image. Blocking it would break many real apps. |
| `/bin/sh`, `/bin/bash`, `/bin/dash` | Stopped only when absent from the image. Present shells are not blocked by seccomp or default AppArmor. |
| Other interpreters such as `perl`, `ruby`, `php`, `lua` | Stopped when absent from the image. |
| Compilers and package managers such as `gcc`, `pip`, `npm` | Kept out of the runtime image. The build stage may use them. |
| BusyBox applets and debug tools | Kept out of the runtime image. |

### What we will not claim

We will not claim an "approved programs only" runtime. That would need a per-app execute allowlist, usually AppArmor or SELinux, generated from the approved image, plus a story for `docker exec`. Default Docker profiles do not provide that allowlist. A later milestone may add a generated profile. Until break tests prove it, the threat model stays with the table above.

The practical control is a small runtime image: copy in the app and its runtime, leave the shell and extra tools behind when the app still starts.

## Out of scope, restated

- Stolen passwords used normally, and flaws in the app's own business logic.
- Large DDoS attacks.
- Someone who controls the host machine.
- Compromise of the box itself, for now.
- Apps that cannot run in a Linux container.
- Blocking every program an attacker might run after they already control the app process.
- Windows, for now.
- Native Windows containers.

## Residual risk

Even if every control in this document works:

- A zero-day in the app can still harm the app's own users and data.
- An attacker who controls the app process can still use the approved interpreter, and can still use a shell if the image contains one.
- DNS on an internal network was an exfiltration path in older Docker engines. Production requires a patched engine, and the break tests must show that public DNS fails.
- An approved destination can still be malicious, or can become malicious later.
- DNS and TLS to an approved host still trust the public internet and the remote server.
- A supply-chain compromise in a base image or a scanner database can hide a finding.
- The owner can approve a serious problem. The product records that choice; it does not prevent it.
- Docker, the kernel, Caddy, or WireGuard can have vulnerabilities we did not write.
