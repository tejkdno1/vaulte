# Milestone 0 design notes

Name, repo layout, platform limits, crate plan, risks, and the decisions that belong to the owner.

No product code is in this milestone.

## Owner decisions

Recorded 26 December 2026:

- Production: Linux only
- Development: macOS
- Windows: later
- License: decide at release
- Name: Vaulte

The original working name `appbox` was dropped because [appbox.co](https://www.appbox.co/) already sells hosted apps.

## Name

The owner first chose `keepstead` on 26 December 2026, then renamed the product to `Vaulte` the same day.

Earlier candidates, checked the same day:

| Name | crates.io | What else turned up | Fit |
|---|---|---|---|
| `Vaulte` | not rechecked after the rename | Chosen by the owner as the product name. | Current name. |
| `keepstead` | free | A personal LiDAR side-project mention. No GitHub product repo found. | A stead is a place you keep. Matches a guarded home for one app. |
| `cordstead` | free | No GitHub repository. Cordstead Ltd in the UK and Cordstead LLC in Montana exist as small companies. | Same meaning, slightly more coined. Company-name overlap needs a trademark check. |
| `glasskeel` | free | A Moltbook agent username. No crate or product found. | The keel is the hidden support. Glass says the rules stay visible. |

None of these is a legal clearance.

## Programs inside the app container

Question: can we block unapproved programs from running inside the app container?

Short answer: we can stop dropped binaries, and we can stop shells and extra interpreters by leaving them out of the image. We cannot honestly promise to stop every program after an attacker already controls the app process.

The full allow / deny table is in `THREAT_MODEL.md`. Summary:

- Stopped: writes to code; execution from `noexec` mounts; a shell or tool that is absent from the image; setuid helpers; host programs.
- Not stopped: the approved interpreter; code that interpreter can already run; a shell that is still in the image; memory-only payloads; `docker exec` by someone with the Docker socket.
- Default seccomp and AppArmor do not provide an execute allowlist.

Break tests B10 to B12 record the real result.

## Repo layout

Cargo workspace, added in milestone 1:

```
vaulte/
  README.md
  THREAT_MODEL.md
  LICENSE
  Cargo.toml                 # workspace
  rust-toolchain.toml
  deny.toml                  # cargo audit / license policy
  .github/workflows/ci.yml   # clippy, test, audit
  crates/
    cli/                     # clap commands
    runner/                  # Docker via bollard
    guard/                   # exit proxy + DNS
    policy/                  # approved rules, hashing, gate later
    records/                 # append-only events
    checks/                  # Trivy/Semgrep wrappers + settings checks
    ai/                      # Builder / Explainer, schema only
  images/
    guard/                   # guard container image
  fixtures/
    python-hello/            # milestone 1 app
    node-hello/
  tests/
    break/                   # tests that try to violate a security rule
  docs/
    ARCHITECTURE.md
    DESIGN.md
    BREAK_TESTS.md
```

Our crates use `#![forbid(unsafe_code)]`.

CI runs `cargo clippy`, `cargo test`, and `cargo audit`.

## Platform: what works, what does not

Owner decision: production is Linux only. macOS is for development. Windows comes later.

The product promise is written for Linux containers on Docker Engine 28 or later. That version is required for isolated gateway mode, which keeps the host off the app network.

### Linux production

These controls are in scope:

- read-only root filesystem
- non-root user
- dropped capabilities
- `no-new-privileges`
- seccomp
- AppArmor `docker-default` where the host provides AppArmor
- memory, CPU, and PID limits
- `noexec` tmpfs and volumes
- no Docker socket mounted into the app
- user-defined `internal` networks with isolated gateway mode
- host firewall as a second fail-closed layer
- kernel WireGuard later

A production claim requires the matching break test to pass on Linux.

### macOS development

Docker Desktop runs the same Linux containers inside a Linux VM. Milestone 1 and 2 tests should run here too, so we find Desktop bugs early.

macOS is not a production target. Known differences:

- There is no host `docker0`. Host firewall rules do not see container packets the way they do on Linux.
- `host.docker.internal` and `gateway.docker.internal` exist so containers can reach the Mac. Break test B7 must fail those names.
- Docker Desktop has historically exposed VM gateway addresses such as `192.168.65.0/24`. Those ranges stay blocked.
- Bind mounts go through virtiofs or gRPC FUSE. App code is copied into the image.
- Isolated gateway mode needs a Desktop release that includes Engine 28 or later. The development tests must confirm it.

### Windows

Windows comes later. When it does, it will mean Docker Desktop plus Linux containers. Native Windows containers stay out of scope.

### Assumptions that do not apply until a later host is in scope

| Assumption | Linux production | macOS development | Windows |
|---|---|---|---|
| App cannot reach the internet except through our guard | Required | Same test, development only | Later |
| Host cannot be reached from the app network | Required, isolated gateway | Same test, development only | Later |
| Public DNS cannot leave the box | Required | Same test, development only | Later |
| Host firewall as a second fail-closed layer | Required | Not claimed | Later |
| WireGuard private door | Kernel WireGuard, later milestone | Not a production path | Later |
| Caddy on 80/443 | Production path | Local testing | Later |

## Technology choices

Checked 26 December 2026. Re-check at the start of each milestone before adding a crate.

| Crate | Current | Updated | Use |
|---|---|---|---|
| tokio | 1.55.0 | 2026-12-20 | Async runtime |
| clap | 4.6.10 | 2026-11-24 | CLI |
| serde | 1.0.230 | 2026-12-08 | Schema |
| serde_json | 1.0.157 | 2026-12-07 | JSON |
| toml | 1.2.3 | 2026-11-25 | Config |
| bollard | 0.22.0 | 2026-11-30 | Docker API |
| hyper | 1.13.1 | 2026-12-07 | Guard HTTP |
| rustls | 0.23.49 | 2026-12-18 | TLS in our processes if needed |
| reqwest | 0.13.5 | 2026-09-08 | Outbound HTTP from the CLI, never from the app |
| rusqlite | 0.44.0 | 2026-12-10 | Local state if files are not enough |
| tracing | 0.1.45 | 2026-12-14 | Logs |
| thiserror | 2.0.24 | 2026-12-23 | Errors |
| hickory-resolver | 0.26.4 | 2026-11-24 | Guard DNS, milestone 2 |
| age | 0.13.0 | 2026-12-01 | Secrets, milestone 7. This is the rage library. Prefer calling the `age` tool first. |

Upstream tools, not crates:

| Tool | Current | License | Use |
|---|---|---|---|
| Caddy | 2.11.9 `sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7` | Apache-2.0 | Public door |
| restic | 0.20.0 | BSD-2-Clause | Backups |
| age | 1.4.0 | BSD-3-Clause | Secrets. v1.4 defaults to post-quantum keys. |
| Trivy | 0.77.0 | Apache-2.0 | Library and image scan |
| Semgrep | 1.190.0 | LGPL-2.1-or-later | Code scan. Run as a separate binary. |
| WireGuard | kernel / official apps; Mac check image `lscr.io/linuxserver/wireguard@sha256:86067540fddbd991baa16ddb21ece0f51af2fad829ab2221c443d3e6b243bff3` | GPLv2 / various | Private door |
| Docker Engine | host install | Apache-2.0 | Runner |

bollard 0.22 is maintained and widely used. It also speaks Podman. The master prompt says Docker, so milestone 1 targets Docker only. Podman can be revisited later.

Prefer invoking `age`, `restic`, `trivy`, `semgrep`, `caddy`, and `wg` as pinned binaries or images. That keeps cryptography and VPN code out of our tree.

This machine has Docker 29.3.1 and stable Rust.

## Biggest technical risks

1. **Fail-closed networking is easy to get wrong.** If the runner ever attaches the app to the default bridge, a second network, or host networking, the internal-network guarantee disappears. Mitigation: create options are a fixed profile; inspect tests fail the build if a second network or a published app port appears.

2. **DNS is a second network.** An approved hostname can resolve to a private or metadata address. The guard must resolve, check the address, and connect to that address. It must also refuse DNS rebinding between check and connect. Mitigation: pin the resolved public address for the life of the connection; re-check on every new connection.

3. **Docker Desktop is a different product from Docker Engine.** Gateway IPs, `host.docker.internal`, published ports, and past API exposure mean a Mac development pass is not a production claim. Mitigation: extra destination blocks on Desktop; production claims require Linux passes.

4. **Local digest pinning.** A locally built image may have an image ID and no registry digest. Tags move. Mitigation: record the image ID at approval; start by ID; refuse if inspect disagrees.

5. **Build-time network vs runtime network.** `npm install` and `pip install` need the network. Production must not inherit that. Mitigation: build in a builder with outbound access; runtime image starts with no route except the guard.

6. **Read-only and non-root break many real apps.** Node and Python apps often write to the tree, bind to port 80, or expect root. Milestone 4 exists to measure this. If ordinary updates interrupt the app constantly, we redesign the adaptation step before adding more guards.

7. **Record mode is incomplete.** A test run sees only the paths the test exercised. A monthly job or an error path can need a new host later. That shows up as a block, which is correct, and as an interruption, which milestone 4 must count.

8. **The control plane is powerful.** The CLI needs the Docker socket. Anyone with that socket can undo the box. Mitigation: document it; keep admin off the public door; later, a dedicated `vaulte` user.

9. **Scanners are noisy and incomplete.** Trivy and Semgrep miss things and also flag things the owner may override. A failed scanner run must not look like a clean scan.

10. **AI will see hostile text.** Prompt injection tests belong in milestone 6. Until then, no AI is on the deploy path.

11. **IPv6 and UDP.** A forgotten IPv6 route or a DNS-over-HTTPS client inside the app can bypass an HTTP proxy. Mitigation: isolated gateway on IPv6 too; force DNS to the guard; block UDP except DNS to the guard.

12. **Pause and fail-closed can fight each other.** If the guard is down, the app should lose egress. If the owner pauses, users should lose ingress. Those are different switches and must stay different.

13. **A plain internal network still reaches the host.** Docker assigns the bridge an address, and host services on `0.0.0.0` can answer there. Mitigation: Engine 28 isolated gateway mode; break tests B5 to B8.

14. **DNS can carry secrets.** CVE-2024-29018 showed internal networks forwarding queries through the host resolver on older engines. Mitigation: patched Docker; no public DNS; later, the guard refuses and does not forward unapproved names; break tests B3, B4, G3.

15. **A shell in the image is a ready-made tool.** Official language images usually include `/bin/sh`. Mitigation: leave the shell out of the runtime image when the app still starts; do not claim that a present shell is blocked.

## Milestone 1

Started. See `docs/MILESTONE_1.md`.

- One Python fixture that serves HTTP, on a distroless image with no shell or package manager.
- Hardened runner settings listed above.
- Isolated internal network.
- Break tests B1 to B12 in `docs/BREAK_TESTS.md`, each with a control that removes the matching protection.
- A normal-app test that the fixture still serves HTTP.
- No exit guard yet, so "cannot reach the internet" means the app network has no route out.

## Milestone 2

Started on this Mac. See `docs/MILESTONE_2.md`.

Linux is untested. Nothing is approved for production.

## Milestone 3

Started on this Mac. See `docs/MILESTONE_3.md`.

## Milestone 5

Started on this Mac. See `docs/MILESTONE_5.md`.

## Milestone 6

Started on this Mac. See `docs/MILESTONE_6.md`.

Linux is untested. Nothing is approved for production.

## What this milestone tested

- Name collisions for `appbox`, `vaulte`, and `keepstead`
- Current versions of the suggested crates and upstream tools
- Docker internal-network DNS behaviour in current moby documentation
- Docker Desktop networking notes for macOS
- Docker Engine 28 isolated gateway mode
- CVE-2024-29018 DNS forwarding on older internal networks
- Default seccomp and AppArmor limits for program execution
- That this Mac has Docker and does not yet have Rust

## What this milestone did not test

- Any container start, seccomp profile, or network block
- Caddy, WireGuard, Trivy, Semgrep, age, or restic in this repo
- Whether a real Node or Python app survives a read-only root
- Docker Desktop versions other than the one installed here
- Whether isolated gateway mode actually blocks the host on this Mac
- Whether a shell-free Python or Node image still starts the fixture app

## What could still go wrong

The design can be right on paper and still fail when a real app needs a writable tree, a raw TCP database, or a hostname that resolves to a private address. Those are milestone 1 to 4 problems. They should change the design if the tests say so.
