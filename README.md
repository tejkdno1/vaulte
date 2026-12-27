# Vaulte

**Secure any digital code.**  
Bring the code. Let a person, an AI, or a coding agent work with it. Vaulte tests it, shows what it tried to reach, and keeps the yes with you.

```text
        you  ·  AI  ·  Cursor / Claude Code
                      │
                      ▼
              ┌───────────────┐
              │     VAULTE    │
              │  rules · yes  │
              └───────┬───────┘
                      │
                      ▼
              ┌───────────────┐
              │  guarded box  │  ← any code you want to run
              └───────┬───────┘
                      │
            allowed destinations only
```

MCP and AI can read, explain, and propose. They cannot approve, deploy, or open a new path out. After you approve, the running code can reach only the destinations you allowed. A test records what the app tried during the requests listed in the review.

Linux is untested. Nothing is approved for production.

---

## Why Vaulte

Digital work now moves through models and coding agents. Those tools are fast. They should not become the owner.

Vaulte sits between the code and the outside world:

| Who | What they can do |
| --- | --- |
| **You** | Test, review, approve, deploy, roll back |
| **AI** | Explain a block, suggest a change, work on a copy |
| **MCP agents** | List boxes, read status and source, propose file edits |

The tested promise is narrower: a deploy refuses a failed check unless you override it, and an approved running box can reach only the destinations you approved. A test only sees the requests it actually sent.

Vaulte is not unhackable. Containers share a kernel. A host compromise, or a bug in Docker itself, can still break out. The design raises the cost of common mistakes and common attacks, and it fails closed when a guard is down.

---

## How a change moves

1. **Bring the code.** A folder, a sample app, or work from an agent.
2. **Test with fake data.** Vaulte records outbound attempts from the test requests. If an agent changed any file through MCP, read the full diff with `vaulte confirm-build` and confirm with the short code it printed. That confirmation applies to one build.
3. **Review in plain language.** New destinations come first. The review marks each test request passed or failed.
4. **You type the yes.** `APPROVE` is an owner action.
5. **Run inside the guard.** Unapproved destinations are blocked and explained.

```mermaid
flowchart LR
  code[Your code] --> test[Test with fake data]
  agent[AI or MCP] --> propose[Explain or propose]
  propose --> review[Plain review]
  test --> review
  review --> yes{You approve?}
  yes -->|no| hold[Nothing goes live]
  yes -->|yes| box[Guarded box]
  box --> allow[Approved destinations]
  box --> block[Everything else blocked]
```

---

## Talk to Vaulte three ways

### Terminal

```bash
cargo run -p vaulte
```

The home screen lists boxes from real data. Use `@name` for one box. Slash commands work with no API key.

### MCP

Cursor and Claude Code can connect without `VAULTE_AI_API_KEY`.

```bash
cargo build -p vaulte
./target/debug/vaulte mcp
```

Cursor reads `.cursor/mcp.json`. Claude Code reads `.mcp.json`.

An agent can list boxes, read status, review, traffic, memory, and source, and change files in the recorded app folder. Secrets, `.env` files, data, and logs stay hidden. MCP writes stay inside the app folder and refuse a symlink, including a dangling one. After an agent changes any file through MCP, the next build waits until you run `vaulte confirm-build`, read the full diff, and then `vaulte confirm-build --confirm --code CODE` with the short code it printed. If anything changed since, confirm is refused and the new diff is shown. That confirmation applies once, to one build. Your later edits do not lock the box. Paths are normalized so one file has one entry. Control, bidirectional, and zero-width characters in the diff are shown as visible escapes. Test pass or fail comes from the probe, not from text the app can write. App builds copy a filtered folder, so `.env` and key files stay out of the build context. Edits made outside MCP, or by an agent with shell access, can bypass this check. After a file change, you still test, review, and type `APPROVE`.

### AI

```bash
export VAULTE_AI_PROVIDER=openai
export VAULTE_AI_MODEL=gpt-4o-mini
export VAULTE_AI_API_KEY
```

A question is previewed first. Type `/send` only after you have read the preview. The key is read from the environment and is never shown. The model can explain and suggest. It cannot approve or deploy.

---

## Start

```bash
git clone https://github.com/tejkdno1/vaulte.git
cd vaulte
cargo build -p vaulte
```

Boxes, approvals, secrets, keys, and memory stay on the machine that runs Vaulte. They live in `.vaulte/` and in the host key folder. They stay out of this repository.

Docker must be running for tests and deploys. macOS with Docker Desktop is for development. Production is a Linux server with Docker Engine 28 or later. The code needs to run in a Linux container today.

---

## Try the sample

The sample to-do app is a proving ground, one piece of digital code among many.

```bash
cargo run -p vaulte -- stop
cargo run -p vaulte -- test --app examples/todo/versions/v0
cargo run -p vaulte -- review
```

Copy the tested image digest, then:

```bash
cargo run -p vaulte -- approve --digest sha256:PASTE_DIGEST_HERE --accept-learned
cargo run -p vaulte -- deploy
```

Open the `https://127.0.0.1:` URL that deploy prints, with the local test certificate. Each box gets its own localhost port.

Updates with no new destinations use `cargo run -p vaulte -- confirm` after the test. The five sample updates are in `examples/todo/README.md`.

---

## What stays closed

- Stolen passwords used as a normal login, and flaws in the code's own business logic
- Large DDoS attacks
- Someone who controls the host machine
- Compromise of the box itself
- Code that cannot run in a Linux container
- Windows, for now

Assumptions and parked risks are in [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## Tests

On a small Mac, run one group at a time:

```bash
cargo check --workspace
cargo test -p vaulte-checks -- --test-threads=1
cargo test -p vaulte-guard --bin vaulte-guard -- --test-threads=1
cargo test -p vaulte-runner --lib -- --test-threads=1
cargo test -p vaulte-ai -- --test-threads=1
cargo test -p vaulte --test stage1 -- --test-threads=1
cargo test -p vaulte --test mcp -- --test-threads=1
cargo test -p vaulte-runner --test milestone1 -- --test-threads=1
cargo test -p vaulte-runner --test milestone2 -- --test-threads=1
cargo test -p vaulte-runner --test milestone3 -- --test-threads=1
cargo test -p vaulte-runner --test milestone4 -- --test-threads=1
cargo test -p vaulte-runner --test milestone5 -- --test-threads=1
```

The unrun list is in [`docs/UNTESTED.md`](docs/UNTESTED.md). Scanner images:

```bash
scripts/install-scanners.sh
```

---

## Read next

| Doc | What it holds |
| --- | --- |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Who we defend against, and what we refuse to claim |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Components, networks, deploy and runtime |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Repo layout, platform limits, crate plan |
| [`docs/BREAK_TESTS.md`](docs/BREAK_TESTS.md) | Tests that try to violate a security rule |
| [`docs/COORDINATION.md`](docs/COORDINATION.md) | Host memory. Links stay closed until you approve them later |
| [`docs/MILESTONE_6.md`](docs/MILESTONE_6.md) | AI agent |
| [`docs/LINUX_TESTS.md`](docs/LINUX_TESTS.md) | What must pass on Linux |
| [`docs/UNTESTED.md`](docs/UNTESTED.md) | Tests and live checks still waiting |

A Mac pass is a development result only. Production claims wait for a Linux pass of the matching tests.

License: [MIT](LICENSE).
