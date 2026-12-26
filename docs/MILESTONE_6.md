# Milestone 6: AI agent

Linux is untested. Nothing is approved for production.

This Mac ran the fake `ask` preview, fake `accept`, and the milestone 1 to 5 Docker break tests. Live cloud calls were not run. See `docs/UNTESTED.md`.

## What the agent does

One agent, two modes:

- Builder: asks questions and proposes a diff on a copy of the app.
- Explainer: turns a block or finding into plain language.

The AI cannot approve, deploy, override, or change rules. Those stay owner CLI actions.

## Provider

A cloud model API is used. The provider is configurable. This Mac does not run a local model.

```
export VAULTE_AI_PROVIDER=openai
export VAULTE_AI_MODEL=gpt-4o-mini
export VAULTE_AI_BASE_URL=https://api.openai.com/v1
export VAULTE_AI_API_KEY
```

`VAULTE_AI_PROVIDER` can be `openai`, `anthropic`, or `fake`. The key is read from `VAULTE_AI_API_KEY`. It is never logged. Do not paste it into chat.

## Preview before send

The first command prints what would be sent. `.env` files, keys, data, and logs stay out. Secret-like text is redacted.

```
cargo run -p vaulte -- ask --app examples/todo/versions/v0 --intent "keep the todo app"
```

Send only after you have read that preview:

```
cargo run -p vaulte -- ask --app examples/todo/versions/v0 --intent "keep the todo app" --confirm-send
```

Accept the proposed diff only after you have read it. This writes files into the app folder. It does not deploy. Test, checks, and approval still apply. Accept refuses if the original changed since the proposal.

```
cargo run -p vaulte -- accept --app examples/todo/versions/v0
cargo run -p vaulte -- accept --app examples/todo/versions/v0 --confirm
```

Explain a block:

```
cargo run -p vaulte -- explain --app examples/todo/versions/v0 --text "deploy refused by the check gate"
```

## Tests

Unit tests use a fake model, including a prompt-injection case. They do not call a cloud API.

## Cache

Cached scan results expire after 24 hours. A cache hit must match the exact image digest, the app folder, the scanner images, and the Trivy database stamp.
