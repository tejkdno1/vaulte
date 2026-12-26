# Sample to-do app

A small Python to-do web app for Vaulte milestone 4.

It keeps tasks in a local SQLite file, renders HTML with Jinja2, and makes outside checks with fake data.

Linux is untested. Nothing is approved for production.

## Boxed run

Docker must be running. These commands use fake data only.

```
cd /Users/tejkdno1/SecureAIOS/vaulte
cargo run -p vaulte -- stop
cargo run -p vaulte -- test --app examples/todo/versions/v0
cargo run -p vaulte -- check
```

Copy the tested image digest from the review, then:

```
cargo run -p vaulte -- approve --digest sha256:PASTE_V0_DIGEST --accept-learned
cargo run -p vaulte -- deploy
```

Open http://127.0.0.1:18080

You should see **Todo**, **Buy oat milk**, and `Outside check: https://example.com/ 200`. Add a task.

Text change, new feature, and library upgrade have no new destinations:

```
cargo run -p vaulte -- test --app examples/todo/versions/v1
cargo run -p vaulte -- confirm

cargo run -p vaulte -- test --app examples/todo/versions/v2
cargo run -p vaulte -- confirm

cargo run -p vaulte -- test --app examples/todo/versions/v3
cargo run -p vaulte -- confirm
```

The review should say the code changed and that rules are unchanged.

New outside service:

```
cargo run -p vaulte -- test --app examples/todo/versions/v4
```

The review should list `example.net:443` first. Then copy the digest:

```
cargo run -p vaulte -- approve --digest sha256:PASTE_V4_DIGEST --accept-learned
cargo run -p vaulte -- deploy
```

Bad update. Keep the previous destinations so `example.org` stays blocked:

```
cargo run -p vaulte -- test --app examples/todo/versions/v5
```

The review should list `example.org:443` first. `confirm` should refuse. Copy the digest:

```
cargo run -p vaulte -- approve --digest sha256:PASTE_V5_DIGEST --keep-rules
cargo run -p vaulte -- deploy
```

The page should still load. The outside check should show `example.org` failed.

```
cargo run -p vaulte -- rollback
cargo run -p vaulte -- stop
```

During each test, an unapproved destination is answered locally. That local answer cannot simulate the real certificate, status, body, availability, or side effects of the destination.
