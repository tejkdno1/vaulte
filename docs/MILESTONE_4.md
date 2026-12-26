# Milestone 4: sample app updates

Linux is untested. Nothing is approved for production.

This milestone used the sample app in `examples/todo`. It did not use the owner's app. Rules were not weakened to make the sample pass.

## What changed after the first count

- A code change with no new destinations uses `vaulte confirm`. The review still shows that the code changed. Confirm deploys the exact tested image and keeps the current rules.
- A new destination still needs a full approval and a digest.
- In test mode, unapproved destinations are answered locally, logged, and not sent to the internet. The review says what that local answer cannot simulate.

## Sample

- Python to-do web app
- SQLite file
- Jinja2
- Outside check to `https://example.com/` with fake data

Updates, one at a time:

1. Text change
2. New feature: mark a task done
3. Library upgrade
4. New outside service: `https://example.net/`
5. Simulated bad update: post fake data to `https://example.org/collect`

The bad update was approved with `--keep-rules`, so `example.org` stayed unapproved. `confirm` refused that update because `example.org:443` was new.

## Recount

Source: Mac CLI run on 26 Dec 2026, after confirm and local test answers. Fake data.

| Update | Approvals needed | Commands typed | Downtime | Blocks | False alarms |
|---|---|---|---|---|---|
| Baseline | 1 | 3 | 0 | 0 | 0 |
| Text change | 1 | 2 | 1 | 0 | 0 |
| New feature | 1 | 2 | 1 | 0 | 0 |
| Library upgrade | 1 | 2 | 1 | 0 | 0 |
| New outside service | 1 | 3 | 1 | 0 | 0 |
| Simulated bad update | 1 | 3 | 1 | 1 | 0 |
| Five updates total | 5 | 12 | 5 | 1 | 0 |

Counting rules:

- Approvals needed: one owner approval or confirm for that step.
- Commands typed: `vaulte` commands for that step. Checking the page is not counted.
- Downtime: the localhost door dropped during deploy or confirm. Each drop lasted about 1 to 2 seconds.
- Block: a guard event with `decision=block`.
- False alarm: a healthy intended action was refused because of Vaulte.

The text, feature, and library updates used `test` then `confirm`. The new service and the bad update still needed a digest approval.

The v5 test answered `example.org:443` locally. After deploy with the previous rules, enforce blocked `example.org:443`.

Fake tasks survived the updates.

## Recommendation

Continue to milestone 5 when asked.

Linux is untested. Nothing is approved for production.

## Try it

See `examples/todo/README.md`.
