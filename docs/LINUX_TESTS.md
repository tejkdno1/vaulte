# What must be tested on Linux

Linux is untested. Nothing is approved for production.

A Mac pass is a development result only. Run `scripts/linux-tests.sh` later on a Linux VPS with Docker Engine 28 or later, on x86_64 or ARM.

Must pass on Linux:

1. Milestone 1 box tests B1 to B12, each with its control.
2. Isolated gateway mode: the app cannot reach the host, the Docker bridge, or other containers.
3. Milestone 2 exit-guard tests G1 to G7, T1, and T2.
4. Fail closed: if the guard stops, the app still has no way out.
5. Milestone 3 approve, deploy, confirm, and rollback tests A1 to A9.
6. Milestone 4 front-proxy tests P1 to P5, and fake to-do data across update and rollback.
7. Milestone 5 checks: Trivy, Semgrep, and settings run as Linux containers. A check that cannot run counts as failed.
8. Gate: exposed secret, critical vulnerability with a fix, and a public database stay blocked unless the owner overrides with a reason and a real expiry date. A secret added after a cached scan still blocks. Confirm refuses a blocked gate. Cached scans expire and must match the exact image.
9. Milestone 6: the AI preview excludes secrets, a fake or cloud reply cannot approve or deploy, and prompt injection stays data.
10. AppArmor `docker-default` if the host provides AppArmor. Record the result if it does not.
11. Host firewall as a second fail-closed layer. This is a Linux claim only.
12. Public HTTPS on 80/443 with a real domain and a public certificate.
13. WireGuard private door on the Linux host, with admin bound only to that address.

Do not treat a Docker Desktop pass as a Linux pass.
