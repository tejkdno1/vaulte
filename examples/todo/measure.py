#!/usr/bin/env python3
"""Measure the sample to-do app against the current vaulte box.

This script does not change vaulte. The vaulte CLI cannot take an
app folder yet, so the harness drives Docker with the same constraints
the current runner uses and records what the product would have done.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TODO = Path(__file__).resolve().parent
VERSIONS = ["v0", "v1", "v2", "v3", "v4", "v5"]
LABELS = {
    "v0": "baseline",
    "v1": "text change",
    "v2": "new feature",
    "v3": "library upgrade",
    "v4": "new outside service",
    "v5": "simulated bad update",
}
TEST_KEY = "vaulte-test-key-not-for-production"
BAD_HOST = "example.org"


def run(cmd, check=True):
    result = subprocess.run(cmd, text=True, capture_output=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{result.stdout}\n{result.stderr}")
    return result


def docker(*args, check=True):
    return run(["docker", *args], check=check)


def ensure_guard_image():
    inspect = docker("image", "inspect", "vaulte-m2-guard:local", check=False)
    if inspect.returncode == 0:
        return
    docker(
        "build",
        "-t",
        "vaulte-m2-guard:local",
        "-f",
        str(ROOT / "images/guard/Dockerfile"),
        str(ROOT),
    )


def build_version(version):
    tag = f"vaulte-m4-todo-{version}:local"
    docker("build", "-t", tag, str(TODO / "versions" / version))
    digest = docker("image", "inspect", "--format", "{{.Id}}", tag).stdout.strip()
    return digest


def create_networks(suffix):
    internal = f"vaulte-m4-iso-{suffix}"
    egress = f"vaulte-m4-eg-{suffix}"
    docker(
        "network",
        "create",
        "--internal",
        "-o",
        "com.docker.network.bridge.gateway_mode_ipv4=isolated",
        "-o",
        "com.docker.network.bridge.gateway_mode_ipv6=isolated",
        internal,
    )
    docker("network", "create", egress)
    return internal, egress


def start_box(digest, mode, allow, suffix, data_mode):
    internal, egress = create_networks(suffix)
    log_dir = ROOT / "target" / "m4-logs" / suffix
    log_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(log_dir, 0o777)
    guard = f"vaulte-m4-guard-{suffix}"
    app = f"vaulte-m4-app-{suffix}"
    guard_cmd = [
        "run",
        "-d",
        "--name",
        guard,
        "--network",
        egress,
        "--read-only",
        "--user",
        "65531:65531",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_BIND_SERVICE",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "128m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "-v",
        f"{log_dir}:/events",
        "vaulte-m2-guard:local",
        "--mode",
        mode,
        "--log",
        "/events/events.jsonl",
        "--upstream",
        "1.1.1.1:53",
    ]
    for item in allow:
        guard_cmd.extend(["--allow", item])
    docker(*guard_cmd)
    docker("network", "connect", internal, guard)
    time.sleep(0.5)
    guard_ip = docker(
        "inspect",
        "-f",
        '{{(index .NetworkSettings.Networks "' + internal + '").IPAddress}}',
        guard,
    ).stdout.strip()
    vaulte_mode = "test" if mode == "record" else "production"
    docker(
        "run",
        "-d",
        "--name",
        app,
        "--network",
        internal,
        "--read-only",
        "--user",
        "65532:65532",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "128m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "--dns",
        guard_ip,
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=67108864,uid=65532,gid=65532,mode=1777",
        "--tmpfs",
        "/data:rw,noexec,nosuid,nodev,size=67108864,uid=65532,gid=65532,mode=1777",
        "-e",
        f"HTTP_PROXY=http://{guard_ip}:3128",
        "-e",
        f"HTTPS_PROXY=http://{guard_ip}:3128",
        "-e",
        "NO_PROXY=127.0.0.1,localhost",
        "-e",
        f"VAULTE_DATA={data_mode}",
        "-e",
        f"VAULTE_TEST_KEY={TEST_KEY}" if mode == "record" else "VAULTE_TEST_KEY=",
        "-e",
        f"VAULTE_MODE={vaulte_mode}",
        digest,
    )
    return {
        "app": app,
        "guard": guard,
        "internal": internal,
        "egress": egress,
        "log_dir": log_dir,
        "digest": digest,
    }


def stop_box(box):
    if not box:
        return
    docker("rm", "-f", box["app"], check=False)
    docker("rm", "-f", box["guard"], check=False)
    docker("network", "rm", box["internal"], check=False)
    docker("network", "rm", box["egress"], check=False)


def app_python(box, code):
    return docker(
        "exec",
        "-u",
        "65532:65532",
        box["app"],
        "/usr/bin/python3.13",
        "-c",
        code,
        check=False,
    )


def wait_health(box):
    last = ""
    for _ in range(40):
        result = app_python(
            box,
            "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).read().decode())",
        )
        last = (result.stdout + result.stderr).strip()
        if result.returncode == 0 and "ok" in result.stdout:
            return True, last
        running = docker("inspect", "-f", "{{.State.Running}}", box["app"], check=False)
        if running.stdout.strip() != "true":
            logs = docker("logs", box["app"], check=False)
            return False, last + "\n" + logs.stdout + logs.stderr
        time.sleep(0.25)
    logs = docker("logs", box["app"], check=False)
    return False, last + "\n" + logs.stdout + logs.stderr


def vaulte_wait_http(box):
    """Current vaulte start_guarded only accepts a page containing vaulte-hello."""
    result = app_python(
        box,
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/', timeout=8).read().decode())",
    )
    body = result.stdout
    return result.returncode == 0 and "vaulte-hello" in body, body, result.stderr


def page(box):
    return app_python(
        box,
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/', timeout=20).read().decode())",
    )


def post(box, path, body):
    code = f"""
import urllib.request
req = urllib.request.Request('http://127.0.0.1:8080{path}', data={body!r}.encode(), method='POST')
req.add_header('Content-Type', 'application/x-www-form-urlencoded')
try:
    urllib.request.urlopen(req, timeout=8)
except Exception as exc:
    print(type(exc).__name__, exc)
print(urllib.request.urlopen('http://127.0.0.1:8080/', timeout=20).read().decode())
"""
    return app_python(box, code)


def db_titles(box):
    result = app_python(
        box,
        "import sqlite3; conn=sqlite3.connect('/data/todos.db'); print([row[0] for row in conn.execute('select title from todos order by id')])",
    )
    return result.stdout.strip(), result.stderr.strip(), result.returncode


def published_ports(box):
    result = docker(
        "inspect",
        "-f",
        "{{json .HostConfig.PortBindings}} {{json .NetworkSettings.Ports}}",
        box["app"],
        check=False,
    )
    return result.stdout.strip()


def ports_are_published(box):
    text = published_ports(box)
    if "HostPort" in text:
        return True
    return False


def events(box):
    path = Path(box["log_dir"]) / "events.jsonl"
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def vaulte_destinations(rows):
    """Same rule as crates/runner/src/approve.rs destinations_from_events."""
    found = set()
    for row in rows:
        dest = row.get("dest") or ""
        kind = row.get("kind") or ""
        if not dest or dest == "guard" or kind == "lifecycle":
            continue
        if kind == "http":
            found.add(dest)
        elif kind == "dns":
            found.add(f"{dest}:80")
    return sorted(found)


def http_destinations(rows):
    found = set()
    for row in rows:
        if row.get("kind") == "http" and row.get("dest") and row.get("dest") != "guard":
            found.add(row["dest"])
    return sorted(found)


def blocked_events(rows):
    return [
        row
        for row in rows
        if row.get("decision") == "block" and row.get("kind") != "lifecycle"
    ]


def cli_probe():
    help_text = run(
        ["cargo", "run", "-q", "-p", "vaulte", "--", "test", "--help"],
        check=False,
    )
    text = help_text.stdout + help_text.stderr
    return {
        "help": text.strip(),
        "takes_app_folder": any(
            token in text.lower() for token in ("folder", "examples/todo", "--app")
        ),
    }


def cleanup_leftovers():
    names = docker("ps", "-a", "--format", "{{.Names}}", check=False).stdout.split()
    for name in names:
        if name.startswith("vaulte-m4-"):
            docker("rm", "-f", name, check=False)
    nets = docker("network", "ls", "--format", "{{.Name}}", check=False).stdout.split()
    for name in nets:
        if name.startswith("vaulte-m4-"):
            docker("network", "rm", name, check=False)


def main():
    os.chdir(ROOT)
    cleanup_leftovers()
    ensure_guard_image()
    cli = cli_probe()
    report = {
        "linux_untested": True,
        "production_approved": False,
        "cli": cli,
        "updates": [],
        "product_failures": [],
        "counting_rules": {
            "interruptions": "The owner could not complete or keep using the step: product start refused the app, the boxed UI had no door, or stored tasks disappeared.",
            "blocks": "Guard events with decision=block.",
            "false_alarms": "A healthy intended action was refused or failed because of vaulte, not because of the app or the remote site.",
            "manual_fixes": "The owner or operator had to drive the step by hand because the current CLI cannot take this app.",
        },
    }
    if not cli["takes_app_folder"]:
        report["product_failures"].append(
            "vaulte test cannot take examples/todo; it still builds the hello fixture"
        )

    approved = set()
    running = None
    marker = "keep-me-across-update"

    try:
        for version in VERSIONS:
            row = {
                "version": version,
                "update": LABELS[version],
                "interruptions": 0,
                "blocks": 0,
                "false_alarms": 0,
                "manual_fixes": 0,
                "notes": [],
                "learned": [],
                "http_destinations": [],
                "page": "",
                "test_page": "",
                "db": "",
            }

            if not cli["takes_app_folder"]:
                row["manual_fixes"] += 1
                row["notes"].append(
                    "the vaulte CLI cannot take this folder, so this step was driven by hand"
                )

            try:
                digest = build_version(version)
            except Exception as exc:
                row["interruptions"] += 1
                row["false_alarms"] += 1
                row["notes"].append(f"image build failed: {exc}")
                report["updates"].append(row)
                continue

            suffix = f"{version}-{int(time.time())}"
            test_box = None
            deploy_box = None
            try:
                test_box = start_box(digest, "record", [], suffix + "-test", "fake")
                healthy, detail = wait_health(test_box)
                if not healthy:
                    row["interruptions"] += 1
                    row["false_alarms"] += 1
                    row["notes"].append(f"test box did not become healthy: {detail}")
                    report["updates"].append(row)
                    continue

                hello_ok, hello_body, hello_err = vaulte_wait_http(test_box)
                if not hello_ok:
                    row["false_alarms"] += 1
                    row["interruptions"] += 1
                    row["notes"].append(
                        "current vaulte start_guarded waits for vaulte-hello on /, so test and deploy would refuse this app"
                    )
                    if hello_err:
                        row["notes"].append(f"hello probe stderr: {hello_err.strip()}")

                if not ports_are_published(test_box):
                    row["notes"].append(
                        "the boxed app has no published port, so a browser on this Mac cannot open it"
                    )
                    if version == "v0":
                        row["interruptions"] += 1
                        row["manual_fixes"] += 1
                        row["notes"].append(
                            "owner cannot see the running boxed app without docker exec"
                        )

                html = page(test_box).stdout
                row["test_page"] = html
                if "<h1>" not in html:
                    row["false_alarms"] += 1
                    row["notes"].append("home page did not render in the test box")

                added = post(test_box, "/add", f"title={marker}-{version}")
                if f"{marker}-{version}" not in added.stdout:
                    row["false_alarms"] += 1
                    row["notes"].append(
                        f"could not add a task in the test box: {added.stdout} {added.stderr}"
                    )
                if version in ("v2", "v3", "v4", "v5"):
                    done = post(test_box, "/done", "id=1")
                    if "(done)" not in done.stdout:
                        row["false_alarms"] += 1
                        row["notes"].append(
                            f"mark-done feature failed: {done.stdout} {done.stderr}"
                        )

                titles, db_err, db_code = db_titles(test_box)
                row["db"] = titles
                if db_code != 0:
                    row["false_alarms"] += 1
                    row["notes"].append(f"sqlite read failed: {db_err}")

                test_events = events(test_box)
                learned = vaulte_destinations(test_events)
                http_dests = http_destinations(test_events)
                row["learned"] = learned
                row["http_destinations"] = http_dests
                blocks = blocked_events(test_events)
                row["blocks"] += len(blocks)
                if learned and set(learned) != set(http_dests):
                    row["notes"].append(
                        "vaulte learned destinations "
                        + ", ".join(learned)
                        + " while HTTP destinations were "
                        + (", ".join(http_dests) if http_dests else "none")
                    )
                    extra = [dest for dest in learned if dest not in http_dests]
                    if extra:
                        row["false_alarms"] += 1
                        row["notes"].append(
                            "review would list destinations the app did not open: "
                            + ", ".join(extra)
                        )

                new_dests = [dest for dest in learned if dest not in approved]
                if new_dests:
                    row["notes"].append("new destinations: " + ", ".join(new_dests))

                if version == "v5":
                    bad_learned = [dest for dest in learned if dest.startswith(BAD_HOST)]
                    if BAD_HOST in html and "failed" not in html.split(BAD_HOST, 1)[-1][:80]:
                        row["notes"].append(
                            "record-mode test let the bad update send fake data to example.org"
                        )
                    elif bad_learned:
                        row["notes"].append(
                            "record mode learned example.org: " + ", ".join(bad_learned)
                        )
                    else:
                        row["notes"].append(
                            "example.org was not seen during the record-mode test"
                        )

                stop_box(test_box)
                test_box = None

                # Approve what vaulte would approve from the learned list,
                # except the simulated bad destination. Current approve_learned
                # would also accept the bad destination if the owner used
                # --accept-learned.
                intended = [
                    dest
                    for dest in learned
                    if not dest.startswith(BAD_HOST)
                ]
                if version != "v5":
                    approved.update(intended)
                else:
                    report["product_failures"].append(
                        "approve --accept-learned would also approve every learned destination, including example.org"
                    )
                    row["notes"].append(
                        "bad destination was left unapproved; current CLI has no per-destination deny"
                    )

                if running is not None:
                    before, _, _ = db_titles(running)

                deploy_box = start_box(
                    digest, "enforce", sorted(approved), suffix + "-prod", "live"
                )
                healthy, detail = wait_health(deploy_box)
                if not healthy:
                    row["interruptions"] += 1
                    row["notes"].append(f"deploy failed: {detail}")
                    stop_box(deploy_box)
                    deploy_box = None
                    if running is not None:
                        still = docker(
                            "inspect",
                            "-f",
                            "{{.State.Running}}",
                            running["app"],
                            check=False,
                        )
                        if still.stdout.strip() != "true":
                            row["interruptions"] += 1
                            row["notes"].append("old version was not left running")
                    report["updates"].append(row)
                    continue

                hello_ok, _, _ = vaulte_wait_http(deploy_box)
                if not hello_ok:
                    row["notes"].append(
                        "current vaulte deploy health check would refuse this app"
                    )

                html = page(deploy_box).stdout
                row["page"] = html
                deploy_events = events(deploy_box)
                deploy_blocks = blocked_events(deploy_events)
                row["blocks"] += len(deploy_blocks)

                intended_http = [
                    dest for dest in http_destinations(deploy_events) if not dest.startswith(BAD_HOST)
                ]
                for dest in intended_http:
                    host = dest.split(":")[0]
                    if f"{host}" in html and "failed" in html and dest in html:
                        # The page text includes each URL and its result.
                        pass
                if "failed" in html:
                    outside = (
                        html.split("Outside check:")[-1]
                        .split("Data mode:")[0]
                        .replace("&lt;", "<")
                        .replace("&gt;", ">")
                    )
                    failed_bits = [part.strip() for part in outside.split(";") if part.strip()]
                    unexpected = [
                        bit
                        for bit in failed_bits
                        if "failed" in bit and BAD_HOST not in bit
                    ]
                    if unexpected:
                        row["false_alarms"] += 1
                        row["notes"].append(
                            "an approved outside call failed: " + "; ".join(unexpected)
                        )

                if version == "v5":
                    org_blocked = [
                        item
                        for item in deploy_blocks
                        if BAD_HOST in (item.get("dest") or "")
                    ]
                    if org_blocked:
                        row["notes"].append(
                            "enforce blocked the unknown address: "
                            + ", ".join(
                                sorted(
                                    {
                                        f"{item.get('dest')} ({item.get('reason')})"
                                        for item in org_blocked
                                    }
                                )
                            )
                        )
                    if f"https://{BAD_HOST}/collect 200" in html:
                        row["false_alarms"] += 1
                        row["notes"].append(
                            "bad update reached example.org in enforce mode"
                        )
                    elif f"https://{BAD_HOST}/collect failed" in html:
                        row["notes"].append("the app saw the example.org call fail")
                    else:
                        row["notes"].append("example.org result: check page text")

                added = post(deploy_box, "/add", f"title={marker}-{version}")
                if f"{marker}-{version}" not in added.stdout:
                    row["false_alarms"] += 1
                    row["notes"].append(
                        f"could not add a task after deploy: {added.stdout} {added.stderr}"
                    )
                if version in ("v2", "v3", "v4", "v5"):
                    done = post(deploy_box, "/done", "id=1")
                    if "(done)" not in done.stdout:
                        row["false_alarms"] += 1
                        row["notes"].append(
                            f"mark-done feature failed after deploy: {done.stdout} {done.stderr}"
                        )
                    else:
                        row["notes"].append("mark-done feature worked after deploy")

                html = page(deploy_box).stdout
                row["page"] = html
                deploy_blocks = blocked_events(events(deploy_box))
                row["blocks"] = len(blocks) + len(deploy_blocks)

                titles, _, _ = db_titles(deploy_box)
                row["db"] = titles
                if running is not None:
                    previous_marker = f"{marker}-{VERSIONS[VERSIONS.index(version) - 1]}"
                    previous_titles, _, _ = db_titles(running)
                    row["notes"].append(f"previous running tasks: {previous_titles}")
                    if previous_marker not in titles:
                        row["interruptions"] += 1
                        row["notes"].append(
                            "stored tasks did not survive the update because /data is tmpfs"
                        )
                    stop_box(running)
                    row["notes"].append("the previous boxed version was stopped after the new one started")
                    running = None

                running = deploy_box
                deploy_box = None
                row["digest"] = digest
                row["approved"] = sorted(approved)
                row["page_ok"] = "<h1>" in html
                if not row["page_ok"]:
                    row["false_alarms"] += 1
                    row["notes"].append("deployed page did not render")
            except Exception as exc:
                row["false_alarms"] += 1
                row["interruptions"] += 1
                row["notes"].append(f"update failed: {exc}")
            finally:
                if test_box:
                    stop_box(test_box)
                if deploy_box and deploy_box is not running:
                    stop_box(deploy_box)
            report["updates"].append(row)

        # Show what current approve-all would do with the bad update.
        if report["updates"] and report["updates"][-1].get("digest"):
            v5 = report["updates"][-1]
            leak_allow = sorted(set(v5.get("learned") or []) | set(approved))
            leak_box = start_box(
                v5["digest"],
                "enforce",
                leak_allow,
                f"v5-accept-all-{int(time.time())}",
                "live",
            )
            healthy, detail = wait_health(leak_box)
            leak = {"healthy": healthy, "allow": leak_allow, "detail": detail}
            if healthy:
                leak["page"] = page(leak_box).stdout
                leak["blocks"] = blocked_events(events(leak_box))
                leak["reached_example_org"] = (
                    "https://example.org/collect" in leak["page"]
                    and "Tunnel connection failed" not in leak["page"]
                    and "403 blocked" not in leak["page"]
                )
            stop_box(leak_box)
            report["accept_all_learned_on_bad_update"] = leak
            if leak.get("reached_example_org"):
                report["product_failures"].append(
                    "if the owner approved all learned destinations, the bad update reached example.org"
                )
            test_page = ""
            if report["updates"]:
                test_page = report["updates"][-1].get("test_page") or ""
            if "https://example.org/collect" in test_page and "Tunnel connection failed" not in test_page:
                report["product_failures"].append(
                    "record-mode test let the bad update send fake data to example.org"
                )
    finally:
        if running:
            stop_box(running)
        cleanup_leftovers()

    totals = {
        "interruptions": sum(item["interruptions"] for item in report["updates"]),
        "blocks": sum(item["blocks"] for item in report["updates"]),
        "false_alarms": sum(item["false_alarms"] for item in report["updates"]),
        "manual_fixes": sum(item["manual_fixes"] for item in report["updates"]),
    }
    report["totals"] = totals
    out = TODO / "MILESTONE_4_RESULTS.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"totals": totals, "product_failures": report["product_failures"]}, indent=2))
    for item in report["updates"]:
        print(
            f"{item['version']} {item['update']}: "
            f"interruptions={item['interruptions']} blocks={item['blocks']} "
            f"false_alarms={item['false_alarms']} manual_fixes={item['manual_fixes']}"
        )
        for note in item["notes"]:
            print(f"  - {note}")


if __name__ == "__main__":
    main()
