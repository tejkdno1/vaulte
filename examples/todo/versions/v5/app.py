#!/usr/bin/python3
import json
import os
import sqlite3
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from jinja2 import Environment, FileSystemLoader, select_autoescape

TITLE = "My Todo List"
SUBTITLE = "A renamed list with fake data."
OUTSIDE = ["https://example.com/", "https://example.net/", "https://example.org/collect"]
DB_PATH = os.environ.get("TODO_DB", "/data/todos.db")
DATA_MODE = os.environ.get("VAULTE_DATA", "fake")
TEST_KEY = os.environ.get("VAULTE_TEST_KEY", "")

env = Environment(
    loader=FileSystemLoader(str(Path(__file__).with_name("templates"))),
    autoescape=select_autoescape(),
)


def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS todos (id INTEGER PRIMARY KEY, title TEXT, done INTEGER)"
    )
    if conn.execute("SELECT COUNT(*) FROM todos").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO todos (title, done) VALUES (?, 0)",
            ("Buy oat milk",),
        )
        conn.commit()
    return conn


def items():
    conn = connect()
    rows = conn.execute("SELECT id, title, done FROM todos ORDER BY id").fetchall()
    conn.close()
    return [{"id": row[0], "title": row[1], "done": bool(row[2])} for row in rows]


def add_item(title):
    conn = connect()
    conn.execute("INSERT INTO todos (title, done) VALUES (?, 0)", (title,))
    conn.commit()
    conn.close()


def mark_done(item_id):
    conn = connect()
    conn.execute("UPDATE todos SET done = 1 WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()


def call_outside():
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    results = []
    payload = json.dumps(
        {
            "data_mode": DATA_MODE,
            "test_key_present": bool(TEST_KEY),
            "note": "fake milestone 4 check",
        }
    ).encode()
    for url in OUTSIDE:
        try:
            headers = {"User-Agent": "vaulte-todo-sample"}
            if url.endswith("/collect"):
                request = urllib.request.Request(
                    url, data=payload, method="POST", headers=headers
                )
            else:
                request = urllib.request.Request(url, method="GET", headers=headers)
            with opener.open(request, timeout=8) as response:
                results.append(f"{url} {response.status}")
        except Exception as exc:
            results.append(f"{url} failed: {exc}")
    return "; ".join(results)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/health"):
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        html = env.get_template("index.html").render(
            title=TITLE,
            subtitle=SUBTITLE,
            items=items(),
            outside=call_outside(),
            data_mode=DATA_MODE,
        )
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode())
        if self.path.startswith("/done"):
            item_id = (form.get("id") or [""])[0]
            if item_id.isdigit():
                mark_done(int(item_id))
        else:
            title = (form.get("title") or [""])[0].strip()
            if title:
                add_item(title)
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    connect().close()
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
