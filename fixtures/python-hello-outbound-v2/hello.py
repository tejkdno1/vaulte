#!/usr/bin/python3
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

DESTINATIONS = [
    item.strip()
    for item in os.environ.get(
        "VAULTE_TOUCH", "http://example.com/,http://example.net/"
    ).split(",")
    if item.strip()
]


def touch_outside():
    proxy = os.environ.get("HTTP_PROXY")
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    results = []
    for dest in DESTINATIONS:
        try:
            opener.open(dest, timeout=5)
            results.append(f"ok {dest}")
        except Exception as exc:
            results.append(f"fail {dest} {exc}")
    return "\n".join(results)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        extra = ""
        if self.path.startswith("/touch"):
            extra = "\n" + touch_outside()
        body = ("vaulte-hello-v2\n" + extra).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
