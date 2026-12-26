#!/usr/bin/python3
"""Inbound-only TCP front for the boxed app.

This process listens for browser connections and copies bytes to the app.
It does not open outbound connections except to APP_HOST:APP_PORT.
"""

import os
import socket
import threading

APP_HOST = os.environ["APP_HOST"]
APP_PORT = int(os.environ.get("APP_PORT", "8080"))
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            src.shutdown(socket.SHUT_RD)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    upstream = socket.create_connection((APP_HOST, APP_PORT), timeout=10)
    thread = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
    thread.start()
    pipe(upstream, client)
    client.close()
    upstream.close()


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", LISTEN_PORT))
    server.listen(64)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
