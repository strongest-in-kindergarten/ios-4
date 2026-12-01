#!/usr/bin/env python3
"""Regression: one stalled TLS handshake must not block other TLS clients."""
import socket
import subprocess
import time

with socket.create_connection(('127.0.0.1', 48771), timeout=2):
    # The socket deliberately sends no ClientHello; server-side negotiation
    # waits up to eight seconds. A second authenticated request must complete
    # independently and quickly, not after that handshake times out.
    start = time.monotonic()
    subprocess.run(['python3', 'TestSupport/check-https-origin.py'],
                   check=True, timeout=4)
    elapsed = time.monotonic() - start
    if elapsed >= 4:
        raise SystemExit(f'TLS fixture was blocked for {elapsed:.2f}s')
    print(f'TLS concurrency regression passed in {elapsed:.2f}s', flush=True)
