#!/usr/bin/env python3
"""Check test fixture readiness using CA + hostname verification, no proxy."""
import socket
import ssl
import sys
import time

context = ssl.create_default_context(cafile='TestSupport/test-ca.pem')
deadline = time.monotonic() + 5
while True:
    try:
        sock = socket.create_connection(('127.0.0.1', 48771), timeout=2)
        break
    except OSError as error:
        if time.monotonic() >= deadline:
            raise SystemExit('Test TLS origin did not start: ' + str(error))
        time.sleep(0.1)
with context.wrap_socket(sock, server_hostname='rayfinder-test.invalid') as tls:
    tls.settimeout(5)
    tls.sendall(b'GET /secure-proof HTTP/1.1\r\nHost: rayfinder-test.invalid\r\nConnection: close\r\n\r\n')
    data = b''
    while len(data) < 8192:
        chunk = tls.recv(4096)
        if not chunk:
            break
        data += chunk
if not data.startswith(b'HTTP/1.0 200 ') or not data.endswith(b'RAYFINDER_LOCAL_TLS_OK'):
    raise SystemExit('Test TLS origin returned unexpected response: ' + repr(data[:512]))
print('Test TLS origin ready: CA and hostname verified, HTTP 200', flush=True)
