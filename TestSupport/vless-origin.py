#!/usr/bin/env python3
"""Linux-test-only local VLESS server in a separate libXray process and HTTP origin.

The transport is deliberately plaintext and loopback-only, solely for a controlled
fixture. It is not an app default or a real public proxy.
"""
import ctypes
import http.server
import json
import os
import socket
import sys
import time

lib = ctypes.CDLL(sys.argv[1])
lib.CGoInvoke.argtypes = [ctypes.c_char_p]
lib.CGoInvoke.restype = ctypes.c_void_p
lib.CGoFree.argtypes = [ctypes.c_void_p]

def call(method, payload):
    request = json.dumps({'apiVersion': 3, 'method': method, 'payload': payload}).encode()
    pointer = lib.CGoInvoke(request)
    if not pointer:
        raise RuntimeError('no core response')
    try:
        result = json.loads(ctypes.string_at(pointer))
    finally:
        lib.CGoFree(pointer)
    if not result.get('success'):
        raise RuntimeError('fixture core error: ' + str(result.get('error')))

class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'VLESS_LOOPBACK_PROOF'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_):
        pass

origin = http.server.HTTPServer(('127.0.0.1', 0), Origin)
with socket.socket() as probe:
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
config = {
    'log': {'loglevel': 'none'},
    'inbounds': [{'listen': '127.0.0.1', 'port': port, 'protocol': 'vless',
                  'settings': {'clients': [{'id': '19ecb104-4cd6-4df9-ac4c-48839bda7aa6'}], 'decryption': 'none'}}],
    # Test-only exception, scoped to this one local HTTP fixture. Recent Xray
    # otherwise intentionally blackholes loopback destinations from VLESS.
    'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [
        {'action': 'allow', 'network': 'tcp', 'ip': ['127.0.0.1/32'], 'port': str(origin.server_port)}]}}],
}
call('runXray', {'xrayJson': json.dumps(config)})
end = time.monotonic() + 5
while True:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.2):
            break
    except OSError:
        if time.monotonic() >= end:
            raise
        time.sleep(.02)
ready = sys.argv[2]
with open(ready + '.tmp', 'w', encoding='ascii') as file:
    file.write(f'{port} {origin.server_port}')
os.replace(ready + '.tmp', ready)
origin.serve_forever()
