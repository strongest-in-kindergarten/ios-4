#!/usr/bin/env python3
"""Test-only TLS origin. Private key/cert are public fixtures, never for production."""
import http.server
import ssl

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/secure-proof':
            self.send_error(404)
            return
        body = b'RAYFINDER_LOCAL_TLS_OK'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        print('origin:', fmt % args, flush=True)

class TLSServer(http.server.HTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        print('origin: TCP accepted', address, flush=True)
        sock.settimeout(8)
        try:
            wrapped = self.context.wrap_socket(sock, server_side=True)
            print('origin: TLS handshake complete', flush=True)
            return wrapped, address
        except (OSError, ssl.SSLError) as error:
            print('origin: TLS handshake failed:', repr(error), flush=True)
            sock.close()
            raise

server = TLSServer(('127.0.0.1', 48771), Handler)
server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.context.load_cert_chain('TestSupport/generated/server-cert.pem', 'TestSupport/generated/server-key.pem')
print('Test-only TLS origin listening on 127.0.0.1:48771', flush=True)
server.serve_forever()
