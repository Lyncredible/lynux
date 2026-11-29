#!/usr/bin/env python3
"""HTTPS fixture: serve DIR on 127.0.0.1 (guest: 10.0.2.2) with CERT/KEY.

Usage: fixture_https.py DIR CERT KEY   -- prints the port, then serves until killed.
"""
import functools, http.server, ssl, sys

d, cert, key = sys.argv[1:4]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
handler.func.log_message = lambda *a: None
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
