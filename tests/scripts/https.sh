#!/bin/sh
# HTTPS against the local fixture ($FIXTURE, CA in /tests/fixture-ca.pem):
# curl (OpenSSL) and git clone (libcurl-gnutls).
set -e
CA=/tests/fixture-ca.pem
curl -fsS --cacert $CA -o /tmp/hello "$FIXTURE/hello.txt"
[ "$(cat /tmp/hello)" = fixture-ok ]
# Certificate verification is enforced: no CA, no connection.
if curl -fsS -o /dev/null "$FIXTURE/hello.txt" 2>/dev/null; then echo "FAIL: untrusted cert accepted"; exit 1; fi
cd /tmp
git -c http.sslCAInfo=$CA clone -q "$FIXTURE/repo.git" repo
[ "$(cat repo/README)" = "hello from fixture" ]
echo "TEST PASS https"
