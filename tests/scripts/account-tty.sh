#!/bin/sh
# Account tools at a terminal: passwords typed right and wrong, expired
# accounts, held locks, and account files that can't be written. Changes only
# this disposable guest's account files.
# ABI lines are compared with Linux by tests/compare-tools.sh.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec python3 /tests/account-tty.py
