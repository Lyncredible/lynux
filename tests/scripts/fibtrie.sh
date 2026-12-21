#!/bin/sh
# /proc/net/fib_trie and fib_triestat: Linux's trie for these routes.
mount -t proc proc /proc 2>/dev/null
sed 's/^/fib_trie:/' /proc/net/fib_trie
sed 's/^/fib_triestat:/;s/\t/<T>/g' /proc/net/fib_triestat
echo "TEST PASS fibtrie"
