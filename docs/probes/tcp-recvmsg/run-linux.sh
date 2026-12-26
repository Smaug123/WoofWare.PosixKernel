#!/bin/sh
# Runs tcp-recvmsg.c in a Linux container, as uid 1000:
#   container run --rm -v "$PWD":/probe gcc:14 sh /probe/run-linux.sh
set -eu
gcc -pthread -Wall -Wextra -O0 -o /tmp/tcp-recvmsg /probe/tcp-recvmsg.c
chmod 755 /tmp/tcp-recvmsg
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/tcp-recvmsg
