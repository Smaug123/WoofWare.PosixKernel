#!/bin/sh
# Runs readv-writev.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -pthread -Wall -Wextra -O0 -o /tmp/readv-writev /probe/readv-writev.c
chmod 755 /tmp/readv-writev
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/readv-writev /dev/shm/cell > /probe/linux.txt
