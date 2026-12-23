#!/bin/sh
# Runs preadv-pwritev.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -Wall -Wextra -O0 -o /tmp/preadv-pwritev /probe/preadv-pwritev.c
chmod 755 /tmp/preadv-pwritev
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/preadv-pwritev /dev/shm/cell > /probe/linux.txt
