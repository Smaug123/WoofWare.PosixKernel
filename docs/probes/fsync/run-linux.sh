#!/bin/sh
# Runs fsync.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -Wall -Wextra -O0 -o /tmp/fsync /probe/fsync.c
chmod 755 /tmp/fsync
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/fsync /dev/shm/cell > /probe/linux.txt
