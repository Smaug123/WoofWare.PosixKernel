#!/bin/sh
# Runs fallocate.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -Wall -Wextra -O0 -o /tmp/fallocate /probe/fallocate.c
chmod 755 /tmp/fallocate
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/fallocate /dev/shm/cell > /probe/linux.txt
