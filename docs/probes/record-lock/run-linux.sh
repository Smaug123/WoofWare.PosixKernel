#!/bin/sh
# Runs record-lock.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -Wall -Wextra -O0 -o /tmp/record-lock /probe/record-lock.c
chmod 755 /tmp/record-lock
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/record-lock 20 100 /dev/shm/cell > /probe/linux.txt
