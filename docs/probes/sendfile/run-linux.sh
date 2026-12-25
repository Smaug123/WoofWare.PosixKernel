#!/bin/sh
# Runs sendfile.c in a Linux container, on a tmpfs, as uid 1000.
set -eu
gcc -pthread -Wall -Wextra -O0 -o /tmp/sendfile /probe/sendfile.c
chmod 755 /tmp/sendfile
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/sendfile /dev/shm/cell > /probe/linux.txt
