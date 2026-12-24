#!/bin/sh
# Runs getcwd.c in a Linux container, on a tmpfs, as uid 1000.
#
#   container run --rm -v "$PWD/docs/probes/getcwd":/probe gcc:14 sh /probe/run-linux.sh
set -eu
gcc -Wall -Wextra -O0 -o /tmp/getcwd /probe/getcwd.c
chmod 755 /tmp/getcwd
mkdir /dev/shm/cell
chmod 0777 /dev/shm/cell
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/getcwd /dev/shm/cell > /probe/linux.txt
