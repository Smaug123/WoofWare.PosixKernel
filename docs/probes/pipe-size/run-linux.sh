#!/bin/sh
# Runs pipe-size.c in a Linux container: as uid 1000 with the traces, and as
# root without them.
set -eu
gcc -Wall -Wextra -O0 -pthread -o /tmp/pipe-size /probe/pipe-size.c
chmod 755 /tmp/pipe-size
setpriv --reuid 1000 --regid 1000 --clear-groups /tmp/pipe-size 12 200 > /probe/linux-uid1000.txt
/tmp/pipe-size 0 0 > /probe/linux-root.txt
