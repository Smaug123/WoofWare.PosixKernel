#!/bin/sh
# Runs fifo-inode.c in a Linux container, as fifo-inode.c's header says: once
# as uid 1000 and once as root, each in a directory of its own, with far/ and
# farsg/ in group 4321, which neither caller is in. The directories are on
# ext4: the container mounts /dev/shm noexec, which would decide a regular
# file's X_OK.
set -eu
gcc -Wall -Wextra -O0 -o /tmp/fifo-inode /probe/fifo-inode.c
chmod 755 /tmp/fifo-inode
for uid in 1000 0; do
    cell=/tmp/fifo-inode-$uid
    mkdir "$cell" "$cell/far" "$cell/farsg"
    chgrp 4321 "$cell/far" "$cell/farsg"
    chmod 0777 "$cell" "$cell/far"
    chmod 02777 "$cell/farsg"
    (
        cd "$cell"
        setpriv --reuid "$uid" --regid "$uid" --clear-groups /tmp/fifo-inode
    ) > "/probe/linux-uid$uid.txt"
done
