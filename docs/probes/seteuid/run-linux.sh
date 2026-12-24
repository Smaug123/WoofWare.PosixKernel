#!/bin/sh
# Run seteuid-linux.c as root in a throwaway container, and record what it prints.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp)
trap 'rm -f "$out"' EXIT
container run --rm --cap-add ALL -v "$here":/probe:ro docker.io/library/gcc:14 sh -c \
    'gcc -Wall -Werror -O1 -pthread -o /tmp/p /probe/seteuid-linux.c && /tmp/p' > "$out"
cp "$out" "$here/measured-linux-$(sed -n '1s/.*Linux \([0-9.]*\)[^ ]* \([^,]*\),.*/\1-\2/p' "$out")-root.txt"
