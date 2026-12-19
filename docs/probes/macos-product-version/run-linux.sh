#!/bin/sh
set -e
gcc -Wall -O1 -o /tmp/p /probe/macos-product-version.c
echo "# $(uname -sr) $(uname -m), $(ldd --version | head -1)"
/tmp/p
