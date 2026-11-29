#!/bin/sh
# Build the variable-length syzkaller program generator.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$here/build"
cd "$here/syzgen"
go build -trimpath -o "$here/build/ctf-syzgen" .
echo "built $here/build/ctf-syzgen"
