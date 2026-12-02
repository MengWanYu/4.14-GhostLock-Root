#!/bin/bash
# scripts/mod_build.sh <moddir-name> — build a tiny out-of-tree module under build/mod-<name>/
set -e
REPO=/g/Brands/vivo/Y系列/y7s-adapt
source "$REPO/build/buildenv.sh"
NAME="$1"
[ -z "$NAME" ] && { echo "usage: mod_build.sh <name>"; exit 2; }
SRC="$REPO/build/mod-$NAME"
KDIR="$REPO/build/linux-4.14.186"
kmake -C "$KDIR" LOCALVERSION=-g42c8c426e-dirty M="$SRC" -j4 modules 2>&1 | tail -25
ls -l "$SRC"/*.ko
