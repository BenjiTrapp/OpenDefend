#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${1:-nightshift-build}
mkdir "$out"
cd "$out"
llvm-dlltool -m i386:x86-64 -d "$src/kernel32.def" -l kernel32.lib
clang --target=x86_64-pc-windows-msvc -O0 -c "$src/nightshift.c" -o nightshift.obj
lld-link /entry:start /subsystem:console /nodefaultlib /timestamp:0 /out:nightshift.exe nightshift.obj kernel32.lib
sha256sum nightshift.exe
