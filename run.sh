#!/bin/bash
# zlib CVE-2018-25032 补丁对比验证：1.2.11 必崩（ASAN 越界），1.2.12 必通过。
# 用法（WSL Kali）：bash projects/re/lab05-patchdiff/run.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
work=/tmp/lab05-zlib
rm -rf "$work" && mkdir -p "$work"
cd "$work"

for v in 1.2.11 1.2.12; do
  tar xzf "$here/vendor/zlib-$v.tar.gz"
  ( cd "zlib-$v" \
    && CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer" ./configure --static >/dev/null \
    && make -j8 libz.a >/dev/null 2>&1 ) || { echo "FAIL build $v"; exit 2; }
  gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer -I "zlib-$v" -o "poc-$v" "$here/poc.c" "zlib-$v/libz.a" -lm 2>/dev/null \
    || { echo "FAIL link $v"; exit 2; }
done

python3 "$here/gen.py" input.bin >/dev/null
export ASAN_OPTIONS=detect_leaks=0

fail=0
./poc-1.2.11 < input.bin > out-1.2.11.bin 2> err-1.2.11.txt; rc_before=$?
before_ok=0
if [ "$rc_before" -ne 0 ] && grep -q "ERROR: AddressSanitizer" err-1.2.11.txt && grep -q "trees.c:1091" err-1.2.11.txt; then
  before_ok=1
fi
echo "before: exit=$rc_before $(grep -m1 -oE 'AddressSanitizer: [a-z-]+overflow' err-1.2.11.txt) $(grep -m1 -oE 'trees\.c:[0-9]+' err-1.2.11.txt)"
[ "$before_ok" = 1 ] || { echo "FAIL before: 1.2.11 没有按 CVE 崩溃"; fail=1; }

./poc-1.2.12 < input.bin > out-1.2.12.bin 2> err-1.2.12.txt; rc_after=$?
after_ok=0
if [ "$rc_after" -eq 0 ] && grep -q "ret=1" err-1.2.12.txt; then after_ok=1; fi
echo "after : exit=$rc_after $(head -1 err-1.2.12.txt)"
[ "$after_ok" = 1 ] || { echo "FAIL after: 1.2.12 结果异常"; fail=1; }

mkdir -p "$here/evidence"
cp err-1.2.11.txt err-1.2.12.txt "$here/evidence/" 2>/dev/null
[ "$fail" = 0 ] && echo "LAB05_PATCHDIFF: PASS (1.2.11 崩 / 1.2.12 通过)" || echo "LAB05_PATCHDIFF: FAIL"
exit "$fail"
