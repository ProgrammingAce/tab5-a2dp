#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
OUT=$(mktemp "${TMPDIR:-/tmp}/a2dp-br-tests.XXXXXX")
trap 'rm -f "$OUT"' EXIT HUP INT TERM
run() {
  ${CC:-cc} ${1:-} -std=c99 -O1 -Wall -Wextra -Werror \
    -Icomponents/br_baseband/include -Itests/br \
    components/br_baseband/src/*.c tests/br/*.c -o "$OUT"
  "$OUT"
}
run
# Again with 32 bits, like the P4: a length from the headset can wrap around there. Left out where the compiler can't.
if printf '#include <stdio.h>\nint main(void) { return 0; }\n' | ${CC:-cc} -m32 -x c - -o "$OUT" 2>/dev/null && "$OUT"; then
  run -m32
else
  echo "32-bit run left out: ${CC:-cc} can't build for 32 bits"
fi
