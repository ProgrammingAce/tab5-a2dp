#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp "${TMPDIR:-/tmp}/a2dp-progress.XXXXXX")
trap 'rm -f "$out"' EXIT HUP INT TERM
for t in a2dp_progress_test a2dp_rate_test; do
    ${CXX:-c++} -std=c++11 -Wall -Wextra -Werror -fsanitize=address,undefined \
        -Imain "tests/br/$t.cpp" -o "$out"
    "$out"
done
# The SBC limits are checked against the project's encoder. That is C, so it is compiled on its own.
dir=$(mktemp -d "${TMPDIR:-/tmp}/a2dp-sbc.XXXXXX")
trap 'rm -rf "$out" "$dir"' EXIT HUP INT TERM
enc=components/sbc_enc
inc="-isystem $enc/include -isystem $enc/include/common -isystem $enc/include/stack -isystem $enc/include/osi"
for f in "$enc"/src/*.c; do
    ${CC:-cc} -O1 -w -fsanitize=address $inc -c "$f" -o "$dir/$(basename "$f").o"
done
${CXX:-c++} -std=c++11 -Wall -Wextra -Werror -fsanitize=address,undefined \
    -Imain -Icomponents/br_baseband/include $inc tests/br/a2dp_sbc_test.cpp "$dir"/*.o -o "$out"
"$out"
