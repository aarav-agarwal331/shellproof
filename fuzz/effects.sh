#!/bin/bash
# fuzz/effects.sh SEED SECONDS (root, Linux, needs strace)
cd "$(dirname "$0")/.." && cargo build --release -q || exit 1
W=$(nproc)
for i in $(seq "$W"); do unshare --pid --fork --net --mount-proc python3 fuzz/effects.py "$i" "$W" "$1" "$2" & done; wait
python3 - "$W" <<'P'
import json, sys, collections
n = 0; per = collections.Counter(); bad = collections.defaultdict(list); missing = []
for i in range(1, int(sys.argv[1]) + 1):
    r = json.load(open(f"/tmp/shellproof-effects/{i}/result.json"))
    n += r["n"]; per.update(r["per"]); missing = r["missing"]
    for k, v in r["bad"].items(): bad[k] += v
print("commands run:", n, "programs:", len(per), "fewest runs:", per.most_common()[-6:], "not installed:", missing)
for k, v in bad.items():
    print("==", k, len(v))
    for c, w in sorted(v, key=lambda z: len(z[0]))[:4]: print("  ", c, "\n      ", w)
sys.exit(bool(bad))
P
