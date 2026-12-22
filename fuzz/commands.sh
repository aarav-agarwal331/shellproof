#!/bin/bash
# fuzz/commands.sh SEED SECONDS (root, Linux; PYTHON must have bashlex, tree-sitter and tree-sitter-bash)
cd "$(dirname "$0")/.." && cargo build --release -q || exit 1
PY=${PYTHON:-python3} W=$(nproc) TOP=/tmp/shellproof-commands
rm -rf $TOP
for i in $(seq "$W"); do
  B=$TOP/$i; mkdir -p $B/cwd $B/bin; touch $B/log
  gcc -O1 -w -DLOG="\"$B/log\"" fuzz/recorder.c -o $B/bin/aa || exit 1
  for s in bb cc dd; do cp $B/bin/aa $B/bin/$s; done
  for t in bash env timeout xargs nohup; do ln -sf /usr/bin/$t $B/bin/$t; done
  cp target/release/shellproof $B/sp
done
chmod -R a+rX $TOP
for i in $(seq "$W"); do unshare --pid --fork --mount-proc --net "$PY" fuzz/commands.py "$i" "$1" "$2" > $TOP/$i/out.json & done; wait
"$PY" - "$W" <<'P'
import json, sys, collections
t = collections.Counter(); ex = collections.defaultdict(list)
for i in range(1, int(sys.argv[1]) + 1):
    r, e = json.load(open(f"/tmp/shellproof-commands/{i}/out.json"))
    t.update(r)
    for k, v in e.items(): ex[k] += v
print(dict(t))
for z in sorted(ex["ours"], key=lambda z: len(z[0]))[:14]: print(repr(z[0]), "RAN", z[1], "SAW", z[2])
sys.exit(t["ours_miss"] > 0 or t["ran"] == 0)
P
