#!/bin/bash
# Compile les contrats du DEX (arguments factices) et affiche leur taille.
# Usage : DEX/test/tools/build.sh DexAmm DexGovernance …
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="${TMPDIR:-/tmp}/dexbuild"; mkdir -p "$OUT"
for f in "$@"; do
  echo "== $f"
  python3 -I "$ROOT/DEX/test/tools/ctor.py" "$ROOT/DEX/contrats/$f.sil" "$OUT/$f.args.json" || continue
  rm -f "$OUT/$f.json"
  "$ROOT/target/release/silverc" "$ROOT/DEX/contrats/$f.sil" --constructor-args "$OUT/$f.args.json" -o "$OUT/$f.json" 2>&1 | head -25
  [ -f "$OUT/$f.json" ] && python3 -I -c "
import json,sys;n=sys.argv[1];x=json.load(open(sys.argv[2]))['contracts'][n];c=x['compiled'];b=c['bytecode']
print('OK bytecode',len(b)//2 if isinstance(b,str) else len(b),'| state',c['state_span']['len'],'|',list(x['entries']))" "$f" "$OUT/$f.json"
done
