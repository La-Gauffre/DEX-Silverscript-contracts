# Génère des arguments de constructeur factices pour compiler un contrat.
import re, sys, json
src = re.sub(r"//[^\n]*", "", open(sys.argv[1]).read())
m = re.search(r'contract\s+\w+\s*\((.*?)\)\s*\{', src, re.S)
args = []
for p in [x.strip() for x in m.group(1).split(',') if x.strip()]:
    t = p.split()[0]
    if t == 'int': args.append({"kind":"int","value":1})
    elif t == 'bool': args.append({"kind":"bool","value":False})
    elif t == 'pubkey': args.append({"kind":"bytes","value":[1]*32})
    elif t.startswith('byte['):
        n = int(t[5:-1]) if t[5:-1] else 4
        args.append({"kind":"bytes","value":[7]*n})
    else: raise SystemExit("type? "+t)
json.dump(args, open(sys.argv[2],'w'))
