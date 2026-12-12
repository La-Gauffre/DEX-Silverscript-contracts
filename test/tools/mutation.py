#!/usr/bin/env python3
"""Automated mutation testing of the DEX contracts.

For every contract in DEX/contrats/, generate mutants:
  * DEL  — delete one `require(...)` statement;
  * CMP  — flip one comparison boundary on a code line (`<`↔`<=`, `>`↔`>=`);
  * OFF  — remove one `+ 1` / `- 1` (rounding and off-by-one).
Each mutant is written into a COPY of the DEX directory (the real contracts
are never touched) and the prebuilt test binaries are run against it through
the DEX_SRC_DIR environment variable. A mutant is KILLED as soon as one test
fails; it SURVIVES if every test passes.

Usage: python3 -I DEX/test/tools/mutation.py [--jobs N] [--only File.sil]
Report: DEX/test/tools/results/mutation_report.md
"""
import argparse
import concurrent.futures as cf
import glob
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
DEX = os.path.join(ROOT, "DEX")
KR = os.path.join(ROOT, "KaspaRocket-Silverscript-Contract", "kcc20.sil")
RESULTS = os.path.join(DEX, "test", "tools", "results")
CONTRACTS = ["DexAmm.sil", "DexSwap.sil", "DexDeposit.sil", "DexWithdraw.sil", "WrappedKaspa.sil"]

# Test binaries to run, most likely killers first, per contract.
ORDER = {
    "DexAmm.sil": ["init_ab", "security_access", "swap_ab", "mint_burn_ab", "links_ab", "security_kaspa"],
    "DexSwap.sil": ["swap_ab", "treasury_ab", "security_fee", "security_kaspa", "security_cross_contract", "mixed_types_ab"],
    "DexDeposit.sil": ["mint_burn_ab", "security_liquidity", "links_ab", "mixed_types_ab"],
    "DexWithdraw.sil": ["mint_burn_ab", "security_liquidity", "mixed_types_ab", "links_ab"],
    "WrappedKaspa.sil": ["wkas_ab", "security_access", "security_cross_contract"],
}
ALL_TESTS = [
    "mint_burn_ab", "swap_ab", "treasury_ab", "links_ab", "init_ab", "mixed_types_ab", "wkas_ab",
    "security_access", "security_cross_contract", "security_fee", "security_kaspa", "security_liquidity",
    "security_invariant",
]


def binaries(workroot):
    """Copies the prebuilt test binaries, so that rebuilding the tests during
    a campaign cannot change them under our feet."""
    bindir = os.path.join(workroot, "bin")
    os.makedirs(bindir, exist_ok=True)
    out = {}
    for name in ALL_TESTS:
        cands = [p for p in glob.glob(os.path.join(ROOT, "target", "release", "deps", name + "-*"))
                 if os.access(p, os.X_OK) and not p.endswith(".d")]
        if not cands:
            sys.exit(f"missing test binary for {name}: run `cargo test -p dex-vm-tests --release --no-run` first")
        src = max(cands, key=os.path.getmtime)
        dst = os.path.join(bindir, name)
        shutil.copy2(src, dst)
        out[name] = dst
    return out


def code_part(line):
    i = line.find("//")
    return line if i < 0 else line[:i]


def find_requires(src):
    """(start, end) spans of every `require(...);` statement."""
    spans = []
    for m in re.finditer(r"\brequire\(", src):
        line_start = src.rfind("\n", 0, m.start()) + 1
        if "//" in src[line_start:m.start()]:
            continue
        depth, i = 0, m.end() - 1
        while i < len(src):
            if src[i] == "(":
                depth += 1
            elif src[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        end = src.index(";", i) + 1
        spans.append((m.start(), end))
    return spans


def mutants(src):
    out = []
    # DEL
    for (a, b) in find_requires(src):
        stmt = " ".join(src[a:b].split())
        out.append(("DEL", stmt[:110], src[:a] + "/* MUTANT */" + src[b:]))
    # CMP and OFF, line by line on code (not comments, not `for (`)
    offset = 0
    for line in src.splitlines(keepends=True):
        code = code_part(line)
        if code.strip().startswith(("for (", "for(")):
            offset += len(line)
            continue
        for m in re.finditer(r"(<=|>=|<(?![<=])|>(?![>=]))", code):
            op = m.group(1)
            # skip generics/types like byte[32] or struct arrows: only spaced operators
            if code[m.start() - 1:m.start()] != " " or code[m.end():m.end() + 1] != " ":
                continue
            new = {"<=": "<", "<": "<=", ">=": ">", ">": ">="}[op]
            pos = offset + m.start()
            mutated = src[:pos] + new + src[pos + len(op):]
            out.append(("CMP", f"{' '.join(code.split())[:90]}  [{op} → {new}]", mutated))
        for m in re.finditer(r" ([+-]) 1\b", code):
            pos = offset + m.start()
            mutated = src[:pos] + src[pos + len(m.group(0)):]
            out.append(("OFF", f"{' '.join(code.split())[:90]}  [remove '{m.group(0).strip()}']", mutated))
        offset += len(line)
    return out


def setup_workdir(path):
    if os.path.exists(path):
        shutil.rmtree(path)
    os.makedirs(os.path.join(path, "DEX", "contrats"))
    os.makedirs(os.path.join(path, "KaspaRocket-Silverscript-Contract"))
    for f in ["kcc20.sil", "mint.sil"]:
        shutil.copy(os.path.join(DEX, f), os.path.join(path, "DEX", f))
    for f in CONTRACTS:
        shutil.copy(os.path.join(DEX, "contrats", f), os.path.join(path, "DEX", "contrats", f))
    shutil.copy(KR, os.path.join(path, "KaspaRocket-Silverscript-Contract", "kcc20.sil"))


def run_mutant(job):
    idx, contract, kind, desc, text, bins, workroot = job
    wd = os.path.join(workroot, f"w{idx % 64}_{os.getpid()}_{idx}")
    setup_workdir(wd)
    with open(os.path.join(wd, "DEX", "contrats", contract), "w") as fh:
        fh.write(text)
    env = dict(os.environ, DEX_SRC_DIR=os.path.join(wd, "DEX"), DEX_FUZZ_ITERS="40")
    order = ORDER[contract] + [t for t in ALL_TESTS if t not in ORDER[contract]]
    verdict, killer = "SURVIVED", None
    for t in order:
        r = subprocess.run([bins[t], "--test-threads=2", "-q"], env=env, capture_output=True, text=True, timeout=900)
        if r.returncode != 0:
            out = r.stdout + r.stderr
            if "compile error" in out:
                verdict, killer = "INVALID", t
            else:
                failed = re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)
                verdict, killer = "KILLED", f"{t}::{failed[0] if failed else '?'}"
            break
    shutil.rmtree(wd, ignore_errors=True)
    return idx, contract, kind, desc, verdict, killer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--only")
    args = ap.parse_args()
    workroot = os.path.join(os.environ.get("TMPDIR", "/tmp"), "dex_mutation")
    os.makedirs(workroot, exist_ok=True)
    bins = binaries(workroot)
    jobs = []
    for c in CONTRACTS:
        if args.only and c != args.only:
            continue
        src = open(os.path.join(DEX, "contrats", c)).read()
        for kind, desc, text in mutants(src):
            jobs.append((len(jobs), c, kind, desc, text, bins, workroot))
    print(f"{len(jobs)} mutants", flush=True)
    t0 = time.time()
    results = []
    with cf.ProcessPoolExecutor(max_workers=args.jobs) as ex:
        for r in ex.map(run_mutant, jobs):
            results.append(r)
            print(f"[{len(results)}/{len(jobs)}] {r[1]} {r[2]} {r[4]} {r[5] or ''} :: {r[3]}", flush=True)
    dt = time.time() - t0
    os.makedirs(RESULTS, exist_ok=True)
    tot = {k: sum(1 for r in results if r[4] == k) for k in ["KILLED", "SURVIVED", "INVALID"]}
    with open(os.path.join(RESULTS, "mutation_report.md"), "w") as fh:
        fh.write("# Mutation testing report\n\n")
        fh.write(f"{len(results)} mutants in {dt/60:.1f} min — killed {tot['KILLED']}, survived {tot['SURVIVED']}, "
                 f"invalid (does not compile) {tot['INVALID']}.\n\n")
        fh.write("Operators: DEL = delete a `require`, CMP = flip a comparison boundary, OFF = remove a `± 1`.\n\n")
        fh.write("## Survivors\n\n| Contract | Op | Mutation |\n|---|---|---|\n")
        for r in results:
            if r[4] == "SURVIVED":
                fh.write(f"| {r[1]} | {r[2]} | `{r[3]}` |\n")
        fh.write("\n## Per contract\n\n| Contract | Mutants | Killed | Survived | Invalid |\n|---|---|---|---|---|\n")
        for c in CONTRACTS:
            rs = [r for r in results if r[1] == c]
            if rs:
                fh.write(f"| {c} | {len(rs)} | {sum(r[4]=='KILLED' for r in rs)} | {sum(r[4]=='SURVIVED' for r in rs)} | {sum(r[4]=='INVALID' for r in rs)} |\n")
        fh.write("\n## All mutants\n\n| # | Contract | Op | Verdict | Killed by | Mutation |\n|---|---|---|---|---|---|\n")
        for r in sorted(results):
            fh.write(f"| {r[0]} | {r[1]} | {r[2]} | {r[4]} | {r[5] or ''} | `{r[3]}` |\n")
    print(f"done in {dt/60:.1f} min: {tot}")


if __name__ == "__main__":
    main()
