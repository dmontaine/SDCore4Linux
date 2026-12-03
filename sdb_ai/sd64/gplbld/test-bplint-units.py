#!/usr/bin/env python3
"""test-bplint-units.py - the SD BASIC lint (gplbld/bplint.py) finds each trap it is for, and the shipped gpl.bp reads clean.

  python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-bplint-units.py

No sudo, no install, no sd.  Exit 0 all rows passed, 1 a row failed, 2 it could not run.

START-HISTORY:
3 Dec 26 dm  Written with bplint.py (S.330, the hooks-and-skills design of 3 Dec, H3).
END-HISTORY

WHY.  No free check compiles BASIC: a program a session writes is first compiled by a sandbox build, and the traps bplint
reads for (a doubled quote, closeseq, sd as a variable, two spellings of one name, a PRINT ':' that does not continue the
line) each cost a build.  This check holds the lint to its job:
  1. the compiler's tables are read from bcomp, op_str3.c, sddefs.h and op_xfun.c (the null case refused: too few words read);
  2. each mutant of bplint.MUTANTS - the historical bad line where there is one - is found, by exactly its own check, and its
     control (the fixed line) is not;
  3. a mutant planted in a copy of a real program is found there (the tree scan reads real programs, not only snippets);
  4. every program of sdsys/gpl.bp (headers *.h skipped) has no error beyond gplbld/bplint-baseline.txt (none today);
     warnings are counted and printed, never failed;
  5. no program takes 200 ms or more to lint (the hook runs after every Edit or Write of a program).
"""

import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    import bplint
except Exception as e:  # pragma: no cover - reported, not raised
    print("test-bplint-units: cannot run - bplint.py did not load: %s" % e)
    sys.exit(2)

passed = failed = 0
LIMIT = 0.200


def row(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name + ("   <- " + detail if detail else ""))


def main():
    t0 = time.time()
    try:
        tb = bplint.tables_for(bplint.SD64)
    except OSError as e:
        print("test-bplint-units: cannot run - %s" % e)
        return 2
    load = time.time() - t0
    probs = tb.problems()
    row("the compiler's tables were read in %.0f ms (%d statements, %d intrinsics, constants %s, operator words %s)"
        % (load * 1000, len(tb.statements), len(tb.intrinsics), " ".join(sorted(tb.constants)), " ".join(sorted(tb.opnames))),
        not probs, "; ".join(probs))
    if probs:
        print("test-bplint-units: cannot run - the tables are not trustworthy")
        return 2

    # 2. the mutants and their controls
    for check, bad, good in bplint.MUTANTS:
        got = [f.check for f in bplint.lint_text(bplint.PROLOGUE + bad + "return\n", "mutant", tb)]
        row("mutant %s found: %s" % (check, bad.split("\n")[0]), check in got and all(c == check for c in got), "got %r" % got)
        got = [f.check for f in bplint.lint_text(bplint.PROLOGUE + good + "return\n", "control", tb)]
        row("control %s passes: %s" % (check, good.split("\n")[0]), not got, "got %r" % got)

    # 3. a mutant planted in a copy of a real program
    progs = bplint.gplbp_programs()
    src = os.path.join(bplint.SD64, "sdsys", "gpl.bp", "_fold")
    tmp = tempfile.mkdtemp(prefix="bplint-units.")
    try:
        copy = os.path.join(tmp, "_fold")
        shutil.copy(src, copy)
        before = [f.check for f in bplint.lint_file(copy, tb)]
        with open(copy, "rb") as f:
            text = f.read().decode("latin-1")
        text = text.replace("\n   return", "\n   closeseq f\n   return", 1)
        with open(copy, "wb") as f:
            f.write(text.encode("latin-1"))
        after = [f.check for f in bplint.lint_file(copy, tb)]
        row("a closeseq planted in a copy of gpl.bp/_fold is found (before %r, after %r)" % (before, after),
            not before and after == ["E2"])
    finally:
        shutil.rmtree(tmp)

    # 4 and 5. the shipped tree, timed per program
    keep = bplint.load_baseline()
    errors, warns, slow, lines = [], [], [], 0
    for p in progs:
        t = time.time()
        found = bplint.unbaselined(bplint.lint_file(p, tb), keep)
        dt = time.time() - t
        if dt >= LIMIT:
            slow.append("%s %.0f ms" % (os.path.basename(p), dt * 1000))
        errors += [f for f in found if not f.warning]
        warns += [f for f in found if f.warning]
    row("read %d programs of gpl.bp (headers skipped)" % len(progs), len(progs) > 400)
    row("no error in the shipped gpl.bp beyond the baseline (%d kept there)" % len(keep), not errors,
        "; ".join(str(f) for f in errors[:6]))
    for f in errors[:40]:
        print("      " + str(f))
    print("  [INFO] %d warning(s) on the shipped tree (warnings never fail)" % len(warns))
    for f in warns[:20]:
        print("      " + str(f))
    row("every program linted in under %d ms, the tables loaded once (%.0f ms)" % (LIMIT * 1000, load * 1000), not slow, "; ".join(slow))

    print("test-bplint-units: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
