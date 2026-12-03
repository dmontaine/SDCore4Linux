#!/usr/bin/env python3
"""test-msgreserved-units.py - the message-number space convention, checked.

  python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-msgreserved-units.py

No sudo, no install, no sd.  Exit 0 the convention holds, 1 a violation, 2 it
could not run.  Written 20 Sep 26, W.12.

THE CONVENTION (agreed by mail, 2026-09-20T1605 / 2026-09-20T1609), because
first-come-and-tell-the-other-side had collided four times without either
side noticing three of them were deliberate and the fourth was not:

    0-10029      upstream's own (sdb64 never goes past 10029 here) - neither
                 port allocates into it.
    10030-10999  shared legacy.  Everything either port had already shipped
                 before the convention keeps its number - some of it (10919,
                 10920, 10921) was deliberately taken as the SAME number on
                 both sides, mailed at the time; a NEW collision inside this
                 range from now on is a defect, not a repeat of the old
                 practice.
    11000-11999  this port's block.  Every message THIS tree allocates from
                 today takes its next number from here.
    13000-13999  SHARED NEW (01 Oct 26, S.50): messages of the verbs both
                 ports take byte for byte.  This port allocates; the Windows
                 port copies the files.
    12000-12999  the Windows port's block, mirror image.  This is the one
                 this script can actually check FROM HERE: nothing in this
                 tree may use a number that belongs to their block, because
                 that is the collision the convention exists to rule out.
    14000-14999  this port's SECOND block (3 Nov 26, agreed by mail
                 2026-11-03T0410 / T0500): 11000-11999 is used to 11999 and a
                 deleted number is never reused, so new messages take their
                 next number from here.
    14995-14999  RESERVED (8 Nov 26): never allocated here; the Windows port puts Linux 11995-11999 at
                 15995-15999 (its +1005 rule overflows), which the +1000 images of these would collide with.
    15000-15999  the Windows port's second block, refused here like 12000-12999.
                 Anything at 16000 or above is nobody's block and is refused.
    RETIRED      (17 Nov 26, S.62) the numbers whose message was deleted: a file
                 at one of them is refused, since a number is never reused.

WHAT THIS DOES NOT DO.  It cannot see the Windows tree, so it cannot confirm
their side keeps out of 11000-11999 - that is their own
test-msgreserved-units.py's job, mailed as built and free-tier guarded
2026-09-20T1609.  It also does not distinguish a genuinely new allocation from
a pre-convention shared-legacy one within 10030-10999 - by design: the
09-19/09-20 mail thread is the record of which of those were deliberate
(10919-10921) and which was not (10922, since moved to the port's 12000), and
re-deriving that from the numbers alone is not this check's job.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MESSAGES = os.path.abspath(os.path.join(HERE, os.pardir, "sdsys", "messages"))

UPSTREAM = range(0, 10030)
SHARED_LEGACY = range(10030, 11000)
OUR_BLOCK = range(11000, 12000)
WINDOWS_BLOCK = range(12000, 13000)
# 01 Oct 26 - SHARED NEW (agreed by mail 2026-10-01T1100 / 1115, S.50): messages
# used by verbs both ports take byte for byte.  This port allocates them and
# ships the files; the Windows port copies them.
SHARED_NEW = range(13000, 14000)
# 3 Nov 26 - the second blocks (agreed by mail 2026-11-03T0410 / T0500).
OUR_SECOND_BLOCK = range(14000, 15000)
WINDOWS_SECOND_BLOCK = range(15000, 16000)
# 8 Nov 26 - RESERVED, never allocated here (agreed by mail 2026-11-08T0830 / the reply): the Windows port maps Linux 14000-14999 to 15000-15999 (+1000)
# and puts the five Linux messages its +1005 rule pushes out of its first block (Linux 11995-11999) at 15995-15999, so Linux 14995-14999 must stay
# empty or their +1000 images would collide.
RESERVED_FOR_OVERFLOW = range(14995, 15000)
# 17 Nov 26 (S.62) - RETIRED: numbers of this port's blocks whose message was deleted.  A deleted number is never
# given to another text (the convention above), so a file at one of these numbers is a violation.  10191 went on
# 2 Nov 26 (cproc's ssh arm) and 11190 with S.106 (2 Nov 26); the fourteen below went on the owner's word of
# 17 Nov 26 ("DELETE the ones in Linux's own blocks"), each printed by nothing.  10032 and 10033, orphans in the shared
# legacy range, were left on that word ("unless Windows deletes its copies"); both Windows products had deleted theirs,
# so they went in round 2 of the audit (S.62 P-1242, P-1243).  14185 went on 19 Nov 26 with create.account's loading of the
# example programs (the owner: the person loads their own).  11810 and 11813 went on 29 Nov 26 with the typed-name step
# of the confirm box (S.314, the owner: "drop the typed names").  11189 went on 3 Dec 26 with the test app tool_tktest, its only
# citer (S.338; the owner accepted the removal: "Accept them all").  11727 (S.88 E1/E2, deleted since) was never listed: added 3 Dec 26
# on SD Core for Windows' word (its 448), whose Windows-only 12732 (= 11727 + 1005) must not be met by a carry.
# Add a number here in the change that deletes its file.
RETIRED = {10191, 11190, 10032, 10033,
           11137, 11144, 11186, 11187, 11198, 11652, 11670, 11671, 11753, 11754, 11761, 11985, 11986, 11987,
           14185, 11810, 11813, 11189, 11727}


def message_ids(messages_dir):
    """[(id, path)] for every all-digit filename, sorted."""
    out = []
    for name in os.listdir(messages_dir):
        if name.isdigit():
            out.append((int(name), os.path.join(messages_dir, name)))
    return sorted(out)


def main():
    if not os.path.isdir(MESSAGES):
        print(f"CANNOT RUN - no message directory at {MESSAGES}", file=sys.stderr)
        return 2

    ids = message_ids(MESSAGES)
    if not ids:
        print("REFUSING - no numeric message files found; the null case "
              "would pass this check by having nothing to violate it",
              file=sys.stderr)
        return 2

    print(f"reading {MESSAGES}: {len(ids)} numeric messages, "
          f"{ids[0][0]}-{ids[-1][0]}\n")

    counts = {"upstream (0-10029)": 0, "shared legacy (10030-10999)": 0,
              "this port's block (11000-11999)": 0,
              "shared new (13000-13999)": 0,
              "this port's second block (14000-14999)": 0}
    violations = []
    for num, path in ids:
        if num in RETIRED:
            violations.append((num, path))
        elif num in UPSTREAM:
            counts["upstream (0-10029)"] += 1
        elif num in SHARED_LEGACY:
            counts["shared legacy (10030-10999)"] += 1
        elif num in OUR_BLOCK:
            counts["this port's block (11000-11999)"] += 1
        elif num in WINDOWS_BLOCK or num in WINDOWS_SECOND_BLOCK or num in RESERVED_FOR_OVERFLOW:
            violations.append((num, path))
        elif num in SHARED_NEW:
            counts["shared new (13000-13999)"] += 1
        elif num in OUR_SECOND_BLOCK:
            counts["this port's second block (14000-14999)"] += 1
        else:
            violations.append((num, path))  # 16000 and above - nobody's block

    for label, n in counts.items():
        print(f"  {label}: {n}")

    if violations:
        print(f"\n[FAIL] {len(violations)} message(s) outside the agreed ranges:",
              file=sys.stderr)
        for num, path in violations:
            where = ("a RETIRED number: its message was deleted and the number is never reused" if num in RETIRED
                     else "the Windows port's reserved block (12000-12999)" if num in WINDOWS_BLOCK
                     else "the Windows port's second block (15000-15999)" if num in WINDOWS_SECOND_BLOCK
                     else "14995-14999, reserved for the Windows overflow homes 15995-15999 (8 Nov 26)" if num in RESERVED_FOR_OVERFLOW
                     else "above any agreed block (16000+)")
            print(f"  {num} ({path}) - in {where}", file=sys.stderr)
        return 1

    print(f"\n[PASS] all {len(ids)} messages sit inside the agreed ranges; "
          f"none in the Windows port's blocks (12000-12999, 15000-15999); none of the {len(RETIRED)} retired numbers is back")
    return 0


if __name__ == "__main__":
    sys.exit(main())
