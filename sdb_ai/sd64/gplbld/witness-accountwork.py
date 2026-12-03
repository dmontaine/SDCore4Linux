#!/usr/bin/env python3
#
# witness-accountwork.py - account-work-spec B6 (S.323): the Linux behaviour suite for "working on another account", on a FRESH INSTALL of SD Core
# for Linux (owner, 2 Dec 2026: "Behaviors need to be the same between the two Core versions"; the Windows pair is verify-accountwork.ps1).
#
#   python3 /tmp/witness-accountwork.py            on the VM, as the installing user (NOT root, NOT under sudo; every privileged step is its own sudo)
#   AM_DIR=/tmp/am python3 /tmp/witness-accountwork.py    T8 too: AM_DIR holds AccountMigration's sdexport and sdimport (its commit is printed)
#
# START-HISTORY:
# 3 Dec 26 dm   New (S.323): T1-T7, T9, T10 of the spec's table; T8 (sdimport, B5) is the AccountMigration work's and is reported NOT RUN.
# 3 Dec 26 dm   S.325 (owner, "429 yes": a group account may have sh-on / os-on): F0 reads zwg's "SH yes, OS.EXECUTE yes"; T6b zwu has a shell in zwg
#               and ztos runs there as zwu; T9e run.in zwg run bp ztos runs the OS command as sdrunin.  T8 (B5): AccountMigration's sdexport exports
#               zwa, its sdimport (run from SDSYS) loads the dump into a new group account zwi, the run.in lines its report lists compile the
#               programs, every file made there is in sdg_zwi with group write, and the member zwu runs an imported program in zwi.
# 3 Dec 26 dm   (SD Core for Windows' T1400 point 1) T3a-c and T10 require WHO to name zwa (the LOGTO was admitted) and count the refusals
#               themselves (bp.edit, three ZTW REFUSED, OS.EXECUTE refused), so a refused LOGTO can no longer pass them vacuously.
# 3 Dec 26 dm   S.328 (SD Core for Windows' T2): T2d copies the upper-case program BP ZTU into zwa, compiled and run there.
# END-HISTORY
#
# THE FIXTURE, made through SDSYS and left on the throwaway VM (the clone is deleted after the run): user accounts zwa (os-on, sh-on), zwb and zwu,
# and the group account zwg (sh-on, os-on, bp-on) with zwu added.  SDSYS is entered as witness-entries.py enters it: the audit loginuid set to
# sdsys's uid, then sudo -u sdsys sd, TCL lines on a pipe (typed at the bottom command processor, so a LOGTO there counts as typed).  The four
# programs are written into SDSYS's bp as the sdsys user and compiled there; copy.to.account carries them out.
# WHAT IT READS, NOT WHAT IT IS TOLD: each session's own output (the null case refused: a session that printed nothing fails its row), stat of the
# files on disk (owner, group, mode), and the audit trail.  Passwords are generated here and never printed.
#
# Exit 0 every row passed, 1 a row failed, 2 could not run.

import os
import random
import re
import string
import subprocess
import sys

SDSYS_DIR = "/usr/local/sdsys"
SD = SDSYS_DIR + "/bin/sd"
UROOT = "/home/sd/user_accounts"
GROOT = "/home/sd/group_accounts"
PW_TEXT = "Zz9-" + "".join(random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(14))
ROWS = []

PROGS = {
    "zt1": "program zt1\ncrt 'ZT1 RAN IN ' : @who\nend\n",
    "ztos": "program ztos\ncrt 'ZTOS START'\nos.execute 'whoami' capturing w\ncrt 'ZTOS WHO=' : trim(w<1>)\nend\n",
    "ztw": ("program ztw\n"
            "s = trim(@sentence)\n"
            "op = field(s, ' ', 4) ; fn = field(s, ' ', 5) ; id = field(s, ' ', 6) ; txt = field(s, ' ', 7, 99)\n"
            "convert '^' to @fm in txt\n"
            "begin case\n"
            "   case op = 'n' ; open fn to f else crt 'ZTW NOOPEN ' : status() ; stop\n"
            "   case op = 'd' ; open 'DICT', fn to f else crt 'ZTW NOOPEN ' : status() ; stop\n"
            "   case 1 ; openpath fn to f else crt 'ZTW NOOPEN ' : status() ; stop\n"
            "end case\n"
            "write txt to f, id on error crt 'ZTW REFUSED ' : status() ; stop\n"
            "crt 'ZTW WROTE ' : id\n"
            "end\n"),
    "ztlg": "program ztlg\nexecute 'LOGTO sdsys'\ncrt 'ZTLG AFTER WHO=' : @who\nend\n",
    "ztwho": "program ztwho\ncrt 'ZTWHO=' : @logname : ' ACCOUNT=' : @who\nend\n",
    "ZTU": "program ztu\ncrt 'ZTU RAN'\nend\n",                    # S.328: a program named in upper case, as a QM account names them (T2d)
}


def sh(cmd):
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, encoding="latin-1").stdout


def clean(b):
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", b.decode("latin1")).replace("\r", "")


def show(title, lines, out):
    print("  --- %s ---" % title, flush=True)
    for ln in lines:
        print("      > " + ("(password)" if ln == PW_TEXT else ln), flush=True)
    for ln in out.splitlines()[-60:]:
        if ln.strip():
            print("      | " + ln[:220], flush=True)
    if not out.strip():
        print("      (the session printed NOTHING - the null case)", flush=True)


def sdsys(title, lines):
    inner = 'printf "%s\\n" "$(id -u sdsys)" > /proc/self/loginuid 2>/dev/null; exec sudo -u sdsys "$1"'
    r = subprocess.run(["sudo", "sh", "-c", inner, "sd-run", SD], input=("\nTERM 200,9999\n%s\nOFF\n" % "\n".join(lines)).encode(),
                       cwd=SDSYS_DIR, capture_output=True, timeout=600)
    out = clean(r.stdout + r.stderr)
    show("SDSYS: " + title, lines, out)
    return out


def user(u, acct_dir, title, lines):
    r = subprocess.run(["sudo", "-u", u, "-H", "sh", "-c", 'cd "$1" && exec "$2"', "wsa", acct_dir, SD],
                       input=("\nTERM 200,9999\n%s\nOFF\n" % "\n".join(lines)).encode(), capture_output=True, timeout=300)
    out = clean(r.stdout + r.stderr)
    show("%s's own session: %s" % (u, title), lines, out)
    return out


def row(name, ok, detail=""):
    ROWS.append((name, bool(ok)))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("" if ok else "\n      evidence: " + detail[-600:].replace("\n", " | "))), flush=True)


def stat(p):
    return sh("sudo stat -c '%%U:%%G %%a' '%s' 2>&1" % p).strip()


def audit_count():
    return int(sh("sudo wc -l < %s/audit" % SDSYS_DIR).strip() or "0")


def audit_since(n):
    return sh("sudo tail -n +%d %s/audit" % (n + 1, SDSYS_DIR))


def main():
    for x in ("zwa", "zwb", "zwu", "zwg"):
        if sh("getent passwd %s; getent group sdu_%s sdg_%s" % (x, x, x)).strip() or os.path.exists("%s/%s" % (UROOT, x)) or os.path.exists("%s/%s" % (GROOT, x)):
            print("CANNOT RUN - %s already exists here; this witness makes its own fixture on a fresh install" % x)
            return 2
    if not os.path.isdir(SDSYS_DIR + "/bp") or not sh("getent passwd sdrunin").strip():
        print("CANNOT RUN - no %s/bp, or no sdrunin user: not an install of this build" % SDSYS_DIR)
        return 2
    print("witness-accountwork: install %s" % sh("cat %s/changelog | head -1" % SDSYS_DIR).strip(), flush=True)
    a0 = audit_count()

    # ------------------------------------------------------------------ the fixture
    for name, src in PROGS.items():
        subprocess.run(["sudo", "-u", "sdsys", "tee", SDSYS_DIR + "/bp/" + name], input=src.encode(), capture_output=True)
    setup = ["CREATE.ACCOUNT USER zwa", PW_TEXT, PW_TEXT, "CREATE.ACCOUNT USER zwb", PW_TEXT, PW_TEXT, "CREATE.ACCOUNT USER zwu", PW_TEXT, PW_TEXT,
             "CREATE.ACCOUNT GROUP zwg NO.QUERY",
             "MODIFY.ACCOUNT zwa os-on", "MODIFY.ACCOUNT zwa sh-on", "MODIFY.ACCOUNT zwg sh-on", "MODIFY.ACCOUNT zwg os-on", "MODIFY.ACCOUNT zwg bp-on",
             "MODIFY.ACCOUNT zwg add zwu"]
    setup += ["BASIC bp %s" % n for n in PROGS]
    out = sdsys("fixture", setup)
    made = all(os.path.isdir(p) for p in (UROOT + "/zwa", UROOT + "/zwb", UROOT + "/zwu", GROOT + "/zwg"))
    row("F0 the fixture: three user accounts and a group account exist, and the four programs compiled in SDSYS", made and out.count("Compiled 1 program(s) with no errors") >= 4, out)
    row("F0b the group account zwg takes sh-on and os-on (S.325): 'Account zwg has SH yes, OS.EXECUTE yes'", "Account zwg has SH yes, OS.EXECUTE yes" in out, out)
    if not made:
        return 1

    # ------------------------------------------------------------------ T1: SDSYS puts a program into A; compiled there; source and object belong to A
    out = sdsys("T1", ["copy.to.account sdsys bp zt1 zwa", "copy.to.account sdsys bp ztw zwa", "copy.to.account sdsys bp ztlg zwa",
                       "copy.to.account sdsys bp zt1 zwg", "copy.to.account sdsys bp ztos zwg", "copy.to.account sdsys bp ztos zwb",
                       "copy.to.account sdsys bp ztwho zwa", "copy.to.account sdsys bp ztwho zwg"])
    row("T1a copy.to.account sdsys bp zt1 zwa: copied and compiled in zwa by run.in", "Copied zt1 from sdsys to zwa" in out and "Compiled zt1 in zwa by run.in" in out, out)
    s_src, s_obj = stat(UROOT + "/zwa/bp/zt1"), stat(UROOT + "/zwa/bp.out/zt1")
    row("T1b zwa's bp/zt1 and bp.out/zt1 belong to zwa:sdu_zwa (B4: %s, %s)" % (s_src, s_obj), s_src.startswith("zwa:sdu_zwa ") and s_obj.startswith("zwa:sdu_zwa "))

    # ------------------------------------------------------------------ T2: B to A - a program, a VOC sentence, a dictionary item; replace and undo
    b0 = audit_count()
    out = sdsys("T2 setup in zwb", ["RUN bp ztw p %s/zwb/voc zts S^WHO" % UROOT, "RUN bp ztw p %s/zwb/$hold.dic ztd D^0^^ZTD^10L^S" % UROOT])
    out2 = sdsys("T2", ["copy.to.account zwb bp ztos zwa", "copy.to.account zwb voc zts zwa", "copy.to.account zwb dict $hold ztd zwa",
                        "copy.to.account zwb bp ztos zwa", "copy.to.account zwb bp ztos zwa replace"])
    row("T2a the program, the VOC sentence and the dictionary item are copied from zwb to zwa, the program compiled there",
        out.count("ZTW WROTE") == 2 and "Copied ztos from zwb to zwa" in out2 and "Compiled ztos in zwa by run.in" in out2
        and "Copied zts from zwb to zwa" in out2 and "Copied ztd from zwb to zwa" in out2, out + out2)
    row("T2b a second copy without replace is refused; with replace the old one is replaced and kept for undo",
        "Nothing was copied: ztos is already in bp of zwa" in out2 and "Replaced ztos in zwa" in out2
        and "master copy account=zwb to=zwa file=bp id=ztos result=replaced" in audit_since(b0), out2[-500:] + audit_since(b0)[-500:])
    owners = [stat(UROOT + "/zwa/" + p) for p in ("bp/ztos", "bp.out/ztos")]
    row("T2c the copied program and its object belong to zwa:sdu_zwa (%s)" % owners, all(o.startswith("zwa:sdu_zwa ") for o in owners))
    out = sdsys("T2d", ["copy.to.account sdsys BP ZTU zwa", "run.in zwa run bp ZTU"])
    row("T2d an upper-case program (BP ZTU, as a QM account names them; S.328, Windows' T2) is copied, compiled in zwa by run.in and runs there",
        "Copied ZTU from sdsys to zwa" in out and "Compiled ZTU in zwa by run.in" in out and "ZTU RAN" in out
        and os.path.isfile(UROOT + "/zwa/bp/ZTU") and os.path.exists(UROOT + "/zwa/bp.out/ZTU"), out)

    # ------------------------------------------------------------------ T3, T10, T5: SDSYS LOGTO A
    out = sdsys("T3 T10 T5", ["LOGTO zwa", "WHO", "RUN bp zt1", "RUN bp ztos", "BASIC bp zt1", "RUN bp ztw n voc ztx X", "RUN bp ztw d $hold ztx D^0",
                              "RUN bp ztw n bp ztx X", "run.in zwb basic bp ztos", "RUN bp ztlg", "LOGTO sdsys", "WHO", "run.in zwa basic bp zt1"])
    pre3 = out.split("LOGTO sdsys")[0]
    # 3 Dec 26 (SD Core for Windows' T1400 point 1): every row read in zwa first requires that the LOGTO was ADMITTED (WHO names zwa), and the refusal rows count
    #   the refusals themselves, not only the absence of a success: a refused LOGTO left the session where it was and would have passed them vacuously
    in_zwa = bool(re.search(r"(?m)^\s*\d+\s+zwa\b", pre3)) and "ZT1 RAN IN zwa" in pre3
    row("T3a after LOGTO zwa the session is zwa (WHO says so) and runs zt1 there", in_zwa, out)
    row("T3b zwa's three edit gates are off as delivered: BASIC is refused (bp.edit), and the VOC, dictionary and bp writes are each refused (three ZTW REFUSED)",
        in_zwa and "Compiled 1 program(s) with no errors" not in pre3 and "ZTW WROTE" not in out
        and "an account that has bp.edit" in pre3 and pre3.count("ZTW REFUSED") == 3, out)
    row("T3c the administrator's run.in is not available in zwa (it is SDSYS's verb, and the flag is off there)",
        in_zwa and ("Command requires administrator privileges" in pre3 or "run.in is not in your VOC" in pre3), out)
    row("T10 RUN ztos in zwa (os-on) after SDSYS's LOGTO: the OS command is refused (P1); zt1 still ran",
        in_zwa and "ZTOS START" in pre3 and "ZTOS WHO=" not in out and "not permitted to use OS.EXECUTE" in pre3, out)
    row("T5a a program's LOGTO sdsys there is refused (14190), and it stays in zwa", "Away from SDSYS, logto is accepted only when typed at the command prompt" in out
        and "ZTLG AFTER WHO=zwa" in out, out)
    after = out.split("LOGTO sdsys")[-1] if "LOGTO sdsys" in out else ""
    row("T5b LOGTO sdsys typed at the prompt brings the session back with the flag (run.in works again)", "sdsys" in after and "Compiled 1 program(s) with no errors" in after, after)
    out = user("zwa", UROOT + "/zwa", "T5c", ["LOGTO sdsys", "WHO"])
    row("T5c no other account admits the flag: zwa's own session is refused LOGTO sdsys (10002)",
        "The SDSYS account is entered only by running SD as the sdsys OS user" in out, out)

    # ------------------------------------------------------------------ T4: A's own user runs, edits, recompiles, runs again
    sdsys("T4 setup", ["MODIFY.ACCOUNT zwa bp-on"])
    out = user("zwa", UROOT + "/zwa", "T4", ["RUN bp zt1", "RUN bp ztw n bp zt1 program zt1^crt 'ZT1B RAN'^end", "BASIC bp zt1", "RUN bp zt1"])
    row("T4 zwa's user runs zt1, rewrites it, compiles it and runs it again, with no access error on what SDSYS made",
        "ZT1 RAN IN zwa" in out and "ZTW WROTE zt1" in out and "Compiled 1 program(s) with no errors" in out and "ZT1B RAN" in out, out)

    # ------------------------------------------------------------------ T6: U (sh off) LOGTOs into group account G (sh on, os on, bp on)
    # 3 Dec 26: SH whoami, not "SH echo ...$(whoami)": the verb refuses a $ for every account (Error 2, the shape rule), which hid the gate on 435
    out = user("zwu", UROOT + "/zwu", "T6", ["BASIC bp zt1", "SH whoami", "LOGTO zwg", "RUN bp zt1", "BASIC bp zt1", "SH whoami", "RUN bp ztos"])
    pre, _, post = out.partition("LOGTO zwg")
    row("T6a zwu (bp off in its own account) has zwg's switches after LOGTO: zwg's program runs, and it compiles in zwg (bp on)",
        "Compiled 1 program(s) with no errors" not in pre and "ZT1 RAN IN zwg" in post and "Compiled 1 program(s) with no errors" in post, out)
    row("T6b zwu has no shell in its own account and has zwg's in zwg, as zwu; ztos's OS command runs there as zwu (S.325)",
        not re.search(r"(?m)^zwu$", pre) and "not permitted to use the operating system shell" in pre
        and re.search(r"(?m)^zwu$", post) and "not permitted" not in post and "ZTOS WHO=zwu" in post, out)

    # ------------------------------------------------------------------ T7: the files T1-T2 made, and the group account's
    listing = {p: stat(p) for p in (UROOT + "/zwa/bp/zt1", UROOT + "/zwa/bp.out/zt1", UROOT + "/zwa/bp/ztos", UROOT + "/zwa/bp.out/ztos",
                                    GROOT + "/zwg/bp/zt1", GROOT + "/zwg/bp.out/zt1")}
    for p, s in listing.items():
        print("      %s  %s" % (s, p))
    ua = [s for p, s in listing.items() if p.startswith(UROOT)]
    ga = [s for p, s in listing.items() if p.startswith(GROOT)]
    row("T7 a user account's files are its user's (zwa:sdu_zwa); a group account's are in its group with group read and write",
        all(s.startswith("zwa:sdu_zwa ") for s in ua) and all(re.match(r"^\S+:sdg_zwg [0-7]?[67][67][0-7]$", s) for s in ga), repr(listing))

    t9(a0)
    am = os.environ.get("AM_DIR", "")
    if am:
        t8(am)
    else:
        print("NOT RUN  T8 sdimport per B5 from SDSYS into a new group account (no AM_DIR given)")
    np = sum(1 for n, ok in ROWS if ok)
    print("\nwitness-accountwork: %d passed, %d failed%s" % (np, len(ROWS) - np, "" if am else " (T8 not run)"))
    return 0 if np == len(ROWS) else 1


# ------------------------------------------------------------------ T8: sdimport per B5 from SDSYS into a new group account
def t8(am):
    for f in ("sdexport", "sdimport"):
        if not os.path.isfile(os.path.join(am, f)):
            row("T8 AccountMigration's %s is in %s" % (f, am), False, "absent")
            return
    print("  T8 with AccountMigration %s" % (open(os.path.join(am, "COMMIT")).read().strip() if os.path.isfile(os.path.join(am, "COMMIT")) else "(commit not given)"), flush=True)
    dump = "/tmp/zwa-dump.json"
    sh("sudo rm -f %s; sudo install -o zwa -g sdu_zwa -m 664 '%s/sdexport' %s/zwa/bp/sdexport" % (dump, am, UROOT))
    out = user("zwa", UROOT + "/zwa", "T8 export", ["BASIC bp sdexport", "RUN bp sdexport %s ALL" % dump])
    row("T8a sdexport compiles in zwa and writes zwa's dump", "Compiled 1 program(s) with no errors" in out and os.path.isfile(dump), out)
    subprocess.run(["sudo", "-u", "sdsys", "tee", SDSYS_DIR + "/bp/sdimport"], input=open(os.path.join(am, "sdimport"), "rb").read(), capture_output=True)
    out = sdsys("T8 import", ["CREATE.ACCOUNT GROUP zwi NO.QUERY", "MODIFY.ACCOUNT zwi add zwu", "BASIC bp sdimport", "run bp sdimport zwi %s ALL" % dump])
    rpt = sh("sudo sh -c 'cat %s/sdimport-report-zwi-*.txt'" % SDSYS_DIR)
    cmds = sorted(set(m.group(0).strip() for m in re.finditer(r"run\.in zwi basic \S+ \S+", rpt)))
    row("T8b sdimport runs from SDSYS into the new group account zwi, gives what it made to the account, and its report lists the run.in lines (%d)" % len(cmds),
        "given to the account zwi" in out and len(cmds) >= 3 and os.path.isfile(GROOT + "/zwi/bp/zt1"), out[-1500:] + rpt[-800:])
    out = sdsys("T8 compile", cmds)
    row("T8c each listed run.in line compiles its program in zwi", out.count("Compiled 1 program(s) with no errors") >= len(cmds) > 0, out)
    bad = sh("sudo find %s/zwi -mindepth 1 \\( ! -group sdg_zwi -o ! -perm -g+r \\) -printf '%%u:%%g %%m %%p\\n'" % GROOT).strip()
    nw = sh("sudo find %s/zwi/bp %s/zwi/bp.out -mindepth 1 ! -perm -g+w -printf '%%u:%%g %%m %%p\\n'" % (GROOT, GROOT)).strip()
    print("      files of zwi not in sdg_zwi or not group readable: %s" % (bad or "none"))
    print("      programs and objects of zwi not group writable: %s" % (nw or "none"))
    row("T8d everything imported belongs to the group account: every file in sdg_zwi and group readable, every program and object group writable",
        bad == "" and nw == "" and os.path.isfile(GROOT + "/zwi/bp.out/zt1"), bad + " / " + nw)
    out = user("zwu", UROOT + "/zwu", "T8 member", ["LOGTO zwi", "RUN bp zt1"])
    # the dump is zwa's after T4, so its zt1 is the one T4 rewrote (it prints ZT1B RAN); the first version prints ZT1 RAN IN <account>
    row("T8e the member zwu runs an imported program in zwi", "ZT1B RAN" in out or "ZT1 RAN IN zwi" in out, out)


# ------------------------------------------------------------------ T9: run.in run as the account's identity
# --t9 runs these rows alone on an install where a full run has already made the fixture (3 Dec 26: the helper was replaced on the clone by
#   the committed fix of the same day, and T9 alone was run again; every other row had passed on that install).
def t9(a0):
    out = sdsys("T9", ["run.in zwa run bp ztos", "run.in zwa run bp ztwho", "run.in zwg run bp ztwho", "run.in zwg run bp ztos"])
    row("T9a run.in zwa run bp ztos: the OS command runs, as zwa (zwa is os-on)", "ZTOS WHO=zwa" in out, out)
    row("T9b run.in zwa run bp ztwho: the program runs as zwa, in zwa", "ZTWHO=zwa ACCOUNT=zwa" in out, out)
    row("T9c run.in zwg run bp ztwho: the program runs as sdrunin, in zwg", "ZTWHO=sdrunin ACCOUNT=zwg" in out, out)
    row("T9e run.in zwg run bp ztos: zwg is os-on (S.325), so the OS command runs, as sdrunin", "ZTOS WHO=sdrunin" in out, out)
    a = audit_since(a0)
    row("T9d each is audited as run as the account, with its status", a.count("as=account status=0") >= 4, a[-800:])


def main_t9():
    if not all(os.path.isdir(p) for p in (UROOT + "/zwa", GROOT + "/zwg")):
        print("CANNOT RUN - --t9 needs the fixture a full run made (zwa, zwg)")
        return 2
    t9(audit_count())
    np = sum(1 for n, ok in ROWS if ok)
    print("\nwitness-accountwork --t9: %d passed, %d failed" % (np, len(ROWS) - np))
    return 0 if np == len(ROWS) else 1


if __name__ == "__main__":
    sys.exit(main_t9() if "--t9" in sys.argv else main())
