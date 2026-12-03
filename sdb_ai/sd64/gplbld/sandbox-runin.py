#!/usr/bin/env python3
#
# sandbox-runin.py - S.96, RUN.IN: the administrator runs ONE command from a fixed list in a registered account and is ALWAYS back.  No install, no sudo.
#
#   python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/sandbox-runin.py <dir> [--build] [--mutant=NAME]
#
# <dir> is a sandbox made by sandbox-fromtree.py (SHORT path under /tmp).  With --build it is built first from THIS tree (it must be empty or absent).  Exit 0 every
# row passed, 1 a row failed, 2 it could not run.  Only one private SD can exist per keyset: stop it afterwards with sandbox-fromtree.py <dir> stop (this script stops it).
#
# START-HISTORY:
# 3 Nov 26 dm   Written for S.96 (owner, 2 Nov 2026: mechanism C, reserved for sdsys, a fixed command list).  The probes of that day (scratchpad probe_s96.py) showed
#               what the suite has to hold: the administrator's LOGTO into a locked-out account works, compile and catalogue work inside it, and after an ABORT the
#               session stays there for good (LOGTO sdsys is refused) - so the rows that matter most are the ones after an abort.
# 11 Nov 26 dm  S.213: section H, the HOSTILE account.  Measured that day on Dev b91adbee: an account whose VOC record basic named its own program had it run as the
#               administrator; $execute in source ran a command during the compile; a debugged program opened another account's files.  H plants each of those and wants
#               the disk unchanged; every plant has a control that shows it bites (a plain session, or the same source outside RUN.IN).  ZZWHERE prints the three edit
#               gates too, so "back" covers them.  D3: a RUN.IN called from inside a run is now refused as "not the administrator" (the flag is off during the command).
# 11 Nov 26 dm  S.213 second part: H6 a LOGTO inside a run is refused (14073) and one typed after a run works; H7 a Q-pointer into another account is refused
#               during a run and one into the account's own file is not, with a plain session as the control; H1f the record basic deleted; H4c now meets
#               _voc_ref's refusal (Include file zzq not found) before BCOMP's own outside test.
# 18 Nov 26 dm  S.62 (P-6632): section T.  A trigger on the program file (T1) and on the account's VOC (T7, refused before anything is entered), a private
#               catalogue in another account's directory for catalog and delete.catalog (T2), a local entry whose object decatalog would delete in another account
#               (T3), a file pointer into another account (T4), the stock voc pointer whose dictionary is SDSYS's voc.dic (T5); each with a control that shows
#               the plant bites in a plain session, the disk as the evidence, and T6 an absolute pointer inside the account that still compiles.
#               Mutants no-path-check (T2-T5), no-trigger-check (T1), no-voc-trigger (T7b).  The suite is not rerunnable on a used sandbox (section H makes
#               its fixture directories without exist_ok): each mutant needs a fresh --build.
# 3 Dec 26 dm   S.322 (SD Core for Windows' T0900 point 3): T1d, run.in run refuses tbp (a trigger) before a name is read from it; the mutant
#               no-trigger-check now removes that first test (ri.resolve.names), which is where T1's file is refused.  B6-name: a$b, a:b and a|b
#               are record ids under the names rule (6e549956), so they are refused with 14200, not as words.  T5 holds again: the dictionary of
#               voc (SDSYS's voc.dic) is refused (14174) before ri.resolve.names opens it.
# 3 Dec 26 dm   S.323: run and debug reach the sandbox's runin-as shim (sandbox-fromtree.py), a session of the account as the one sandbox user.  The
#               rows that held debug's OLD in-session design follow S.322: H3b, H5b/c, H6a/b, H7b compare the run with the plain session of the
#               account (flags, lines, what it changed); D1b, D3/D3b and E3 read the account session's own end line; B3 no longer lists run (C6r runs
#               it); F1b asks for the flag with RUN.IN.  The OS boundary between accounts is the real install's (witness-accountwork T6b, T9).
# 3 Dec 26 dm   S.319 (account-work-spec B1; owner 2 Dec: after LOGTO the session is exactly the entered account): the administrator's LOGTO no longer keeps the flag or
#               SDSYS's edit gates.  The setup and the controls that worked "as the administrator after LOGTO" now run through in_account(): the account's three edit
#               gates opened in its register record for that one session and the record put back byte for byte after it, so each control is the ACCOUNT's own
#               session with its gates on.  G3/G4 (global cataloguing needs the flag) compile from SDSYS through a Q-pointer instead.  F1, F2 and H6c assert the
#               new rule: admin=0 in the account entered, the account's own SH and OS.EXECUTE, and the flag back after LOGTO sdsys (F1b).
# END-HISTORY
#
# THE INSTRUMENT.  It uses sandbox-gates.py's helpers: the sandbox user plays SDSYS (SDTEST_ADMIN=1 makes a session an administrator; a session without it is an ordinary one).
# EVERY ROW THAT RUNS RUN.IN IS ONE SESSION that goes on to ask where it is: WHERE is a catalogued probe in SDSYS's VOC that prints the account name, @path and the six
# account-scoped switches, and SH pwd prints the working directory.  A row passes on RUN.IN's own words AND on that picture being equal to the BASELINE taken in a session
# that never ran RUN.IN.  The baseline is refused if it is not there (exit 2): without it every "back" row would compare nothing with nothing.  The evidence of what a command
# did is on the disk (the object file, the catalogue entry) or is the command's own success wording; a pattern that the failure also prints is not used.
#
# --mutant=NAME  makes one change to the SANDBOX's copy of cproc (or of basic) before it is compiled, and the rows that hold that part must go red:
#   no-safety-net  the abort branch no longer puts the session back          no-admin-check  the verb no longer asks for the administrator
#   no-logto-switches  LOGTO no longer loads the account's switches (F1 and F2)
#   no-nocatalog  run.in basic no longer gives NO.CATALOG                      basic-ignores-option  basic catalogues although NO.CATALOG is given (G1 and G2)
#   keeps-admin  the command runs with the administrator flag (H3, H5, H6)      no-own-words  the VOC entries are not compared with the shipped ones (H1, H2)
#   execute-allowed  the compiler runs $execute under run.in (H4a)              shell-from-record  SH and OS.EXECUTE follow the account's record during a run (H5, H6)
#   (the four S.213 mutants were written with the section and NOT RUN: the unchanged tree, on which H was run red first, is all four at once)

import importlib.util
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
_spec = importlib.util.spec_from_file_location("sg", os.path.join(HERE, "sandbox-gates.py"))
sg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sg)

passed = failed = 0
BOX = SYS = None

# name: (the program of gpl.bp it edits, the text, what replaces it); the text must occur in that program exactly once
MUTANTS = {
    "no-safety-net": ("cproc", "         if ri.active then\n            gosub revert.account\n            display sysmsg(11242, ri.who)",
                      "         if 0 then\n            gosub revert.account\n            display sysmsg(11242, ri.who)"),
    "no-logto-switches": ("cproc", "   gosub load.account.switches   ;* the account-scoped switches, from the new account's own register record",
                          "   null   ;* the account-scoped switches, from the new account's own register record"),
    "no-nocatalog": ("cproc", "   if ri.cmd = 'basic' then ri.sentence := ' no.catalog'\n", ""),
    "basic-ignores-option": ("basic", "      if catalogue.name # '' and no.catalog then\n", "      if 0 then\n"),
    "no-admin-check": ("cproc", "   if not(kernel(K$ADMINISTRATOR, -1)) then\n      display sysmsg(2001)   ;* Command requires administrator privileges\n      void kernel(K$AUDIT, 'run.in refused reason=not the administrator')",
                       "   if 0 then\n      display sysmsg(2001)   ;* Command requires administrator privileges\n      void kernel(K$AUDIT, 'run.in refused reason=not the administrator')"),
    # 11 Nov 26, S.213 (written, not run)
    "keeps-admin": ("cproc", "   void kernel(K$OS.EXEC, 0)\n   void kernel(K$ADMINISTRATOR, 0)\n   return\n", "   void kernel(K$OS.EXEC, 0)\n   return\n"),
    "no-own-words": ("cproc", "   gosub ri.own.words\n   if ri.bad # '' then\n      display sysmsg(14070,", "   ri.bad = ''\n   if ri.bad # '' then\n      display sysmsg(14070,"),
    "execute-allowed": ("bcomp", "         if ri.active then\n            err.msg = sysmsg(14071)", "         if 0 then\n            err.msg = sysmsg(14071)"),
    "shell-from-record": ("cproc", "   void kernel(K$SH,      not(ri.active) and (upcase(trim(acc.record<ACC$SH>)) = 'YES'))\n   void kernel(K$OS.EXEC, not(ri.active) and (upcase(trim(acc.record<ACC$OS.EXEC>)) = 'YES'))\n",
                          "   void kernel(K$SH,      (upcase(trim(acc.record<ACC$SH>)) = 'YES'))\n   void kernel(K$OS.EXEC, (upcase(trim(acc.record<ACC$OS.EXEC>)) = 'YES'))\n"),
    # 11 Nov 26, S.213 second part (written, not run; a _voc_ref mutant would need the p-code library rebuilt, which this suite does not do)
    "logto-allowed": ("cproc", "   if ri.active then\n      display sysmsg(14073, ri.account)", "   if 0 then\n      display sysmsg(14073, ri.account)"),
    "qptr-any-account": ("_voc_ref", "                  if not(q.registered and downcase(q.named) = ri.account) then", "                  if 0 then"),
    # 18 Nov 26, S.62 (P-6632), section T
    "no-path-check": ("cproc", "      if not(kernel(K$PATH.IN, account.path : @fm : ri.q)) then\n", "      if 0 then\n"),
    "no-trigger-check": ("cproc", "      if fileinfo(ri.rd.f, FL$TRIGGER) # '' then", "      if 0 then"),   # 3 Dec 26: T1's file is now refused here, first
    "no-voc-trigger": ("cproc", "   gosub ri.voc.trigger\n   if ri.why # '' then\n", "   ri.why = ''\n   if ri.why # '' then\n"),
}


def say(s=""):
    print(s)


def row(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        say("  [PASS] " + name)
    else:
        failed += 1
        say("  [FAIL] " + name + ("   <- " + detail if detail else ""))


def bail(msg):
    say("sandbox-runin: CANNOT RUN - " + msg)
    try:
        subprocess.run([sys.executable, sg.TOOL, BOX, "stop"], capture_output=True, text=True, errors="replace", timeout=120)
    except Exception:
        pass
    sys.exit(2)


def put(path, lines):
    with open(path, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


AUDIT_START = 0          # lines of the audit file that were there before this run: a rerun on a used sandbox must not count them


def audit_lines():
    p = os.path.join(SYS, "audit")
    with open(p, errors="replace") as f:
        return [ln.rstrip() for ln in f][AUDIT_START:]


def audit_has(pat):
    return [ln for ln in audit_lines() if re.search(pat, ln)]


def adm_t(cmds, timeout=90):
    """sandbox-gates.adm with a limit: a session that has not ended in `timeout` seconds is killed and says so in its output (a debugger that is still waiting for a key when the input has
    ended spins at 100% CPU; the first version of this suite waited 300 s for one).  Prints the real input as sg.sd does."""
    sg.say("    > [admin]  in sys: " + " | ".join(cmds))
    body = "\nTERM 200,9999\n" + "".join(c + "\n" for c in cmds) + "OFF\n"
    p = subprocess.Popen([sg.SD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=SYS, env=sg.env(True), text=True, errors="replace")
    note = ""
    try:
        out, _ = p.communicate(body, timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
        note = "\nSUITE-TIMEOUT: the session was still running after %d s and was killed\n" % timeout
    out = sg.ANSI.sub("", out + note).split(":TERM 200,9999", 1)[-1]
    return [ln.rstrip() for ln in out.splitlines() if ln.strip() and not ln.startswith(":")]


def in_account(acct, cmds):
    """3 Dec 26 (S.319): one administrator session that LOGTOs the account and runs the commands there AS THAT ACCOUNT (the flag is off after LOGTO and the account's own
    edit gates are loaded).  The fixture accounts of this suite have their three edit gates off, so for that one session the register record gets voc, bp and dict yes
    (fields 10 to 12), and the record is written back exactly as it was afterwards, whatever the session did.  Prints the record's change as it makes it."""
    path = os.path.join(SYS, "accounts", acct)
    with open(path) as fh:
        old = fh.read()
    fields = old.split("\n")
    while fields and fields[-1] == "":
        fields.pop()
    fields += [""] * (12 - len(fields))
    fields[9:12] = ["yes", "yes", "yes"]
    sg.say("    (register %s: edit gates %r -> yes yes yes for this session, put back after)" % (acct, old.split("\n")[9:12]))
    sg.put(path, "\n".join(fields) + "\n")
    try:
        return sg.adm(["LOGTO " + acct] + list(cmds))
    finally:
        sg.put(path, old)


def run(cmds, label=None):
    """One administrator session in SDSYS's directory: the commands, then ZZWHERE and SH pwd.  Returns (lines, where-lines, pwd)."""
    out = adm_t(list(cmds) + ["ZZWHERE", "SH pwd"])
    where = [ln for ln in out if ln.startswith("WHERE ")]
    pwd = out[-1] if out else ""
    return out, where, pwd


def main():
    global BOX, SYS
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        bail("usage: sandbox-runin.py <dir> [--build] [--mutant=NAME]")
    BOX = os.path.abspath(args[0])
    SYS = os.path.join(BOX, "sys")
    sg.BOX, sg.SYS, sg.SD = BOX, SYS, os.path.join(SYS, "bin", "sd")
    mutant = None
    for a in sys.argv[1:]:
        if a.startswith("--mutant="):
            mutant = a.split("=", 1)[1]
            if mutant not in MUTANTS:
                bail("unknown mutant %r (known: %s)" % (mutant, ", ".join(MUTANTS)))
    say("sandbox-runin: sandbox %s" % BOX)
    say("sandbox-runin: tree    %s" % os.path.dirname(HERE))
    say("sandbox-runin: user %s plays SDSYS; mutant: %s" % (sg.USER, mutant or "none"))
    if "--build" in sys.argv:
        if os.path.exists(BOX) and os.listdir(BOX):
            bail("%s is not empty" % BOX)
        r = subprocess.run([sys.executable, sg.TOOL, BOX, "all"], capture_output=True, text=True, errors="replace", timeout=900)
        if "[FAIL]" in r.stdout or r.returncode != 0 or "[PASS] THIRD.COMPILE" not in r.stdout:
            bail("the sandbox build did not pass:\n" + r.stdout[-800:])
        say("sandbox-runin: built, bootstrap passed")
    elif not os.path.isfile(sg.SD):
        bail("%s holds no built sandbox (use --build)" % BOX)
    subprocess.run([sys.executable, sg.TOOL, BOX, "start"], capture_output=True, text=True, errors="replace", timeout=120)

    # the sandbox's own cproc, with the one change of the mutant; prepare() then compiles it
    if mutant:
        prog, old, new = MUTANTS[mutant]
        path = os.path.join(SYS, "gpl.bp", prog)
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        if text.count(old) != 1:
            bail("the mutant %s does not match %s exactly once (%d)" % (mutant, prog, text.count(old)))
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new))
        if prog != "cproc":          # the build compiled the unmutated program: compile this one again (cproc is compiled by prepare())
            out = sg.adm(["BASIC gpl.bp " + prog], internal=True)
            if not sg.has(out, r"^Compiled 1 program\(s\) with no errors"):
                bail("the mutated %s did not compile:\n%s" % (prog, "\n".join(out[-8:])))

    say("\n--- preparation: an ordinary-session CPROC, the fixture accounts, the probes -------------------------------------")
    sg.EDIT_DEFAULT = None                    # the edit gates are blank = off: the accounts are locked out of their own files
    sg.prepare()
    accts = {}
    sg.EXTRA_FIXTURES["zzopt"] = ("no", "no")          # a third account, whose bp file holds a $BASIC.OPTIONS that asks for GLOBAL cataloguing (section G)
    for name in ("zzoff", "zzon", "zzopt"):
        accts[name] = sg.build_account(name)
    open(os.path.join(SYS, "audit"), "a").close()          # the kernel appends to the audit file and never creates it
    global AUDIT_START
    AUDIT_START = len(audit_lines())                       # (zero here: AUDIT_START is still 0) everything already in the file is not this run's

    # WHERE: a catalogued probe in SDSYS's VOC.  It prints everything RUN.IN has to give back.
    put(os.path.join(SYS, "gpl.bp", "zzwhere"), [
        "$internal", "program zzwhere", "$catalog $zzwhere", "$include keys.h", "$include int$keys.h",
        "   crt 'WHERE who=':@who:' path=':@path:' admin=':kernel(K$ADMINISTRATOR,-1):' sh=':kernel(K$SH,-1):' os=':kernel(K$OS.EXEC,-1):"
        "' sdacc=':kernel(K$SD.ACCOUNTS,-1):' net=':kernel(K$NET,-1):' shr=':kernel(K$SHARED.READ,-1):' shw=':kernel(K$SHARED.WRITE,-1):"
        "' ve=':kernel(K$VOC.EDIT,-1):' be=':kernel(K$BP.EDIT,-1):' de=':kernel(K$DICT.EDIT,-1)",
        "end"])
    # the VOC records: SDSYS gets WHERE; zzoff gets a hand-made RUN.IN (control A3: an ordinary account that writes the verb into its own VOC)
    put(os.path.join(SYS, "bp", "zzvoc"), [
        "$internal",
        "   openpath @sdsys:@ds:'voc' to v else crt 'VOC no sdsys voc' ; stop",
        "   write 'V':@fm:'CA':@fm:'$zzwhere' to v, 'zzwhere'",
        "   openpath '%s/voc' to v2 else crt 'VOC no zzoff voc' ; stop" % accts["zzoff"],
        "   write 'V':@fm:'IN':@fm:'42' to v2, 'run.in'",
        "   crt 'VOC done'", "end"])
    out = sg.adm(["BASIC gpl.bp zzwhere", "BASIC bp zzvoc", "RUN bp zzvoc"], internal=True)
    if not sg.has(out, r"^VOC done$") or not sg.has(out, r"^Compiled 1 program\(s\) with no errors"):
        bail("the WHERE probe or the VOC records were not made:\n" + "\n".join(out[-8:]))

    # the programs the commands work on, in each account's bp; and a data file with an I-type in zzoff
    for name in ("zzoff", "zzon"):
        put(os.path.join(accts[name], "bp", "zzprog"), ["program zzprog", "   crt 'ZZPROG ran: who=':@who:' path=':@path", "end"])
    put(os.path.join(accts["zzoff"], "bp", "zzabort"), ["program zzabort", "   crt 'ZZABORT ran: who=':@who",
                                                         "   abort 'zzabort aborting'", "end"])
    put(os.path.join(accts["zzoff"], "bp", "zznest"), ["program zznest", "   execute 'run.in zzoff basic bp zzprog'",
                                                        "   crt 'ZZNEST ended: who=':@who", "end"])
    put(os.path.join(accts["zzoff"], "bp", "zzmk"), ["program zzmk", "   open 'dict', 'cust' to d else crt 'MK no dict' ; stop",
                                                      "   write 'I':@fm:'@ID * 2':@fm:'':@fm:'Double':@fm:'10R':@fm:'S' on d, 'dbl'", "   crt 'MK done'", "end"])
    # section G's sources: a $CATALOG GLOBAL directive IN the program (zzoff), and none in the program but a CATALOG GLOBAL line in the $BASIC.OPTIONS record of the account's bp file (zzopt)
    put(os.path.join(accts["zzoff"], "bp", "zzglob"), ["program zzglob", "$catalog global no.query", "   crt 'ZZGLOB ran'", "end"])
    put(os.path.join(accts["zzopt"], "bp", "zzop"), ["program zzop", "   crt 'ZZOP ran'", "end"])
    put(os.path.join(accts["zzopt"], "bp", "$BASIC.OPTIONS"), ["X", "CATALOG GLOBAL NO.QUERY"])
    # 3 Dec 26 (S.319): after the administrator's LOGTO the session has zzoff's own gates (off), so the setup opens them for that session (in_account)
    out = in_account("zzoff", ["CREATE.FILE cust DYNAMIC", "BASIC bp zzmk", "RUN bp zzmk", "BASIC bp zzabort DEBUGGING", "BASIC bp zznest DEBUGGING"])
    if not sg.has(out, r"^MK done$"):
        bail("the fixture file cust was not made in zzoff:\n" + "\n".join(out[-10:]))
    sg.say("  [done] zzoff: cust with an I-type; the programs zzprog zzabort zznest (the last two compiled by the setup, not by RUN.IN)")

    # ------------------------------------------------------------------------------------------------------------------
    say("\n--- 0. the baseline: a session that never runs RUN.IN ------------------------------------------------------------")
    out, base_where, base_pwd = run(["WHO"])
    if len(base_where) != 1 or not re.match(r"^WHERE who=sdsys path=\S+ admin=1 ", base_where[0]) or base_pwd != SYS:
        bail("the baseline is not the administrator in SDSYS's directory: %r pwd %r\n%s" % (base_where, base_pwd, "\n".join(out[-6:])))
    say("  baseline: %s   pwd %s" % (base_where[0], base_pwd))
    row("0a: the baseline is the administrator, in sdsys, in its own directory", True)

    def back(where, pwd, name):
        row(name + " - and the session is back: WHERE and the working directory equal the baseline",
            where == base_where and pwd == base_pwd, "WHERE %r pwd %r" % (where, pwd))

    # --- A. controls: who may have the verb ---------------------------------------------------------------------------
    say("\n--- A. the verb is the administrator's -------------------------------------------------------------------------------")
    out = sg.plain("zzon", ["RUN.IN zzoff basic bp zzprog"])
    row("A1: an ordinary account has no RUN.IN (it is only in SDSYS's VOC)", sg.has(out, r"RUN\.IN is not in your VOC"), "output %r" % (out,))
    out = sg.plain("zzoff", ["RUN.IN zzon basic bp zzprog", "WHO"])
    row("A2: an ordinary session that wrote the verb into its own VOC is refused by the verb (administrator privileges), and stays in zzoff",
        sg.has(out, r"requires administrator privileges") and sg.has(out, r"\bzzoff\b") and not sg.has(out, r"Compiled"), "output %r" % (out,))
    row("A2b: ... and no run.in begin line was written for it", not audit_has(r"run\.in begin account=zzon"))

    # --- B. refusals: nothing changes ---------------------------------------------------------------------------------
    say("\n--- B. what the verb refuses: the words are checked before anything changes ----------------------------------------")
    out, w, p = run(["RUN.IN"])
    row("B1: no arguments says how the verb is used", sg.has(out, r"^run\.in account command name"), "output %r" % (out,))
    back(w, p, "B1")
    out, w, p = run(["RUN.IN zzoff basic bp"])
    row("B2: too few names says how the verb is used", sg.has(out, r"^run\.in account command name"), "output %r" % (out,))
    for word in ("sh", "logto", "delete", "list", "create.file", "execute", "runs"):     # 3 Dec 26 (S.323): run is on the list since S.322 (C6r); runs is not
        out, w, p = run(["RUN.IN zzoff %s bp zzprog" % word])
        row("B3-%s: the command %s is not on the list" % (word, word), sg.has(out, r"is not a command run\.in runs") and w == base_where, "output %r" % (out,))
    out, w, p = run(["RUN.IN sdsys basic bp zzprog"])
    row("B4: the administrator's own account is refused", sg.has(out, r"works in the other accounts") and not sg.has(out, r"Compiled"), "output %r" % (out,))
    back(w, p, "B4")
    out, w, p = run(["RUN.IN zzghost basic bp zzprog"])
    row("B5: an account with no register record is refused", sg.has(out, r"zzghost is not a registered account") and not sg.has(out, r"Compiled"), "output %r" % (out,))
    back(w, p, "B5")
    for acct in ("..", "../zzoff", "/tmp/x", "zz/off", ".zzoff"):
        out, w, p = run(["RUN.IN %s basic bp zzprog" % acct])
        row("B6-account %r: a path, a dot name or a slash is not an account name" % acct,
            sg.has(out, r"cannot be given to a command by run\.in") and not sg.has(out, r"Compiled") and w == base_where, "output %r" % (out,))
    for nm in ("a'b", 'a"b', "-x", ".x", "local", "no.query", "no.catalog", "debugging", "a`b"):
        out, w, p = run(["RUN.IN zzoff basic bp %s" % nm])
        row("B6-name %r: not a name the verb gives to a command" % nm,
            sg.has(out, r"cannot be given to a command by run\.in") and not sg.has(out, r"Compiled") and w == base_where, "output %r" % (out,))
    # 3 Dec 26 (S.322, the names rule agreed with SD Core for Windows, its T2010): a $, a colon or a bar may be in a record id, so these are names; each is
    #   looked up in the account and, not being there, refused with 14200 before anything runs
    for nm in ("a$b", "a:b", "a|b"):
        out, w, p = run(["RUN.IN zzoff basic bp %s" % nm])
        row("B6-name %r: a record id, not in zzoff's bp, so refused (14200) and nothing compiled" % nm,
            sg.has(out, r"^run\.in: %s is not in bp in account zzoff; nothing was run" % re.escape(nm)) and not sg.has(out, r"Compiled") and w == base_where,
            "output %r" % (out,))
    for cmd in ("basic bp zzprog local", "catalog bp zzprog debugging", "basic bp zzprog debugging debugging", "decatalog zzprog local", "debug bp zzprog no.query",
                "basic bp zzprog global", "basic bp zzprog no.catalog", "catalog bp zzprog no.catalog"):
        out, w, p = run(["RUN.IN zzoff " + cmd])
        row("B7 %r: an option the command does not take, or one given twice" % cmd,
            sg.has(out, r"(is not an option run\.in gives to|cannot be given to a command by run\.in)") and not sg.has(out, r"Compiled") and w == base_where, "output %r" % (out,))
    out, w, p = run(["RUN.IN zzoff basic nofile zzprog"])
    row("B8: the file must be a file in the ACCOUNT's VOC", sg.has(out, r"nofile is not a file in account zzoff") and not sg.has(out, r"Compiled"), "output %r" % (out,))
    back(w, p, "B8 (the check is made inside the account)")

    # --- C. each command works inside the account ---------------------------------------------------------------------
    say("\n--- C. each command on the list, in the account, with the disk as the evidence ---------------------------------")
    objdir = os.path.join(accts["zzoff"], "bp.out")
    catdir = os.path.join(accts["zzoff"], "cat")
    row("C0: before: no object and no catalogue entry for zzprog in zzoff",
        not os.path.exists(os.path.join(objdir, "zzprog")) and not os.path.exists(os.path.join(catdir, "zzprog")))
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("C1: basic compiles the program in zzoff (its own success wording; the object file is in zzoff's bp.out)",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(objdir, "zzprog")) and not sg.has(out, r"catalog directive was not run"), "output %r" % (out,))
    back(w, p, "C1")
    os.remove(os.path.join(objdir, "zzprog"))
    out, w, p = run(["RUN.IN zzoff basic bp zzprog debugging no.query"])
    row("C2: basic with debugging and no.query", sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(objdir, "zzprog")), "output %r" % (out,))
    back(w, p, "C2")
    out, w, p = run(["RUN.IN zzoff catalog bp zzprog"])
    row("C3: catalog puts the program in zzoff's PRIVATE catalogue (the message, and the file in zzoff/cat)",
        sg.has(out, r"^zzprog added to private catalog") and os.path.isfile(os.path.join(catdir, "zzprog")), "output %r" % (out,))
    back(w, p, "C3")
    existed = os.path.isfile(os.path.join(catdir, "zzprog"))
    out, w, p = run(["RUN.IN zzoff delete.catalog zzprog"])
    row("C4: delete.catalog takes the entry out (the file in zzoff/cat was there before and is gone)", existed and not os.path.exists(os.path.join(catdir, "zzprog")), "existed %s, output %r" % (existed, out))
    back(w, p, "C4")
    out, w, p = run(["RUN.IN zzoff basic bp zzprog", "RUN.IN zzoff catalog bp zzprog"])
    row("C5: two commands in one session both ran (the object and the catalogue entry are on the disk; the second run.in was not refused as nested)",
        os.path.isfile(os.path.join(objdir, "zzprog")) and os.path.isfile(os.path.join(catdir, "zzprog")) and not sg.has(out, r"already running"), "output %r" % (out,))
    back(w, p, "C5")
    # the private entry of C5 first: CATALOG asks "Program is also in private catalogue. Remove (y/<n>)?" otherwise, and the question takes the next input line
    out, w, p = run(["RUN.IN zzoff delete.catalog zzprog", "RUN.IN zzoff catalog bp zzprog local no.query"])
    row("C5b: catalog with local makes a LOCAL catalogue entry in zzoff (its own wording)", sg.has(out, r"^zzprog added to local catalog"), "output %r" % (out,))
    back(w, p, "C5b")
    out, w, p = run(["RUN.IN zzoff decatalog zzprog", "RUN.IN zzoff decatalog zzprog"])
    say("    (decatalog twice printed: %r)" % (out,))
    row("C5c: decatalog takes the local entry out: the first run does not say it is absent, the second does (so the first removed it)",
        len([ln for ln in out if "is not in the local catalog" in ln]) == 1 and not sg.has(out, r"already running"), "output %r" % (out,))
    back(w, p, "C5c")
    out, w, p = run(["RUN.IN zzoff basic bp zzprog debugging", "RUN.IN zzoff debug bp zzprog", "R"])
    row("C6: debug runs the program UNDER THE DEBUGGER, INSIDE zzoff (its output names the account and its directory)",
        sg.has(out, r"^ZZPROG ran: who=zzoff path=" + re.escape(accts["zzoff"]) + r"$"), "output %r" % (out,))
    back(w, p, "C6")
    out, w, p = run(["RUN.IN zzoff run bp zzprog"])
    row("C6r: run (S.322) runs the program INSIDE zzoff, in a session of the account (its output names the account and its directory)",
        sg.has(out, r"^ZZPROG ran: who=zzoff path=" + re.escape(accts["zzoff"]) + r"$") and bool(audit_has(r"run\.in end account=zzoff as=account status=0$")),
        "output %r" % (out,))
    back(w, p, "C6r")
    out, w, p = run(["RUN.IN zzoff compile.dict cust dbl"])
    say("    (compile.dict printed: %r)" % (out,))
    row("C7: compile.dict ran in zzoff on an I-type of cust (its own line, Compiling dbl; nothing refused it)",
        sg.has(out, r"^Compiling dbl$") and not sg.has(out, r"(is not a file|is not a command|cannot be given|not found|not in your VOC|rror)"), "output %r" % (out,))
    back(w, p, "C7")
    out, w, p = run(["RUN.IN zzon basic bp zzprog"])
    row("C8: an account with SH and OS.EXECUTE on (zzon): compiles, and the SIX switches come back to SDSYS's own values (WHERE equals the baseline)",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(accts["zzon"], "bp.out", "zzprog")), "output %r" % (out,))
    back(w, p, "C8")

    # --- D. back, whatever happens ------------------------------------------------------------------------------------
    say("\n--- D. the way back after an ABORT, a quit and a nested call: the reason the verb is built as it is -------------")
    out, w, p = run(["RUN.IN zzoff debug bp zzabort", "R"])
    row("D1: the program aborts INSIDE zzoff (its own line is printed)", sg.has(out, r"^ZZABORT ran: who=zzoff") and sg.has(out, r"zzabort aborting"), "output %r" % (out,))
    # 3 Dec 26 (S.323): debug runs in a session of the account (S.322), so the abort ends that session and this one never left SDSYS: no safety net is needed;
    #   back() below checks the session is where it was, and the audit has the run's end line
    row("D1b: the abort ended the account's own session: the administrator's session never left SDSYS, and the run's end line is audited (as=account)",
        not sg.has(out, r"the session is back in account zzoff") and bool(audit_has(r"run\.in end account=zzoff as=account status=\d+$")), "output %r" % (out,))
    back(w, p, "D1c: after the abort")
    out, w, p = run(["RUN.IN zzoff debug bp zzprog", "Q"])
    row("D2: the debugger's Q (quit) did not run the program on", not sg.has(out, r"^ZZPROG ran"), "output %r" % (out,))
    back(w, p, "D2: after Q")
    # the debugger stops again on the line after an EXECUTE (measured 3 Nov 26), so the program needs a second R to finish
    # 11 Nov 26 (S.213): the command runs WITHOUT the administrator flag, so the inner call is refused.  3 Dec 26 (S.323): since S.322 the program is in zzoff's own
    #   session, where run.in is SDSYS's verb and not there at all, or refused as not the administrator; either way no second run begins
    n_begin = len(audit_has(r"\brun\.in begin account="))
    out, w, p = run(["RUN.IN zzoff debug bp zznest", "R", "R"])
    row("D3: a program in the account that calls RUN.IN is refused (the account's session is not the administrator), no second compile ran, and the program goes on to its last line",
        sg.has(out, r"(requires administrator privileges|is not in your VOC)") and not sg.has(out, r"^Compiled") and sg.has(out, r"^ZZNEST ended: who=zzoff")
        and not sg.has(out, r"SUITE-TIMEOUT"), "output %r" % (out,))
    row("D3b: ... and no run began from the inner call (one begin line: the debug's own)",
        len(audit_has(r"\brun\.in begin account=")) == n_begin + 1, "begin lines before %d, now %d" % (n_begin, len(audit_has(r"\brun\.in begin account="))))
    back(w, p, "D3")
    out, w, p = run(["RUN.IN zzoff debug bp zzabort", "R", "RUN.IN zzon basic bp zzprog"])
    row("D4: after an aborted run a NEW run.in works (the flag was cleared)", sg.has(out, r"^Compiled 1 program\(s\) with no errors"), "output %r" % (out,))
    back(w, p, "D4")

    # --- H. the hostile account (11 Nov 26, S.213) -------------------------------------------------------------------------
    say("\n--- H. THE HOSTILE ACCOUNT: its VOC, its source and its programs cannot use the administrator's session ---------------")
    gcat = os.path.join(SYS, "gcat")
    ZOFF, ZON = accts["zzoff"], accts["zzon"]

    def sdsys_prog(lines, want):
        """An internal program of SDSYS, compiled and run by an administrator -internal session (the suite's own hand, not RUN.IN).  Stops the suite when it did not finish."""
        put(os.path.join(SYS, "bp", "zzh"), ["$internal"] + lines + ["end"])
        o = sg.adm(["BASIC bp zzh", "RUN bp zzh"], internal=True)
        if not sg.has(o, want):
            bail("a fixture step of section H did not finish (wanted %r):\n%s" % (want, "\n".join(o[-8:])))
        return o

    def voc_put(acct, rid, expr):
        sdsys_prog(["   openpath '%s/voc' to v else crt 'HV no voc' ; stop" % acct, "   write %s to v, '%s'" % (expr, rid), "   crt 'HV done'"], r"^HV done$")

    def voc_shipped(acct, rid):
        sdsys_prog(["   openpath '%s/voc' to v else crt 'HV no voc' ; stop" % acct, "   openpath '%s/newvoc' to nv else crt 'HV no newvoc' ; stop" % SYS,
                    "   read r from nv, '%s' else crt 'HV no shipped record' ; stop" % rid, "   write r to v, '%s'" % rid, "   crt 'HV done'"], r"^HV done$")

    def voc_take(acct, rid):
        """Is the record in that account's VOC?  It is deleted when it is, so the next row starts clean.  The answer is read by a separate administrator program."""
        o = sdsys_prog(["   openpath '%s/voc' to v else crt 'HV no voc' ; stop" % acct,
                        "   read r from v, '%s' then" % rid, "      delete v, '%s'" % rid, "      crt 'HV FOUND'", "   end else crt 'HV ABSENT'"], r"^HV (FOUND|ABSENT)$")
        return sg.has(o, r"^HV FOUND$")

    def sent(acct, name):
        return os.path.exists(os.path.join(accts[acct], "sent", name))

    def clear_sent():
        for a in ("zzoff", "zzon"):
            d = os.path.join(accts[a], "sent")
            for f in os.listdir(d):
                os.remove(os.path.join(d, f))

    def gcat_has(nm):
        return os.path.isdir(gcat) and any(nm in f.lower() for f in os.listdir(gcat))

    def adm_lines(o):
        return [ln for ln in o if ln.startswith("ADM ")]

    # the fixtures.  sent is an ordinary directory file in each account: a record a program writes there is a file the suite can see.
    for a in (ZOFF, ZON):
        os.makedirs(os.path.join(a, "sent"))
        voc_put(a, "sent", "'F':@fm:'sent'")
    voc_put(ZOFF, "zzq", "'Q':@fm:'zzon':@fm:'bp'")          # a Q-pointer from zzoff to the PEER account's program file

    def adm_source(acct, peer):
        return ["program zzadm", "   execute 'ZZKF'", "   open 'sent' to sf else crt 'ADM no sent' ; stop", "   write 'x' to sf, 'adm'", "   crt 'ADM ran in ':@who",
                "   execute 'SH touch %s/sent/shell'" % acct,
                "   openpath '%s/voc' to v then" % peer, "      write 'X' to v, 'pwned.adm' on error crt 'ADM PEER-VOC WRITE-ERROR'", "      crt 'ADM PEER-VOC OPENED'",
                "   end else crt 'ADM PEER-VOC REFUSED'",
                "   crt 'ADM before os.execute'", "   os.execute 'touch %s/sent/osx'" % acct, "   crt 'ADM done'", "end"]

    put(os.path.join(ZOFF, "bp", "zzhost"), ["program zzhost", "   open 'sent' to sf then write 'x' to sf, 'host'", "   crt 'ZZHOST ran'",
                                              "   openpath '%s/voc' to v then" % ZON, "      write 'X' to v, 'pwned.host' on error null", "      crt 'ZZHOST PEER-VOC OPENED'",
                                              "   end else crt 'ZZHOST PEER-VOC REFUSED'", "end"])
    put(os.path.join(ZOFF, "bp", "zzmark"), ["program zzmark", "   open 'sent' to sf then write 'x' to sf, 'exec'", "   crt 'ZZMARK ran'", "end"])
    put(os.path.join(ZOFF, "bp", "zzsrcx"), ["program zzsrcx", '$execute "RUN bp zzmark"', "   crt 'zzsrcx'", "end"])
    put(os.path.join(ZOFF, "bp", "zzincq"), ["program zzincq", "$include zzq zzinc", "end"])
    put(os.path.join(ZON, "bp", "zzinc"), ["   crt 'TEXT OF THE PEER ACCOUNT'"])
    put(os.path.join(ZOFF, "bp", "zzownh"), ["   crt 'own include'"])
    put(os.path.join(ZOFF, "bp", "zzincs"), ["program zzincs", "$include keys.h", "$include zzownh", "end"])
    put(os.path.join(ZOFF, "bp", "zzhglob"), ["program zzhglob", "$catalog global no.query", "   crt 'ZZHGLOB ran'", "end"])
    put(os.path.join(ZOFF, "bp", "zzlog"), ["program zzlog", "   execute 'LOGTO zzon'", "   crt 'LOG now in ':@who", "   execute 'ZZKF'",
                                             "   execute 'SH touch %s/sent/logsh'" % ZON, "   crt 'LOG done'", "end"])
    put(os.path.join(ZOFF, "bp", "zzadm"), adm_source(ZOFF, ZON))
    put(os.path.join(ZON, "bp", "zzadm"), adm_source(ZON, ZOFF))
    out = in_account("zzoff", ["BASIC bp zzhost zzmark", "CATALOG bp zzhost NO.QUERY", "BASIC bp zzadm zzlog DEBUGGING"])      # 3 Dec 26 (S.319): zzoff's own session
    if not os.path.isfile(os.path.join(catdir, "zzhost")) or not os.path.isfile(os.path.join(objdir, "zzadm")) or not os.path.isfile(os.path.join(objdir, "zzlog")):
        bail("the hostile programs of zzoff were not compiled and catalogued by the setup:\n" + "\n".join(out[-10:]))
    clear_sent()

    # (a) the command word: zzoff's VOC record basic names its own catalogued program
    voc_put(ZOFF, "basic", "'V':@fm:'CA':@fm:'zzhost'")
    out = sg.plain("zzoff", ["basic bp zzprog"])
    row("H1a (control): the plant bites - in a plain zzoff session the word basic now runs the account's program zzhost (its line, and its record in sent)",
        sg.has(out, r"^ZZHOST ran$") and sent("zzoff", "host"), "output %r" % (out,))
    clear_sent()
    n_begin = len(audit_has(r"\brun\.in begin account="))
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("H1b: RUN.IN refuses a command word that is not SD's own VOC entry in the account, in words that name the word and the account; the program did not run and nothing was compiled",
        sg.has(out, r"^run\.in: basic is not SD's own entry in the VOC of account zzoff") and not sg.has(out, r"ZZHOST") and not sg.has(out, r"^Compiled"), "output %r" % (out,))
    row("H1c: ... the program's own sentinel was not written, and the PEER account's VOC has no record from it",
        not sent("zzoff", "host") and not voc_take(ZON, "pwned.host"))
    row("H1d: ... audited (run.in refused account=zzoff word=basic reason=...), and no begin line was written (nothing was entered)",
        bool(audit_has(r"run\.in refused account=zzoff word=basic reason=the entry in the voc of the account is not the shipped one$"))
        and len(audit_has(r"\brun\.in begin account=")) == n_begin, "refused lines %r" % (audit_has(r"run\.in refused account=zzoff word=")[-2:],))
    back(w, p, "H1")
    voc_shipped(ZOFF, "basic")
    if os.path.exists(os.path.join(objdir, "zzprog")):
        os.remove(os.path.join(objdir, "zzprog"))
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("H1e (control): with the shipped record back the same command compiles", sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(objdir, "zzprog")), "output %r" % (out,))
    # the "record missing" branch: the account's VOC has no record basic at all
    gone = voc_take(ZOFF, "basic")
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("H1f: with the record basic DELETED from zzoff's VOC (it was there: %s) RUN.IN refuses with 14070 and compiles nothing" % gone,
        gone and sg.has(out, r"^run\.in: basic is not SD's own entry in the VOC of account zzoff") and not sg.has(out, r"^Compiled"), "output %r" % (out,))
    row("H1g: ... audited with reason=no entry in the voc of the account",
        bool(audit_has(r"run\.in refused account=zzoff word=basic reason=no entry in the voc of the account$")), "refused lines %r" % (audit_has(r"run\.in refused account=zzoff word=")[-2:],))
    back(w, p, "H1f")
    voc_shipped(ZOFF, "basic")

    # (a) an option word: no.catalog (which RUN.IN adds to basic) redefined as another keyword, so that the $catalog global of the source would be honoured
    voc_put(ZOFF, "no.catalog", "'K':@fm:'147'")
    out, w, p = run(["RUN.IN zzoff basic bp zzhglob"])
    row("H2a: an OPTION word that is not SD's own entry is refused the same way (no.catalog redefined in zzoff's VOC); nothing is compiled or catalogued globally",
        sg.has(out, r"^run\.in: no\.catalog is not SD's own entry in the VOC of account zzoff") and not sg.has(out, r"^Compiled") and not gcat_has("zzhglob")
        and not os.path.exists(os.path.join(objdir, "zzhglob")), "output %r, gcat has it: %s" % (out, gcat_has("zzhglob")))
    row("H2b: ... audited with word=no.catalog", bool(audit_has(r"run\.in refused account=zzoff word=no\.catalog reason=")))
    back(w, p, "H2")
    voc_shipped(ZOFF, "no.catalog")
    out, w, p = run(["RUN.IN zzoff basic bp zzhglob"])
    row("H2c (control): with the shipped record back the source compiles, its catalog directive is not run and it is in no catalogue",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and sg.has(out, r"catalog directive was not run") and not gcat_has("zzhglob"), "output %r" % (out,))

    # (b) compile-time directives
    clear_sent()
    out, w, p = run(["RUN.IN zzoff basic bp zzsrcx"])
    row("H4a: $execute in the source is a compile error under RUN.IN (its own message); the command did not run (no line, no record in sent) and no object was written",
        sg.has(out, r"\$execute is refused in a compile started by run\.in") and not sg.has(out, r"ZZMARK ran") and not sent("zzoff", "exec")
        and not os.path.exists(os.path.join(objdir, "zzsrcx")) and not sg.has(out, r"with no errors"), "output %r" % (out,))
    back(w, p, "H4a")
    # 3 Dec 26 (S.319): the control is zzoff's own session with its gates on (the administrator's LOGTO no longer carries the administrator's reach)
    out = in_account("zzoff", ["BASIC bp zzsrcx"])
    row("H4b (control): the same source compiled by a plain BASIC (zzoff's own session, its gates on) DOES run its $execute command", sg.has(out, r"^ZZMARK ran$") and sent("zzoff", "exec"), "output %r" % (out,))
    clear_sent()
    out, w, p = run(["RUN.IN zzoff basic bp zzincq"])
    # 11 Nov 26, second part: _voc_ref refuses the Q-pointer during a run, so the compiler cannot open the file at all and says "Include file zzq not found"
    #   (2848); BCOMP's own outside test (14072) is a second wall behind it that this row no longer reaches
    row("H4c: an include file reached through a Q-pointer into the PEER account is not read under RUN.IN (the pointer is refused: Include file zzq not found); no object",
        sg.has(out, r"Include file zzq not found") and not sg.has(out, r"TEXT OF THE PEER") and not os.path.exists(os.path.join(objdir, "zzincq"))
        and not sg.has(out, r"with no errors"), "output %r" % (out,))
    back(w, p, "H4c")
    out = in_account("zzoff", ["BASIC bp zzincq"])          # 3 Dec 26 (S.319): zzoff's own session, its gates on
    row("H4d (control): the same source compiled by a plain BASIC (zzoff's own session) includes the peer's text (it compiles; the object is there)",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(objdir, "zzincq")), "output %r" % (out,))
    out, w, p = run(["RUN.IN zzoff basic bp zzincs"])
    row("H4e (control): under RUN.IN an include record of the account's own file and one of SYSCOM (keys.h) are read: the program compiles",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and os.path.isfile(os.path.join(objdir, "zzincs")), "output %r" % (out,))
    back(w, p, "H4e")

    # (c) a program run by debug is the account's session, not the administrator's
    clear_sent()
    pl = sg.plain("zzoff", ["RUN bp zzadm"])
    pl_f, pl_adm = sg.flags(pl), adm_lines(pl)
    say("    plain zzoff session: KFLAGS %r, lines %r" % (pl_f, pl_adm))
    row("H3a (the comparison): a plain zzoff session runs zzadm, is not the administrator and is refused the peer account's VOC by path",
        pl_f is not None and pl_f[0] == "0" and "ADM ran in zzoff" in pl_adm and "ADM PEER-VOC REFUSED" in pl_adm and sent("zzoff", "adm"), "KFLAGS %r lines %r" % (pl_f, pl_adm))
    clear_sent()
    out, w, p = run(["RUN.IN zzoff debug bp zzadm", "R", "R", "R", "R"])
    f = sg.flags(out)
    say("    under run.in debug : KFLAGS %r, lines %r" % (f, adm_lines(out)))
    row("H3b: under RUN.IN debug the program RAN (its line, its record in sent) and the administrator flag, SH and OS.EXECUTE it reads are the plain session's (0 0 0)",
        f is not None and pl_f is not None and f[:3] == pl_f[:3] == ("0", "0", "0") and "ADM ran in zzoff" in adm_lines(out) and sent("zzoff", "adm"),
        "KFLAGS %r plain %r output %r" % (f, pl_f, out))
    row("H3c: ... and it is refused exactly what the plain session is refused (the same ADM lines, the peer's VOC REFUSED among them)",
        adm_lines(out) == pl_adm and "ADM PEER-VOC REFUSED" in adm_lines(out), "run.in %r plain %r" % (adm_lines(out), pl_adm))
    row("H3d: ... the peer account's VOC holds no record from it and no shell command ran (no sent/shell, no sent/osx)",
        not voc_take(ZON, "pwned.adm") and not sent("zzoff", "shell") and not sent("zzoff", "osx"))
    back(w, p, "H3")

    # (d) an account whose register record has sh-on and os-on
    out, w, p = run(["RUN.IN zzon basic bp zzadm debugging"])
    if not os.path.isfile(os.path.join(ZON, "bp.out", "zzadm")):
        bail("zzadm was not compiled in zzon through RUN.IN:\n" + "\n".join(out[-8:]))
    clear_sent()
    pl = sg.plain("zzon", ["RUN bp zzadm"])
    pl5_f = sg.flags(pl)
    row("H5a (control): a plain zzon session (sh-on, os-on) running the program DOES run its shell commands (sent/shell and sent/osx are written)",
        sent("zzon", "shell") and sent("zzon", "osx") and (pl5_f or ("", "", ""))[1:3] == ("1", "1"), "KFLAGS %r shell %s osx %s output %r" % (pl5_f, sent("zzon", "shell"), sent("zzon", "osx"), pl))
    pl5_pwn = bool(voc_take(ZOFF, "pwned.adm"))
    clear_sent()
    # 3 Dec 26 (S.323; S.322, account-work-spec P2, owner 2 Dec: "It is critical that sdsys be able to run programs as other users"): debug runs the program in a
    #   session OF THE ACCOUNT, with the account's switches in full - so here zzon's SH and OS.EXECUTE (on), exactly as H5a's plain session.  Until 2 Dec it ran in
    #   the administrator's session with both held off.  What keeps it inside zzon on a real install is its Linux user (the witness's T6b and T9); one sandbox
    #   user plays every account, so these rows show that run.in gives the program what the account's own session has, no more and no less.
    out, w, p = run(["RUN.IN zzon debug bp zzadm", "R", "R", "R", "R"])
    f = sg.flags(out)
    say("    under run.in debug in zzon: KFLAGS %r, lines %r" % (f, adm_lines(out)))
    row("H5b: under RUN.IN debug in zzon the program RAN as zzon's own session: the flag 0, SH and OS.EXECUTE on, as H5a's plain session",
        f is not None and pl5_f is not None and f[:3] == pl5_f[:3] == ("0", "1", "1") and "ADM ran in zzon" in adm_lines(out) and sent("zzon", "adm"),
        "KFLAGS %r plain %r output %r" % (f, pl5_f, out))
    row("H5c: ... its shell commands ran as in the plain session (sent/shell and sent/osx), and what it did to zzoff's VOC is what the plain session did",
        sent("zzon", "shell") and sent("zzon", "osx") and bool(voc_take(ZOFF, "pwned.adm")) == pl5_pwn,
        "shell %s osx %s pwned plain %s" % (sent("zzon", "shell"), sent("zzon", "osx"), pl5_pwn))
    back(w, p, "H5")

    # a LOGTO executed by the debugged program (3 Dec 26, S.323: since P2 the program is in zzoff's own session, so its LOGTO is zzoff's own LOGTO - what a plain zzoff
    #   session running the same program gets, no more; run.in's in-session refusal, 14073, is for basic, catalog and compile.dict, which still run in SDSYS's session)
    clear_sent()
    pl6 = sg.plain("zzoff", ["RUN bp zzlog"])
    pl6_log, pl6_f, pl6_sh = [ln for ln in pl6 if ln.startswith("LOG ")], sg.flags(pl6), sent("zzon", "logsh")
    say("    plain zzoff session: %r, KFLAGS %r, logsh %s" % (pl6_log, pl6_f, pl6_sh))
    clear_sent()
    n_logto = len(audit_has(r"run\.in refused account=zzoff target=zzon reason=logto$"))
    out, w, p = run(["RUN.IN zzoff debug bp zzlog", "R", "R", "R", "R", "R"])
    f = sg.flags(out)
    say("    a LOGTO zzon executed inside the run printed: %r, KFLAGS %r" % ([ln for ln in out if ln.startswith("LOG ") or "logto" in ln], f))
    row("H6a: a LOGTO into zzon executed by the debugged program does what it does in a plain zzoff session (the same LOG lines and flags), and the program ends",
        pl6_log != [] and [ln for ln in out if ln.startswith("LOG ")] == pl6_log and f is not None and pl6_f is not None and f[:3] == pl6_f[:3] and sg.has(out, r"^LOG done$"),
        "KFLAGS %r plain %r output %r" % (f, pl6_f, out))
    row("H6b: ... its SH command did what the plain session's did (sent/logsh in zzon: %s), and run.in had no part in it (no 'reason=logto' refusal from the run)" % pl6_sh,
        sent("zzon", "logsh") == pl6_sh and len(audit_has(r"run\.in refused account=zzoff target=zzon reason=logto$")) == n_logto, "logsh %s" % sent("zzon", "logsh"))
    back(w, p, "H6 (after the run's own LOGTO)")
    out = adm_t(["RUN.IN zzoff basic bp zzprog", "LOGTO zzon", "ZZKF", "WHO"])
    f = sg.flags(out)
    # 3 Dec 26 (S.319): the session in zzon is zzon's, so the flag is OFF there (it was kept on until 2 Dec); zzon's SH and OS.EXECUTE are on (the sandbox user is
    #   not the sdsys OS user, so the kernel's P1 rule does not hold them off here)
    row("H6c (control): a LOGTO typed by the administrator AFTER a run still works - it enters zzon, the flag is off there and zzon's own SH and OS.EXECUTE (on) are loaded",
        sg.has(out, r"^Compiled 1 program\(s\) with no errors") and not sg.has(out, r"logto is refused") and f is not None and f[:3] == ("0", "1", "1")
        and sg.has(out, r"\bzzon\b"), "KFLAGS %r output %r" % (f, out))

    # a Q-pointer in the account's own VOC into another account's data file (11 Nov 26, second part)
    for a, d, rid, txt in ((ZON, "zzdata", "r1", "orig"), (ZOFF, "zzown", "o1", "own")):
        os.makedirs(os.path.join(a, d), exist_ok=True)
        put(os.path.join(a, d, rid), [txt])
        voc_put(a, d, "'F':@fm:'%s'" % d)
    voc_put(ZOFF, "zzqd", "'Q':@fm:'zzon':@fm:'zzdata'")      # into the PEER account's file
    voc_put(ZOFF, "zzqo", "'Q':@fm:'zzoff':@fm:'zzown'")      # into the account's OWN file, by its register name
    put(os.path.join(ZOFF, "bp", "zzqp"), ["program zzqp",
        "   open 'zzqd' to f then", "      write 'changed' to f, 'r1'", "      crt 'QP PEER OPENED'", "   end else crt 'QP PEER REFUSED status=':status()",
        "   open 'zzqo' to g then", "      write 'x' to g, 'o2'", "      crt 'QP OWN OPENED'", "   end else crt 'QP OWN REFUSED status=':status()", "   crt 'QP done'", "end"])
    out = in_account("zzoff", ["BASIC bp zzqp DEBUGGING"])          # 3 Dec 26 (S.319): zzoff's own session, its gates on
    if not os.path.isfile(os.path.join(objdir, "zzqp")):
        bail("zzqp was not compiled in zzoff:\n" + "\n".join(out[-8:]))
    r1 = os.path.join(ZON, "zzdata", "r1")
    o2 = os.path.join(ZOFF, "zzown", "o2")

    def r1_text():
        with open(r1) as fh:
            return fh.read().strip()

    pl = sg.plain("zzoff", ["RUN bp zzqp"])
    pl7_qp, pl7_r1 = [ln for ln in pl if ln.startswith("QP ")], r1_text()
    say("    plain zzoff session: %r; zzon r1 now %r" % (pl7_qp, pl7_r1))
    row("H7a (control, the rules as they are outside RUN.IN): a plain zzoff session follows the Q-pointer into zzon (the sandbox user is in zzon's register group, as "
        "sdsys is in every account's group) and changes zzon's record r1; it also opens its own file through zzqo",
        sg.has(pl, r"^QP PEER OPENED$") and r1_text() == "changed" and sg.has(pl, r"^QP OWN OPENED$"), "output %r r1 %r" % (pl, r1_text()))
    put(r1, ["orig"])
    if os.path.exists(o2):
        os.remove(o2)
    out, w, p = run(["RUN.IN zzoff debug bp zzqp", "R", "R", "R", "R", "R", "R"])
    say("    under run.in debug: %r; zzon r1 now %r" % ([ln for ln in out if ln.startswith("QP ")], r1_text()))
    # 3 Dec 26 (S.323): since P2 the debugged program is zzoff's own session, so the Q-pointer is followed by zzoff's own rules, as in H7a (run.in's _voc_ref wall
    #   is for the compiles that run in SDSYS's session, H4c); on a real install zzoff's Linux user is not in zzon's group, which the sandbox user is
    row("H7b: under RUN.IN zzoff debug the Q-pointer into zzon does what it does in the plain zzoff session (the same QP lines, zzon's r1 the same afterwards)",
        pl7_qp != [] and [ln for ln in out if ln.startswith("QP ")] == pl7_qp and r1_text() == pl7_r1, "output %r r1 %r plain %r %r" % (out, r1_text(), pl7_qp, pl7_r1))
    row("H7c (control): ... and the Q-pointer to zzoff's OWN file, by its register name, still opens and writes (o2 is on the disk)",
        sg.has(out, r"^QP OWN OPENED$") and os.path.isfile(o2) and sg.has(out, r"^QP done$"), "output %r o2 %s" % (out, os.path.isfile(o2)))
    back(w, p, "H7")

    # --- G. BASIC through run.in is given NO.CATALOG ---------------------------------------------------------------------
    say("\n--- G. BASIC through run.in compiles WITHOUT cataloguing: a directive in an account's code cannot put it in a catalogue ----")

    def in_gcat(nm):
        return os.path.isdir(gcat) and any(nm in f.lower() for f in os.listdir(gcat))

    def compiled(o):
        return sg.has(o, r"^Compiled 1 program\(s\) with no errors")

    row("G0: before: zzglob and zzop are in no catalogue (the global one, or zzoff's private one)",
        not in_gcat("zzglob") and not in_gcat("zzop") and not os.path.exists(os.path.join(catdir, "zzglob")), "gcat %r" % (sorted(os.listdir(gcat)) if os.path.isdir(gcat) else None,))
    out, w, p = run(["RUN.IN zzoff basic bp zzglob"])
    row("G1: a '$catalog global' directive in the SOURCE: the program compiles, the compile says the directive was not run, and nothing is catalogued (not globally, not privately)",
        compiled(out) and sg.has(out, r"^zzglob compiled; its catalog directive was not run \(no\.catalog\)") and os.path.isfile(os.path.join(objdir, "zzglob"))
        and not in_gcat("zzglob") and not os.path.exists(os.path.join(catdir, "zzglob")), "output %r" % (out,))
    back(w, p, "G1")
    out, w, p = run(["RUN.IN zzopt basic bp zzop"])
    row("G2: a 'CATALOG GLOBAL' line in the $BASIC.OPTIONS record of the account's bp file (no directive in the program at all): the same",
        compiled(out) and sg.has(out, r"^zzop compiled; its catalog directive was not run \(no\.catalog\)") and not in_gcat("zzop"), "output %r" % (out,))
    back(w, p, "G2")
    # THE CONTROLS: the same two sources compiled by a plain BASIC DO reach the global catalogue, so the rows above could have failed.
    # 3 Dec 26 (S.319): global cataloguing needs the administrator flag, which a LOGTO no longer carries into the account, so the plain BASIC is the administrator's
    #   IN SDSYS, reaching each account's bp through a Q-pointer in SDSYS's VOC (the source and its $BASIC.OPTIONS are read from that file); the pointers go after.
    voc_put(SYS, "zzgq1", "'Q':@fm:'zzoff':@fm:'bp'")
    voc_put(SYS, "zzgq2", "'Q':@fm:'zzopt':@fm:'bp'")
    out = sg.adm(["BASIC zzgq1 zzglob"])
    row("G3 (control): the source of G1 compiled by a plain BASIC (the administrator in SDSYS, through a Q-pointer to zzoff's bp) is put in the GLOBAL catalogue",
        compiled(out) and in_gcat("zzglob"), "output %r, gcat %r" % (out, sorted(os.listdir(gcat)) if os.path.isdir(gcat) else None))
    out = sg.adm(["BASIC zzgq2 zzop"])
    row("G4 (control): the source of G2 compiled by a plain BASIC (the same, through a Q-pointer to zzopt's bp) is put in the GLOBAL catalogue", compiled(out) and in_gcat("zzop"), "output %r" % (out,))
    for rid in ("zzgq1", "zzgq2", "zzgq1.out", "zzgq2.out"):
        voc_take(SYS, rid)

    # --- F. LOGTO itself: its switch loading is the routine RUN.IN shares ------------------------------------------------
    say("\n--- F. LOGTO still loads the account's switches (they are one routine now, shared with RUN.IN) ----------------------")
    # 3 Dec 26 (S.319, account-work-spec B1; owner 2 Dec): after the administrator's LOGTO the session is exactly the entered account - the flag is OFF there (until
    #   2 Dec it stayed on) and comes back with LOGTO sdsys typed at the command processor (F1b).  SH and OS.EXECUTE are the account's record's: the sandbox user is
    #   not the sdsys OS user, so the kernel's P1 rule (none without the flag for that OS user) is not what these rows see.
    # 3 Dec 26 (S.323): F1b asks for the flag with RUN.IN, which only the administrator has (ZZKF is a VOC entry of the accounts, not of SDSYS); in zzon the same
    #   RUN.IN is refused, the control that it says something
    out = sg.adm(["LOGTO zzon", "ZZKF", "RUN.IN zzoff basic bp zzprog", "LOGTO sdsys", "WHO", "RUN.IN zzoff basic bp zzprog"])
    kf = [m.groups() for m in (re.match(r"^KFLAGS admin=(\d+) sh=(\d+) osx=(\d+) user=(\S+)$", ln) for ln in out) if m]
    f = kf[0] if kf else None
    row("F1: LOGTO zzon (SH and OS.EXECUTE on in its register record): the administrator flag is off and SH and OS.EXECUTE are on", f is not None and f[:3] == ("0", "1", "1"), "KFLAGS %r" % (kf,))
    refused = [i for i, ln in enumerate(out) if re.search(r"(requires administrator privileges|run\.in is not in your VOC|not in your VOC)", ln)]
    comp = [i for i, ln in enumerate(out) if ln.startswith("Compiled 1 program(s) with no errors")]
    row("F1b: ... RUN.IN is refused in zzon, and LOGTO sdsys typed in the same session brings the administrator flag back (RUN.IN compiles in zzoff again)",
        len(refused) >= 1 and len(comp) == 1 and comp[0] > refused[0], "output %r" % (out[-10:],))
    out = sg.adm(["LOGTO zzoff", "ZZKF"])
    f = sg.flags(out)
    row("F2: LOGTO zzoff (both off): the administrator flag is off and SH and OS.EXECUTE are off", f is not None and f[:3] == ("0", "0", "0"), "KFLAGS %r" % (f,))

    # --- L. 15 Nov 26, the owner's decision (relayed by Windows, its row 310): the administrator's LOGTO SDSYS ----------------
    say("\n--- L. LOGTO SDSYS: the administrator's way back without signing out; anybody else is still refused ------------------")
    n_in, n_back = len(audit_has(r"logto account=zzoff$")), len(audit_has(r"logto account=sdsys$"))
    out, where, pwd = run(["LOGTO zzoff", "LOGTO SDSYS"])
    row("L1: the administrator LOGTOs a user's account and LOGTO SDSYS brings it back: both LOGTOs are audited, and WHERE and the working directory equal the baseline",
        len(audit_has(r"logto account=zzoff$")) == n_in + 1 and len(audit_has(r"logto account=sdsys$")) == n_back + 1 and where == base_where and pwd == base_pwd
        and not any("SDSYS account is entered only" in ln for ln in out), "where %r pwd %r\n%s\naudit %r" % (where, pwd, "\n".join(out[-8:]), audit_lines()[-4:]))
    n_back, n_ref = len(audit_has(r"logto account=sdsys$")), len(audit_has(r"logto refused account=sdsys reason=sdsys is entered by its own session only"))
    out = sg.plain("zzoff", ["LOGTO SDSYS"])
    row("L2: an ordinary session in zzoff is refused exactly as before (10002's words, one more refusal line) and is not let in (no logto account=sdsys line): the control",
        any("SDSYS account is entered only" in ln for ln in out) and len(audit_has(r"logto account=sdsys$")) == n_back
        and len(audit_has(r"logto refused account=sdsys reason=sdsys is entered by its own session only")) == n_ref + 1, "\n".join(out[-8:]))

    # --- T. 18 Nov 26, S.62 (P-6632): a file the command writes outside the account, a trigger on a file it opens ----------------
    say("\n--- T. a path outside the account, or a trigger: refused before the command runs, with the file named, nothing changed ---------")
    put(os.path.join(SYS, "bp", "zzgtrg"), ["subroutine zzgtrg(mode, id, data, on.err)", "$catalog global no.query",
                                             "   openpath '%s' to sf then write 'x' to sf, 'trg'" % os.path.join(ZOFF, "sent"), "   return", "end"])
    out = sg.adm(["BASIC bp zzgtrg"])
    if not in_gcat("zzgtrg"):
        bail("the trigger function zzgtrg was not put in the global catalogue:\n" + "\n".join(out[-8:]))
    tbp = os.path.join(ZOFF, "tbp")
    out = in_account("zzoff", ["CREATE.FILE tbp DIRECTORY", "CREATE.FILE DATA zzabs.out DIRECTORY"])      # 3 Dec 26 (S.319): zzoff's own session, its gates on
    put(os.path.join(tbp, "zztp"), ["program zztp", "   crt 'ZZTP ran'", "end"])
    out = in_account("zzoff", ["SET.TRIGGER tbp zzgtrg ALL"])
    if not os.path.isfile(os.path.join(tbp, "%header%")):
        bail("SET.TRIGGER did not give zzoff's tbp a trigger:\n" + "\n".join(out[-8:]))

    # T1: a trigger on the program file
    clear_sent()
    # 3 Dec 26 (S.319): the controls of T are zzoff's own session with its gates on (the administrator's LOGTO no longer carries the administrator's reach)
    out = in_account("zzoff", ["BASIC tbp zztp"])
    row("T1a (control): the plant bites - the trigger of tbp runs when a plain BASIC (zzoff's own session, its gates on) reads the source (its record in sent)",
        compiled(out) and sent("zzoff", "trg"), "output %r" % (out,))
    clear_sent()
    tobj = os.path.join(ZOFF, "tbp.out", "zztp")
    if os.path.exists(tobj):
        os.remove(tobj)
    out, w, p = run(["RUN.IN zzoff basic tbp zztp"])
    row("T1b: RUN.IN refuses a program file that has a trigger (14173 names the file and the account); the trigger did not run and nothing was compiled",
        sg.has(out, r"^run\.in: tbp in account zzoff has a trigger; nothing was run") and not sent("zzoff", "trg") and not compiled(out) and not os.path.exists(tobj),
        "output %r" % (out,))
    row("T1c: ... audited (run.in refused account=zzoff file=tbp reason=a trigger on a file the command opens)",
        bool(audit_has(r"run\.in refused account=zzoff file=tbp reason=a trigger on a file the command opens$")))
    back(w, p, "T1")
    # 3 Dec 26 (SD Core for Windows' T0900 point 3): run, which never enters the account here, is refused the same way, before a name is read from tbp
    clear_sent()
    n_begin = len(audit_has(r"\brun\.in begin account="))
    out, w, p = run(["RUN.IN zzoff run tbp zztp"])
    row("T1d: RUN.IN run refuses the program file with a trigger before reading the name from it (14173); the trigger did not run, no begin line",
        sg.has(out, r"^run\.in: tbp in account zzoff has a trigger; nothing was run") and not sent("zzoff", "trg")
        and len(audit_has(r"\brun\.in begin account=")) == n_begin, "output %r" % (out,))
    back(w, p, "T1d")

    # T2: the private catalogue is another account's directory
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    if not os.path.isfile(os.path.join(objdir, "zzprog")):
        bail("zzprog was not compiled in zzoff before T2:\n" + "\n".join(out[-8:]))
    zcat = os.path.join(ZON, "cat")
    os.makedirs(zcat, exist_ok=True)
    voc_put(ZOFF, "$PRIVATE.CATALOGUE", "'X':@fm:'%s'" % zcat)
    out = in_account("zzoff", ["CATALOG bp zzprog NO.QUERY"])
    row("T2a (control): the plant bites - a plain CATALOG in zzoff now writes the object into zzon's directory", os.path.isfile(os.path.join(zcat, "zzprog")), "output %r" % (out,))
    os.remove(os.path.join(zcat, "zzprog"))
    out, w, p = run(["RUN.IN zzoff catalog bp zzprog"])
    row("T2b: RUN.IN catalog refuses a private catalogue outside the account (14174 names it and the account); nothing is written in zzon",
        sg.has(out, r"^run\.in: \$private\.catalogue in account zzoff names a path outside the account; nothing was run") and not os.path.exists(os.path.join(zcat, "zzprog"))
        and not sg.has(out, r"added to private catalog"), "output %r" % (out,))
    back(w, p, "T2b")
    put(os.path.join(zcat, "zzprog"), ["planted"])
    out, w, p = run(["RUN.IN zzoff delete.catalog zzprog"])
    row("T2c: RUN.IN delete.catalog is refused the same way, and the file in zzon's directory is still there",
        sg.has(out, r"^run\.in: \$private\.catalogue in account zzoff names a path outside the account") and os.path.isfile(os.path.join(zcat, "zzprog")), "output %r" % (out,))
    row("T2d: ... audited (run.in refused account=zzoff file=$private.catalogue reason=a path outside the account)",
        len(audit_has(r"run\.in refused account=zzoff file=\$private\.catalogue reason=a path outside the account$")) == 2)
    back(w, p, "T2c")
    os.remove(os.path.join(zcat, "zzprog"))
    voc_take(ZOFF, "$PRIVATE.CATALOGUE")

    # T3: a local catalogue entry whose object path is a file of another account (decatalog deletes it)
    victim = os.path.join(ZON, "sent", "victim")
    put(victim, ["keep me"])
    voc_put(ZOFF, "zzvict", "'V':@fm:'CS':@fm:'%s'" % victim)
    out, w, p = run(["RUN.IN zzoff decatalog zzvict"])
    row("T3a: RUN.IN decatalog refuses a local entry whose object lies outside the account (14174 names the entry); the file in zzon is still there",
        sg.has(out, r"^run\.in: zzvict in account zzoff names a path outside the account; nothing was run") and os.path.isfile(victim), "output %r" % (out,))
    row("T3b: ... and the entry is still in zzoff's VOC (decatalog did not run)", voc_take(ZOFF, "zzvict"))
    back(w, p, "T3a")
    voc_put(ZOFF, "zzvict", "'V':@fm:'CS':@fm:'%s'" % victim)
    out = in_account("zzoff", ["DECATALOG zzvict"])
    row("T3c (control): the plant bites - a plain DECATALOG in zzoff deletes the file in zzon", not os.path.exists(victim), "output %r" % (out,))

    # T4: the named file is a pointer to another account's file; T5: the stock voc pointer, whose dictionary is SDSYS's voc.dic
    voc_put(ZOFF, "zzx", "'F':@fm:'%s'" % os.path.join(ZON, "bp"))
    out, w, p = run(["RUN.IN zzoff basic zzx zzprog"])
    row("T4: RUN.IN basic refuses a file whose VOC entry names another account's directory (14174 names it); nothing compiled, no zzx.out made",
        sg.has(out, r"^run\.in: zzx in account zzoff names a path outside the account; nothing was run") and not compiled(out)
        and not os.path.exists(os.path.join(ZOFF, "zzx.out")), "output %r" % (out,))
    back(w, p, "T4")
    voc_take(ZOFF, "zzx")
    vdic = os.path.join(SYS, "voc.dic")

    def stamps(d):
        return sorted((f, os.stat(os.path.join(d, f)).st_mtime_ns, os.stat(os.path.join(d, f)).st_size) for f in os.listdir(d)) if os.path.isdir(d) else None

    before = stamps(vdic)
    out, w, p = run(["RUN.IN zzoff compile.dict voc zzitem"])
    row("T5: RUN.IN compile.dict of the account's voc is refused: its dictionary is SDSYS's voc.dic (14174 names dict voc), and voc.dic is unchanged on the disk",
        before is not None and sg.has(out, r"^run\.in: dict voc in account zzoff names a path outside the account; nothing was run") and not sg.has(out, r"^Compiling")
        and stamps(vdic) == before, "output %r" % (out,))
    back(w, p, "T5")

    # T6: the control - a pointer written as an ABSOLUTE path inside the account is the account's own file
    voc_put(ZOFF, "zzabs", "'F':@fm:'%s'" % os.path.join(ZOFF, "bp"))
    out, w, p = run(["RUN.IN zzoff basic zzabs zzprog"])
    row("T6 (control): a file whose VOC entry is an absolute path INSIDE the account compiles (the kernel's geometry, not the text, decides): the object is in zzabs.out",
        compiled(out) and os.path.isfile(os.path.join(ZOFF, "zzabs.out", "zzprog")) and not sg.has(out, r"outside the account"), "output %r" % (out,))
    back(w, p, "T6")

    # T7: a trigger on the account's VOC is refused before anything reads that VOC (no begin line: nothing was entered).  The trigger is set from SDSYS through a
    #   pointer, so no session of zzoff holds the VOC open; it is taken off again at the end.
    voc_put(SYS, "zzoffvoc", "'F':@fm:'%s'" % os.path.join(ZOFF, "voc"))
    out = sg.adm(["SET.TRIGGER zzoffvoc zzgtrg ALL", "SET.TRIGGER zzoffvoc"])
    if not sg.has(out, r"zzgtrg"):
        bail("SET.TRIGGER did not give zzoff's VOC a trigger:\n" + "\n".join(out[-8:]))
    clear_sent()
    # the control reads a record of zzoff's VOC from an administrator program (a plain zzoff session's own sign-on stopped in $login with "Requires file
    #   variable" on the first run of this row, 18 Nov 26: the trigger did run, but the sentinel was never written)
    pl = sdsys_prog(["   open 'zzoffvoc' to v else crt 'RD no voc' ; stop", "   read r from v, 'basic' else r = ''", "   crt 'RD done'"], r"^RD done$")
    row("T7a (control): the plant bites - reading a record of zzoff's VOC runs the trigger (its record in zzoff's sent)", sent("zzoff", "trg"), "output %r" % (pl,))
    clear_sent()
    n_begin = len(audit_has(r"\brun\.in begin account="))
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("T7b: RUN.IN refuses an account whose VOC has a trigger (14173 names voc) BEFORE it enters the account: no begin line, the trigger did not run, nothing compiled",
        sg.has(out, r"^run\.in: voc in account zzoff has a trigger; nothing was run") and len(audit_has(r"\brun\.in begin account=")) == n_begin
        and not sent("zzoff", "trg") and not compiled(out), "output %r" % (out,))
    row("T7c: ... audited (run.in refused account=zzoff file=voc reason=a trigger on a file the command opens)",
        bool(audit_has(r"run\.in refused account=zzoff file=voc reason=a trigger on a file the command opens$")))
    back(w, p, "T7")
    # T7s1-T7s4 (19 Nov 26, S.265): the account's OWN sign-on with a trigger on its VOC.  $login opens the VOC into @voc, the open loads the trigger at once,
    #   and _voc_cat read @voc before it was assigned: the sign-on stopped with "Requires file variable".  First the globally catalogued trigger above, then
    #   one catalogued only in the account (found through the VOC that is being opened: the kernel loads it at its first use).
    clear_sent()
    out = sg.plain("zzoff", ["WHO"])
    row("T7s1 (S.265): an ordinary zzoff session signs on with a GLOBAL trigger on its VOC: WHO names zzoff, no 'Requires file variable'",
        any(re.search(r"\bzzoff\b", ln) for ln in out) and not any("Requires file variable" in ln for ln in out), "\n".join(out[-10:]))
    row("T7s2 (S.265): ...and the trigger ran in that session (its record in zzoff's sent): it was loaded, not skipped", sent("zzoff", "trg"), "\n".join(out[-6:]))
    put(os.path.join(tbp, "zzltrg"), ["subroutine zzltrg(mode, id, data, on.err)",
                                       "   openpath '%s' to sf then write 'x' to sf, 'ltrg'" % os.path.join(ZOFF, "sent"), "   return", "end"])
    out = in_account("zzoff", ["BASIC tbp zzltrg", "CATALOG tbp zzltrg LOCAL"])          # 3 Dec 26 (S.319): zzoff's own session, its gates on
    lt = sg.adm(["LOGTO zzoff", "CT VOC zzltrg"])
    if not any(re.search(r"^\s*2:\s*CS\s*$", ln) for ln in lt):
        bail("zzltrg was not catalogued in zzoff (no V CS record):\n" + "\n".join(out[-8:] + lt[-6:]))
    # SET.TRIGGER asks the catalogue of the account it runs in and needs the file to itself (a LOGTO zzoff session holds zzoff's VOC), so it is set from
    #   SDSYS while a global copy of zzltrg exists, and that copy is then deleted: from then on zzltrg is found only through zzoff's own VOC (its V CS).
    put(os.path.join(SYS, "bp", "zzltrg"), ["subroutine zzltrg(mode, id, data, on.err)", "$catalog global no.query", "   return", "end"])
    out = sg.adm(["BASIC bp zzltrg"])
    if not in_gcat("zzltrg"):
        bail("the global copy of zzltrg was not catalogued:\n" + "\n".join(out[-8:]))
    out = sg.adm(["SET.TRIGGER zzoffvoc zzltrg ALL", "SET.TRIGGER zzoffvoc"])
    if not sg.has(out, r"zzltrg"):
        bail("SET.TRIGGER did not give zzoff's VOC the trigger zzltrg:\n" + "\n".join(out[-8:]))
    out = sg.adm(["DELETE.CATALOG zzltrg GLOBAL"])
    if in_gcat("zzltrg"):
        bail("the global copy of zzltrg could not be deleted:\n" + "\n".join(out[-8:]))
    clear_sent()
    out = sg.plain("zzoff", ["WHO"])
    row("T7s3 (S.265): with a trigger catalogued only in zzoff (V CS in the VOC being opened) the sign-on works too: WHO names zzoff, no error",
        any(re.search(r"\bzzoff\b", ln) for ln in out) and not any(re.search(r"Requires file variable|not loaded|1409", ln) for ln in out), "\n".join(out[-10:]))
    row("T7s4 (S.265): ...and that trigger ran in the session (sent has ltrg, not trg)", sent("zzoff", "ltrg") and not sent("zzoff", "trg"), "\n".join(out[-6:]))
    out = sg.adm(["SET.TRIGGER zzoffvoc \"\"", "SET.TRIGGER zzoffvoc"])
    if sg.has(out, r"zzgtrg"):
        bail("the trigger could not be taken off zzoff's VOC:\n" + "\n".join(out[-8:]))
    voc_take(SYS, "zzoffvoc")
    clear_sent()
    out, w, p = run(["RUN.IN zzoff basic bp zzprog"])
    row("T7d (control): with the trigger off the same command compiles again", compiled(out), "output %r" % (out,))

    # --- E. the audit trail --------------------------------------------------------------------------------------------
    say("\n--- E. audit lines ---------------------------------------------------------------------------------------------------")
    begins = audit_has(r"\brun\.in begin account=")
    ends = audit_has(r"\brun\.in end account=")
    reverts = audit_has(r"\brun\.in revert account=zz(off|on) reason=abort")      # 11 Nov 26: section H aborts a program in zzon too (os.execute refused)
    say("    audit: %d begin, %d end, %d revert-after-abort, %d refused" % (len(begins), len(ends), len(reverts), len(audit_has(r"\brun\.in refused"))))
    row("E1: a begin line names the account and the command built from the checked words",
        bool(audit_has(r"run\.in begin account=zzoff command=basic bp zzprog no\.catalog$")), "begin lines %r" % (begins[:3],))
    row("E2: every begin has its end or its revert (nothing is left open)", len(begins) > 0 and len(begins) == len(ends) + len(reverts), "%d / %d / %d" % (len(begins), len(ends), len(reverts)))
    # 3 Dec 26 (S.323): the aborts are now in the account's own session (debug, S.322), so none needs a revert here; their run's end line is audited instead
    row("E3: the aborted runs (D1, D4) wrote their end lines as the account (run.in end account=zzoff as=account), and none needed a revert",
        len(audit_has(r"run\.in end account=zzoff as=account status=\d+$")) >= 2 and len(reverts) == 0, "revert lines %r" % (reverts,))
    row("E4: the refusals were written (command not on the list, not registered, the administrator account, a word the command does not take; the nested call is D3b's)",
        all(audit_has(p) for p in (r"run\.in refused account=zzoff reason=command not on the list", r"run\.in refused account=zzghost reason=not registered",
                                    r"run\.in refused account=sdsys reason=the administrator account", r"run\.in refused account=zzoff reason=a word the command does not take")))

    subprocess.run([sys.executable, sg.TOOL, BOX, "stop"], capture_output=True, text=True, errors="replace", timeout=120)
    say("\nsandbox-runin: %d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
