#!/usr/bin/env python3
#
# sandbox-gates.py - S.63, the per-account OS-access gates (SH, OS.EXECUTE, and what they govern: OS paths opened
#                    with OPENSEQ / OPENPATH, the embedded Python and micro), through ORDINARY sessions on a
#                    private SD.  No install, no sudo.
#
#   python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/sandbox-gates.py <dir> [--build] [--only=NAME[,NAME]]
#
# <dir> is a sandbox made by sandbox-fromtree.py.  With --build it is built first from THIS tree (it must be empty or
# absent).  Exit 0 every row passed, 1 a row failed, 2 it could not run.  Only one private SD can exist on a machine
# (shared memory keys 0x53434c91/92): stop it afterwards with sandbox-fromtree.py <dir> stop.
#
# SECTIONS (--only, 17 Nov 26; CLAUDE.md testing budget rule 7): ssh a b c d osrw d2 opentemp d5 d3 netdirs e f g h i.
# The preparation (CPROC, the probes, the fixture accounts) and the controls 0a / 0b ALWAYS run.  Each section builds what
# it needs itself, with two exceptions said here: h rewrites every fixture's register group to sdu_<name>, so a plain
# session in a fixture fails AFTER it (only i follows it); and i uses MODIFY.ACCOUNT through mod() exactly as g does.
#
# START-HISTORY:
# 03 Dec 26 dm  S.325 (owner, "429 yes"): a GROUP account (sdg_) takes SH-ON / SH-OFF (field 7 written, the 10102 line); an OTHER account
#               (a group that is neither sdu_ nor sdg_) is still refused with 10105; the multi row's refused word is now XFER-ON (14075).
# 17 Nov 26 dm  S.62 (round 1 fix cycle): --only=NAME[,NAME] (the sections above; main() now runs the preparation and the controls
#               and hands each chosen section to its own function, the code of each unchanged); section netdirs, the sd.conf
#               parameter NETDIRS (rows N1 to N12, every row with its control, judged on the disk and the error log).
# 17 Nov 26 dm  S.62 (P-4645): two D3 rows, WRITTEN, NOT RUN - the administrator's LOGTO zzsusp is refused with 10107 and the session
#               stays in zzoff; the administrator's LOGTO zzon is the control.
# 17 Nov 26 dm  S.62 (P-1226, P-1228): rows B3 - SH sd --version in an SH-yes account is refused ("SD is already running in this
#               session"), with two controls (sd --version outside SD answers; SH echo still runs and sees SD_SESSION=1).
# 28 Oct 26 dm  Section E2 (one row, WRITTEN, NOT RUN): SED's PATH: form opens the name K$PATH.OK was asked about and no other.  CORRECTED (L2 review): since S.87 the
#               branch's final OPEN never succeeds, so the row now shows what a screen can: refused with the gate off, "File not found" with it on.
# 27 Oct 26 dm  S.87 batch 3: the OPENTEMP rows no longer write ECS (a word that was read and ignored; it is refused now).
# 13 Oct 26 dm  Written for S.63 (owner, 13 Oct 2026: the tiers were to go and the per-account gates to stay, off by
#               default, switched by SDSYS).
# END-HISTORY
#
# WHY THIS NEEDS PREPARATION.  The sandbox user plays SDSYS (sandbox-fromtree.py patches CPROC so it is elevated), and an
# administrator passes every gate, so a session as it proves nothing.  prepare() therefore (1) recompiles CPROC the way
# the installer's last step does, WITHOUT the IS_INSTALL bootstrap that makes every session an administrator, and
# (2) adds one condition to the elevation test: the session is elevated only if the environment says
# SDTEST_ADMIN=1.  Nothing else in CPROC changes.  A plain session is then `sd -a<account>` run in the account's
# directory, and the suite's first rows prove it IS plain (admin=0) before any other row means anything - if it is
# not, the run stops with exit 2 rather than pass.
#
# THE ACCOUNTS.  The sandbox cannot make Linux users or groups, so each fixture account is a directory with a VOC made
# from NEWVOC, a register record written by hand, and a register GROUP that the sandbox user is really in (its own
# group), so the session's membership test passes.  Fields 7 and 8 of the record are ACC$SH and ACC$OS.EXEC:
#   zzoff  no / no      zzon  yes / yes      zzsh  yes / no      zzos  no / yes
#   zzblank  never told      zzcase  Yes / YES
#
# WHAT IT MEASURES, AND ITS LIMITS.  Gates are tested in the kernel (op_sh.c, op_dio1.c, op_seqio.c, op_sdext.c, op_kernel.c)
# and in CPROC / LOGIN, by what an ordinary session can and cannot DO, with a sentinel file as the evidence of whether a
# command ran.  CREATE.ACCOUNT is NOT driven here: it makes Linux users and groups, which needs root; its defaults are read
# off the source by test-gates-units.py and witnessed by witness-accounts.sh.  Windows' gate and an INSTALL are not touched.

import getpass
import grp
import os
import re
import shutil
import socket
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "sandbox-fromtree.py")
sys.path.insert(0, HERE)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
USER = getpass.getuser()
GROUP = subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip()
passed = failed = 0
BOX = SYS = SD = None

FIXTURES = {
    "zzdyn": ("no", "no"),
    "zzoff": ("no", "no"),
    "zzon": ("yes", "yes"),
    "zzsh": ("yes", "no"),
    "zzos": ("no", "yes"),
    "zzblank": ("", ""),
    "zzcase": ("Yes", "YES"),
}


# Built by section D3 only (accounts a Q-pointer leads into), so that the loops over FIXTURES above are not changed.
EXTRA_FIXTURES = {
    "zznolog": ("no", "no"),     # register group is one the sandbox user is NOT in: LOGTO would refuse it
    "zzsusp": ("no", "no"),      # SUSPENDED: LOGTO would refuse it
    "zznd": ("no", "no"),        # section netdirs: held to its account, NETDIRS is what may widen it
    "zzndon": ("no", "yes"),     # section netdirs: os-on, the control that a path is reachable at all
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
    say("sandbox-gates: CANNOT RUN - " + msg)
    sys.exit(2)


def env(admin):
    e = dict(os.environ, SD_CONFIG=os.path.join(BOX, "sd.conf"))
    e.pop("SSH_CONNECTION", None)
    e.pop("SSH_TTY", None)
    if admin:
        e["SDTEST_ADMIN"] = "1"
    else:
        e.pop("SDTEST_ADMIN", None)
    return e


def sd(cwd, cmds, admin=False, internal=False, account=None):
    """Run sd with the commands on stdin and return what it printed after the TERM line, with the echoed commands
    (lines that begin with a colon) removed.  Prints the real inputs: the working directory, the flags and the commands."""
    argv = [SD] + (["-internal"] if internal else []) + (["-a" + account] if account else [])
    say("    > %s%s%s in %s: %s" % ("[admin] " if admin else "", "[internal] " if internal else "",
                                    ("-a" + account + " ") if account else "", os.path.relpath(cwd, BOX), " | ".join(cmds)))
    body = "\nTERM 200,9999\n" + "".join(c + "\n" for c in cmds) + "OFF\n"
    p = subprocess.run(argv, input=body, cwd=cwd, env=env(admin), capture_output=True, text=True, errors="replace",
                       timeout=300)
    out = ANSI.sub("", p.stdout + p.stderr).split(":TERM 200,9999", 1)[-1]
    return [ln.rstrip() for ln in out.splitlines() if ln.strip() and not ln.startswith(":")]


def plain(acct, cmds):
    return sd(os.path.join(BOX, "user_accounts", acct), cmds, account=acct)


def adm(cmds, internal=False):
    return sd(SYS, cmds, admin=True, internal=internal)


def sed_path_screen(acct, name):
    """Run SED PATH:<name> as an ORDINARY session of <acct> on a 140 by 42 pseudo-terminal (SED needs one) and return the screen's
    lines.  Prints nothing itself; the caller says the inputs.  The session is left through Ctrl-Q / y (if SED is still up) and OFF."""
    from ptydrive import PtySession
    e = env(False)
    e["TERM"] = "xterm"
    s = PtySession([SD, "-a" + acct], os.path.join(BOX, "user_accounts", acct), e, 140, 43)     # 43 since S.99 (1 Nov 26): SED refuses 42 rows
    s.settle(1.0)
    s.type("TERM xterm\r")
    s.type("TERM 140,43\r")
    s.type("SED PATH:%s\r" % name, idle=1.5)
    lines = list(s.screen.lines())
    s.type("\x11", idle=0.5)
    s.type("y", idle=0.5)
    s.type("\rOFF\r", idle=0.5)
    s.finish()
    return lines


def sh_bare_screen(acct, sentinel):
    """7 Nov 26 (S.156).  An ORDINARY session of <acct> on a pseudo-terminal types SH with no command, then, to whatever is reading,
    'touch <sentinel>' and 'exit', then OFF.  Returns the screen's lines.  Says its inputs."""
    from ptydrive import PtySession
    say("    > [pty] -a%s: SH | touch %s | exit | OFF" % (acct, os.path.relpath(sentinel, BOX)))
    e = env(False)
    e["TERM"] = "xterm"
    s = PtySession([SD, "-a" + acct], os.path.join(BOX, "user_accounts", acct), e, 140, 43)
    s.settle(1.0)
    s.type("TERM xterm\r")
    s.type("SH\r", idle=1.5)
    s.type("touch %s\r" % sentinel, idle=1.0)
    s.type("exit\r", idle=1.0)
    lines = list(s.screen.lines())
    s.type("OFF\r", idle=0.5)
    s.finish()
    return lines


def put(path, text):
    with open(path, "w", encoding="ascii") as f:
        f.write(text)


# 17 Oct 26 dm (S.64).  THE FIXTURE ACCOUNTS KEEP THE RIGHT TO EDIT.  The edit gates (register fields 10 to 12) are off for an account that
# says nothing, as a blank is off; but the accounts these suites make stand for accounts that existed before the gates, which the
# upgrade switches on, and their ordinary sessions compile, catalogue and write the VOC all the time.  So a register record written with
# fewer than 10 fields is given 'yes' in all three.  sandbox-editgates.py is the suite OF the gates and sets this to None.
EDIT_DEFAULT = ["yes", "yes", "yes"]


def reg_write(name, fields):
    fields = list(fields)
    if EDIT_DEFAULT is not None and len(fields) < 10:
        fields += [""] * (9 - len(fields)) + list(EDIT_DEFAULT)
    put(os.path.join(SYS, "accounts", name), "\n".join(fields) + "\n")


def reg_read(name):
    with open(os.path.join(SYS, "accounts", name)) as f:
        return f.read().split("\n")


def flags(lines):
    for ln in lines:
        m = re.match(r"^KFLAGS admin=(\d+) sh=(\d+) osx=(\d+) user=(\S+)$", ln)
        if m:
            return tuple(m.groups())
    return None


def has(lines, pattern):
    return any(re.search(pattern, ln) for ln in lines)


# ---------------------------------------------------------------------------------------------------------------------
# preparation

def prepare():
    path = os.path.join(SYS, "gpl.bp", "cproc")
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    old = "if downcase(kernel(K$USERNAME, 0)) = '%s' and env('SSH_CONNECTION') = ''" % USER
    new = ("if downcase(kernel(K$USERNAME, 0)) = '%s' and env('SDTEST_ADMIN') = '1' and env('SSH_CONNECTION') = ''" % USER)
    if "SDTEST_ADMIN" not in text:
        if text.count(old) != 1:
            bail("the sandbox CPROC does not have the one elevation test this suite patches (%d matches)" % text.count(old))
        # 1 Nov 26 (S.95): the arm for a session that came over ssh gets the same switch, so rows 0c and 0d can drive it as the sandbox user
        old2 = "if downcase(kernel(K$USERNAME, 0)) = 'sdsys' then"
        new2 = "if downcase(kernel(K$USERNAME, 0)) = '%s' and env('SDTEST_ADMIN') = '1' then" % USER
        if text.count(old2) != 1:
            bail("the sandbox CPROC does not have the one ssh-arm test this suite patches (%d matches)" % text.count(old2))
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new).replace(old2, new2))
    put(os.path.join(SYS, "gpl.bp", "define_install.h"), "*comment out * $define IS_INSTALL\n")
    out = adm(["BASIC gpl.bp cproc"], internal=True)
    if not has(out, r"^Compiled 1 program\(s\) with no errors"):
        bail("CPROC did not recompile in the sandbox:\n" + "\n".join(out[-8:]))

    # the probes, catalogued in gpl.bp so that they are internal programs a VOC verb can name
    put(os.path.join(SYS, "gpl.bp", "zzkf"), "\n".join([
        "$internal", "program zzkf", "$catalog $zzkf", "$include keys.h", "$include int$keys.h",
        "   crt 'KFLAGS admin=':kernel(K$ADMINISTRATOR,-1):' sh=':kernel(K$SH,-1):' osx=':kernel(K$OS.EXEC,-1):"
        "' user=':kernel(K$USERNAME,0)", "end", ""]))
    put(os.path.join(SYS, "gpl.bp", "zzkp"), "\n".join([
        "$internal", "program zzkp", "$catalog $zzkp", "$include keys.h", "$include int$keys.h",
        "   crt 'KP outside=':kernel(K$PATH.OK,'/etc/hostname'):' inside=':kernel(K$PATH.OK,'inside.txt'):"
        "' sibling=':kernel(K$PATH.OK,'../zzon/voc'):' dotdot=':kernel(K$PATH.OK,'sub/../../zzon/voc'):"
        "' empty=':kernel(K$PATH.OK,'')",
        "   openseq '/etc/hostname' to f then crt 'KP internal-openseq-outside OK' else "
        "crt 'KP internal-openseq-outside REFUSED'", "end", ""]))
    put(os.path.join(SYS, "gpl.bp", "zzinfo"), "\n".join([
        "$internal", "program zzinfo", "$catalog $zzinfo", "$include keys.h", "$include int$keys.h",
        "   openpath @sdsys:@ds:'accounts' to acc.f else",
        "      crt 'INFO no register'",
        "      stop",
        "   end",
        "   for each a in 'zzoff':@fm:'zzon':@fm:'zzsh':@fm:'zzos':@fm:'zzblank'",
        "      read rec from acc.f, a then",
        "         call !acc_os_info(a, rec, info, err)",
        "         crt 'INFO ':a:' ':convert(@fm, '|', info):' err=':err",
        "      end else",
        "         crt 'INFO no record ':a",
        "      end",
        "   next a", "end", ""]))
    out = adm(["BASIC gpl.bp zzkf zzkp zzinfo"], internal=True)
    if not has(out, r"^Compiled 3 program\(s\) with no errors"):
        bail("the probes did not compile:\n" + "\n".join(out[-10:]))


def build_account(name):
    path = os.path.join(BOX, "user_accounts", name)
    if os.path.isdir(path):
        shutil.rmtree(path)
    os.makedirs(os.path.join(path, "sub"))
    os.symlink("/etc/hostname", os.path.join(path, "link.txt"))     # a link INSIDE the account that points OUT of it
    put(os.path.join(path, "inside.txt"), "an ordinary file in the account\n")
    put(os.path.join(SYS, "bp", "zzfix"), "\n".join([
        "$internal",
        "   acct = '%s'" % path,
        "   create.file acct:'/voc' dynamic on error crt 'FIX create voc failed' ; stop",
        "   openpath acct:'/voc' to v else crt 'FIX open voc failed' ; stop",
        "   openpath '%s/newvoc' to nv else crt 'FIX no newvoc' ; stop" % SYS,
        "   select nv to 11",
        "   loop",
        "      readnext id from 11 else exit",
        "      read rec from nv, id then write rec to v, id",
        "   repeat",
        "   write 'X' to v, '$command.stack'",
        "   write 'V':@fm:'CA':@fm:'$zzkf' to v, 'zzkf'",
        "   write 'V':@fm:'CA':@fm:'$zzkp' to v, 'zzkp'",
        "   create.file acct:'/bp' directory on error crt 'FIX bp failed' ; stop",
        "   write 'F':@fm:'bp' to v, 'bp'",
        "   create.file acct:'/cat' directory on error crt 'FIX cat failed' ; stop",
        "   crt 'FIX done ':'%s'" % name,
        "end", ""]))
    out = adm(["BASIC bp zzfix", "RUN bp zzfix"], internal=True)
    if not has(out, r"^FIX done " + name + "$"):
        bail("the fixture account %s was not built:\n%s" % (name, "\n".join(out[-6:])))
    sh, osx = FIXTURES.get(name) or EXTRA_FIXTURES[name]
    reg_write(name, [path, "", GROUP, "", "", "", sh, osx])
    return path


# ---------------------------------------------------------------------------------------------------------------------

def main():
    global BOX, SYS, SD
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    names = [n for n, _ in SECTIONS]
    if len(args) != 1:
        bail("usage: sandbox-gates.py <dir> [--build] [--only=%s]" % ",".join(names))
    only = None
    for a in sys.argv[1:]:
        if a.startswith("--only="):
            only = [w.strip().lower() for w in a.split("=", 1)[1].split(",") if w.strip()]
            bad = [w for w in only if w not in names]
            if bad or not only:
                bail("--only names no section, or one this suite does not have: %r (sections: %s)" % (bad, " ".join(names)))
    say("sandbox-gates: sections %s" % ("ALL" if only is None else " ".join(n for n in names if n in only)))
    BOX = os.path.abspath(args[0])
    SYS = os.path.join(BOX, "sys")
    SD = os.path.join(SYS, "bin", "sd")
    say("sandbox-gates: sandbox  %s" % BOX)
    say("sandbox-gates: tree     %s" % os.path.dirname(HERE))
    say("sandbox-gates: user %s, group %s (the register group of every fixture account)" % (USER, GROUP))
    if "--build" in sys.argv:
        if os.path.exists(BOX) and os.listdir(BOX):
            bail("%s is not empty" % BOX)
        r = subprocess.run([sys.executable, TOOL, BOX, "all"], capture_output=True, text=True, errors="replace", timeout=900)
        if "[FAIL]" in r.stdout or r.returncode != 0 or "[PASS] THIRD.COMPILE" not in r.stdout:
            bail("the sandbox build did not pass:\n" + r.stdout[-800:])
        say("sandbox-gates: built, bootstrap passed")
    elif not os.path.isfile(SD):
        bail("%s holds no built sandbox (use --build, or point it at one)" % BOX)
    subprocess.run([sys.executable, TOOL, BOX, "start"], capture_output=True, text=True, errors="replace", timeout=120)

    say("\n--- preparation: a CPROC that is not the install build, the probes, the fixture accounts ----------------------")
    prepare()
    for name in FIXTURES:
        build_account(name)
    say("  [done] %d accounts: %s" % (len(FIXTURES), " ".join(FIXTURES)))

    # --- controls: the session is ordinary --------------------------------------------------------------------
    say("\n--- 0. controls: a plain session is NOT an administrator, and the switch that makes one works ---------------")
    f = flags(plain("zzoff", ["ZZKF"]))
    row("0a: a plain session in zzoff is not an administrator (admin=0)", f is not None and f[0] == "0",
        "KFLAGS line: %r" % (f,))
    if f is None or f[0] != "0":
        bail("the plain session is an administrator (or printed nothing): every row below would be meaningless")
    f = flags(sd(os.path.join(BOX, "user_accounts", "zzoff"), ["ZZKF"], admin=True, account="zzoff"))
    row("0b: the same session with SDTEST_ADMIN=1 is an administrator (admin=1) - the control that the switch works",
        f is not None and f[0] == "1", "KFLAGS line: %r" % (f,))

    for name, fn in SECTIONS:
        if only is None or name in only:
            fn()

    say("\n--- summary " + "-" * 100)
    say("sandbox-gates: sections run: %s" % (" ".join(n for n, _ in SECTIONS if only is None or n in only)))
    say("sandbox-gates: %d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


def mod(*words):
    """MODIFY.ACCOUNT as the administrator (sections g and i)."""
    return adm(["MODIFY.ACCOUNT " + " ".join(words)])


def sec_ssh():
    # --- 0c, 0d. a session that came over ssh (S.95, 1 Nov 26): the same grant as a local one, with the client address in the audit line ---
    # The login-uid test is patched to true in this sandbox (the sandbox user is not sdsys), so these rows measure what the ssh arm does AFTER that test: it grants, and it says
    # where from.  The refusal for a login that is somebody else's (10195) cannot be played here; witness-absence.sh M12d is that row.
    def ssh_flags(admin):
        e = env(admin)
        e["SSH_CONNECTION"] = "10.0.0.9 51000 10.0.0.1 22"
        say("    > [ssh, %s] -azzoff ZZKF with SSH_CONNECTION=%r" % ("admin" if admin else "plain", e["SSH_CONNECTION"]))
        p = subprocess.run([SD, "-azzoff"], input="\nTERM 200,9999\nZZKF\nOFF\n", cwd=os.path.join(BOX, "user_accounts", "zzoff"), env=e,
                           capture_output=True, text=True, errors="replace", timeout=300)
        out = ANSI.sub("", p.stdout + p.stderr).split(":TERM 200,9999", 1)[-1]
        return flags([ln.rstrip() for ln in out.splitlines() if ln.strip() and not ln.startswith(":")])

    audit_path = os.path.join(SYS, "audit")           # the kernel appends to the audit file and never creates it, and a sandbox has no audit daemon
    if not os.path.exists(audit_path):
        open(audit_path, "a").close()
    f = ssh_flags(True)
    row("0c: a session that came over ssh, with the switch, is granted the administrator (admin=1)", f is not None and f[0] == "1", "KFLAGS line: %r" % (f,))
    try:
        with open(os.path.join(SYS, "audit"), encoding="utf-8", errors="replace") as af:
            tail = af.read()[-4000:]
    except OSError:
        tail = ""
    row("0c': ... and the audit line says it was over ssh and from which address", "elevation granted reason=sdsys login over ssh from=10.0.0.9" in tail,
        "audit tail: %r" % (tail[-200:],))
    f = ssh_flags(False)
    row("0d: the same session without the switch is not an administrator (admin=0): the ssh arm grants nothing by itself", f is not None and f[0] == "0", "KFLAGS line: %r" % (f,))


def sec_a():
    # --- A. the grants are loaded at account entry -----------------------------------------------------------
    say("\n--- A. LOGIN loads the grants from ACC$SH / ACC$OS.EXEC: yes is on, anything else is off -----------------------")
    want = {"zzoff": ("0", "0"), "zzon": ("1", "1"), "zzsh": ("1", "0"), "zzos": ("0", "1"), "zzblank": ("0", "0"),
            "zzcase": ("1", "1")}
    why = {"zzoff": "no / no", "zzon": "yes / yes", "zzsh": "yes / no (independent)", "zzos": "no / yes (independent)",
           "zzblank": "blank fields: never told is denied", "zzcase": "Yes / YES: the test ignores case"}
    for name, (s, o) in want.items():
        f = flags(plain(name, ["ZZKF"]))
        row("A: %s (%s) -> sh=%s osx=%s, not an administrator" % (name, why[name], s, o),
            f is not None and f[0] == "0" and f[1] == s and f[2] == o and f[3] == USER, "KFLAGS line: %r" % (f,))


def sec_b():
    # --- B. the SH verb -----------------------------------------------------------------------------------------
    say("\n--- B. the SH verb: refused without the grant (and the command does not run), runs with it ------------------------")
    refusal = "%s is not permitted to use the operating system shell" % USER
    for name, ok_expected in (("zzoff", False), ("zzblank", False), ("zzos", False), ("zzon", True), ("zzsh", True)):
        sent = os.path.join(BOX, "user_accounts", name, "b.sentinel")
        if os.path.exists(sent):
            os.remove(sent)
        out = plain(name, ["SH touch " + sent])
        ran = os.path.exists(sent)
        refused = has(out, "^" + re.escape(refusal) + "$")
        if ok_expected:
            row("B: %s runs SH: the sentinel exists and there is no refusal" % name, ran and not refused,
                "sentinel exists=%s refused=%s output=%r" % (ran, refused, out[-3:]))
        else:
            row("B: %s is refused SH with the Windows port's 10053 wording and the command did not run" % name,
                (not ran) and refused, "sentinel exists=%s refused=%s output=%r" % (ran, refused, out[-3:]))
    sent = os.path.join(BOX, "user_accounts", "zzoff", "b.admin.sentinel")
    if os.path.exists(sent):
        os.remove(sent)
    out = sd(os.path.join(BOX, "user_accounts", "zzoff"), ["SH touch " + sent], admin=True, account="zzoff")
    row("B: control - an administrator in zzoff is not refused (the gate does not bind SDSYS)", os.path.exists(sent),
        "output=%r" % (out[-3:],))
    # 17 Nov 26 (S.62, P-1226 / P-1228): the shell SH starts carries SD_SESSION=1, and sd refuses to start inside it (one SD per
    # session, the owner's rule carried from SD Core for Windows).  zzsh has SH yes.  The control outside SD shows the binary answers
    # --version; the in-shell control shows SH still runs an ordinary command and that the variable is what the shell was given.
    direct = subprocess.run([SD, "--version"], capture_output=True, text=True, errors="replace", timeout=60, env=env(False))
    row("B3: CONTROL - outside SD, the sandbox's sd --version answers with its version line",
        "Version" in direct.stdout + direct.stderr and "already running" not in direct.stdout + direct.stderr,
        "output=%r" % ((direct.stdout + direct.stderr)[-200:],))
    out = plain("zzsh", ["SH " + SD + " --version", "SH echo zzb3ok", "SH printenv SD_SESSION"])
    row("B3: zzsh (SH yes), SH sd --version: sd refuses to start inside SD's shell ('SD is already running in this session') and prints no version",
        has(out, r"^SD is already running in this session - type exit to return to it\.$") and not has(out, r"Version L"),
        "output=%r" % (out[-5:],))
    row("B3: CONTROL - in the same session SH echo still runs, and the shell was given SD_SESSION=1 (printenv)",
        has(out, r"^zzb3ok$") and has(out, r"^1$"), "output=%r" % (out[-5:],))
    # 7 Nov 26 (S.156): SH with NO command is the interactive shell.  !valid_shell_cmd refused an empty command, so a bare SH printed
    # "Error 2 executing operating system command" for every account (found on an RC1 container install).  Driven on a pseudo-terminal:
    # through a pipe SD may read ahead the lines meant for the shell.  The evidence is a file the SHELL made from a typed line.
    for name, ok_expected in (("zzsh", True), ("zzoff", False)):
        sent = os.path.join(BOX, "user_accounts", name, "b2.sentinel")
        if os.path.exists(sent):
            os.remove(sent)
        lines = sh_bare_screen(name, sent)
        made = os.path.exists(sent)
        err2 = any("Error 2 executing operating system command" in ln for ln in lines)
        refused = any(refusal in ln for ln in lines)
        if ok_expected:
            row("B2: %s, a bare SH starts the shell: a line typed to it made the file, and no Error 2" % name, made and not err2 and not refused,
                "made=%s error2=%s refused=%s screen=%r" % (made, err2, refused, [ln for ln in lines if ln.strip()][-6:]))
        else:
            row("B2: %s, a bare SH is refused with 10053 and no shell ran the typed line" % name, refused and not made,
                "made=%s refused=%s screen=%r" % (made, refused, [ln for ln in lines if ln.strip()][-6:]))


def sec_c():
    # --- C. OS.EXECUTE from a user program ------------------------------------------------------------------
    say("\n--- C. OS.EXECUTE in a user's BASIC program: refused without the grant, independent of SH ----------------------")
    for name in ("zzoff", "zzon", "zzsh", "zzos", "zzblank"):
        d = os.path.join(BOX, "user_accounts", name)
        sent = os.path.join(d, "c.sentinel")
        if os.path.exists(sent):
            os.remove(sent)
        put(os.path.join(d, "bp", "zzosx"), "   crt 'C before'\n   os.execute 'touch %s'\n   crt 'C after'\nend\n" % sent)
        out = plain(name, ["BASIC bp zzosx", "RUN bp zzosx"])
        if not has(out, r"^Compiled 1 program\(s\) with no errors"):
            row("C: %s's probe program compiled" % name, False, "output=%r" % (out[-4:],))
            continue
        ran = os.path.exists(sent)
        refused = has(out, re.escape("%s is not permitted to use OS.EXECUTE" % USER))
        after = has(out, "^C after$")
        osx = FIXTURES[name][1].lower() == "yes"
        if osx:
            row("C: %s (os %s) runs OS.EXECUTE: the sentinel exists, the program ran on" % (name, FIXTURES[name][1]),
                ran and after and not refused, "ran=%s after=%s refused=%s" % (ran, after, refused))
        else:
            row("C: %s (os %s) is refused OS.EXECUTE (10054): no sentinel, and the program stopped" % (name, FIXTURES[name][1] or "blank"),
                (not ran) and refused and not after, "ran=%s after=%s refused=%s output=%r" % (ran, after, refused, out[-3:]))


def sec_d():
    # --- D. OPENSEQ / OPENPATH ----------------------------------------------------------------------------------
    say("\n--- D. OPENSEQ and OPENPATH by pathname: without OS.EXECUTE only the account's own directory ---------------------")
    seq = "\n".join([
        "   crt 'P begin'",
        "   openseq '/etc/hostname' to f1 then crt 'P outside OK' else crt 'P outside REFUSED ':status()",
        "   openseq 'inside.txt' to f2 then crt 'P inside OK' else crt 'P inside REFUSED ':status()",
        "   openseq './newfile.txt' to f3 then crt 'P new-in-account OK' else",
        "      st = status()",
        "      if st = 3035 then",
        "         crt 'P new-in-account REFUSED ':st",
        "      end else",
        "         create f3 then crt 'P new-in-account CREATED' else crt 'P new-in-account FAILED ':status()",
        "      end",
        "   end",
        "   openseq 'sub/../inside.txt' to f4 then crt 'P dotdot-inside OK' else crt 'P dotdot-inside REFUSED ':status()",
        "   openseq '../zzon/inside.txt' to f5 then crt 'P sibling OK' else crt 'P sibling REFUSED ':status()",
        "   openseq 'sub/../../zzon/inside.txt' to f6 then crt 'P dotdot-out OK' else crt 'P dotdot-out REFUSED ':status()",
        "   openseq 'link.txt' to f7 then crt 'P symlink-out OK' else crt 'P symlink-out REFUSED ':status()",
        "   openseq '/tmp/zzgates.nonexistent' to f8 then crt 'P tmp-new OK' else",
        "      st = status()",
        "      if st = 3035 then",
        "         crt 'P tmp-new REFUSED ':st",
        "      end else",
        "         create f8 then crt 'P tmp-new CREATED' else crt 'P tmp-new FAILED ':status()",
        "      end",
        "   end",
        "   openpath '/etc' to g1 then crt 'P openpath-outside OK' else crt 'P openpath-outside REFUSED ':status()",
        "   openpath 'bp' to g2 then crt 'P openpath-inside OK' else crt 'P openpath-inside REFUSED ':status()",
        "   openpath '/tmp' to g3 then crt 'P openpath-tmp OK' else crt 'P openpath-tmp REFUSED ':status()",
        "   open 'bp' to v1 then crt 'P voc-open OK' else crt 'P voc-open REFUSED ':status()",
        "   openseq 'bp', 'zzseq' to v2 then crt 'P voc-openseq OK' else crt 'P voc-openseq REFUSED ':status()",
        "   crt 'P end'", "end", ""])

    def rows_d(name):
        d = os.path.join(BOX, "user_accounts", name)
        for junk in (os.path.join(d, "newfile.txt"), "/tmp/zzgates.nonexistent"):
            if os.path.exists(junk):
                os.remove(junk)
        put(os.path.join(d, "bp", "zzseq"), seq)
        out = plain(name, ["BASIC bp zzseq", "RUN bp zzseq"])
        got = {}
        for ln in out:
            m = re.match(r"^P (\S+) (OK|CREATED|REFUSED(?: \d+)?)$", ln)
            if m:
                got[m.group(1)] = m.group(2)
        return got, out

    got, out = rows_d("zzoff")
    if "end" not in got and not has(out, "^P end$"):
        bail("zzoff's OPENSEQ probe did not run to its end:\n" + "\n".join(out[-6:]))
    refused = "REFUSED 3035"
    for key, label in (("outside", "/etc/hostname"), ("sibling", "../zzon/inside.txt"), ("dotdot-out", "sub/../../zzon/inside.txt"),
                       ("symlink-out", "a link inside the account that points out of it"), ("tmp-new", "/tmp (to create a file)"),
                       ("openpath-outside", "OPENPATH /etc"), ("openpath-tmp", "OPENPATH /tmp")):
        row("D: zzoff (no OS.EXECUTE) is refused %s with status 3035 (ER_PERM)" % label, got.get(key) == refused,
            "%s -> %r" % (key, got.get(key)))
    for key, label in (("inside", "its own existing file"), ("new-in-account", "a new file in the account"),
                       ("dotdot-inside", "sub/../inside.txt, which lands inside"), ("openpath-inside", "OPENPATH of its own bp"),
                       ("voc-open", "OPEN of a file named by its VOC (an SD file)"),
                       ("voc-openseq", "OPENSEQ of a record of a VOC-named file")):
        row("D: zzoff may still open %s" % label, got.get(key) in ("OK", "CREATED"), "%s -> %r" % (key, got.get(key)))
    for name in ("zzon", "zzos"):
        got, out = rows_d(name)
        row("D: %s (OS.EXECUTE yes) opens /etc/hostname, a sibling account's file, a link out, /tmp and OPENPATH /etc"
            % name,
            all(got.get(k) in ("OK", "CREATED") for k in ("outside", "sibling", "symlink-out", "tmp-new", "openpath-outside",
                                                          "openpath-tmp")), "%r" % (got,))
    got, out = rows_d("zzsh")
    row("D: zzsh (SH yes, OS.EXECUTE no) is contained like zzoff: SH does not open paths",
        got.get("outside") == refused and got.get("inside") == "OK", "%r" % (got,))
    for junk in ("/tmp/zzgates.nonexistent",):
        if os.path.exists(junk):
            os.remove(junk)


def sec_osrw():
    # --- D4. OSREAD, OSWRITE and OSDELETE (QM4 gaps Q-4, 15 Oct 26) ------------------------------------------------
    # They are ordinary programs made of OPENSEQ and DELETESEQ, so the gate is the account's own.  The evidence is the disk: a file
    # that appears in /tmp, a file in /tmp that is gone or still there, and what an account reads of /etc/hostname.
    say("\n--- D4. OSREAD, OSWRITE and OSDELETE: the same gate as OPENSEQ -------------------------------------------------")
    osq = "\n".join([
        "   crt 'Q begin'",
        "   osread d1 from '/etc/hostname' then crt 'Q read-outside OK ':(len(d1) > 0) else crt 'Q read-outside REFUSED'",
        "   oswrite 'abc' to 'zzqw.txt'",
        "   osread d2 from 'zzqw.txt' then crt 'Q read-inside OK ':d2 else crt 'Q read-inside FAILED'",
        "   oswrite 'xyz' to '/tmp/zzgates.osw'",
        "   crt 'Q write-outside-status ':status()",
        "   osdelete '/tmp/zzgates.osdel'",
        "   osdelete 'zzqw.txt'",
        "   osread d3 from 'zzqw.txt' then crt 'Q inside-gone NO' else crt 'Q inside-gone YES'",
        "   crt 'Q own-account-path ':(account.path(@who) # '')",
        "   crt 'Q other-account-path ':(account.path('zzon') # '')",
        "   crt 'Q vocpath-bp ':(vocpath('bp') # '')",
        "   crt 'Q end'", "end", ""])

    def rows_q(name):
        d = os.path.join(BOX, "user_accounts", name)
        for junk in ("/tmp/zzgates.osw", "/tmp/zzgates.osdel", os.path.join(d, "zzqw.txt")):
            if os.path.exists(junk):
                os.remove(junk)
        with open("/tmp/zzgates.osdel", "w") as f:
            f.write("keep")
        put(os.path.join(d, "bp", "zzosq"), osq)
        out = plain(name, ["BASIC bp zzosq", "RUN bp zzosq"])
        got = {}
        for ln in out:
            m = re.match(r"^Q (\S+) (.*)$", ln)
            if m:
                got[m.group(1)] = m.group(2)
        disk = {"osw": open("/tmp/zzgates.osw").read() if os.path.exists("/tmp/zzgates.osw") else None,
                "osdel": os.path.exists("/tmp/zzgates.osdel")}
        for junk in ("/tmp/zzgates.osw", "/tmp/zzgates.osdel"):
            if os.path.exists(junk):
                os.remove(junk)
        return got, disk, out

    got, disk, out = rows_q("zzoff")
    if "end" not in got and not has(out, "^Q end$"):
        bail("zzoff's OSREAD probe did not run to its end:\n" + "\n".join(out[-6:]))
    row("D4: zzoff (no OS.EXECUTE): OSREAD of /etc/hostname is refused", got.get("read-outside") == "REFUSED", "%r" % (got,))
    row("D4: zzoff: OSWRITE then OSREAD inside its own directory works, and gives what was written",
        got.get("read-inside") == "OK abc", "%r" % (got,))
    row("D4: zzoff: OSWRITE to /tmp writes nothing (no file on the disk) and says so in STATUS(): 3035",
        disk["osw"] is None and got.get("write-outside-status") == "3035", "disk=%r status=%r" % (disk, got.get("write-outside-status")))
    row("D4: zzoff: OSDELETE of a file in /tmp deletes nothing: the file is still there", disk["osdel"] is True, "%r" % (disk,))
    row("D4: zzoff: OSDELETE of its own file works", got.get("inside-gone") == "YES", "%r" % (got,))
    row("D4: zzoff: ACCOUNT.PATH of its own account and VOCPATH of its own bp are told, but ACCOUNT.PATH of the sibling zzon is a null string",
        got.get("own-account-path") == "1" and got.get("vocpath-bp") == "1" and got.get("other-account-path") == "0", "%r" % (got,))
    for name in ("zzon", "zzos"):
        got, disk, out = rows_q(name)
        row("D4: %s (OS.EXECUTE yes): OSREAD of /etc/hostname gives its contents" % name, got.get("read-outside") == "OK 1", "%r" % (got,))
        row("D4: %s: ACCOUNT.PATH of zzon is told (its own account, or another one to an account that has the OS gate), and its own is" % name,
            got.get("other-account-path") == "1" and got.get("own-account-path") == "1" and got.get("vocpath-bp") == "1", "%r" % (got,))
        row("D4: %s: OSWRITE to /tmp writes the file, and OSDELETE of another in /tmp removes it" % name,
            disk["osw"] == "xyz" and disk["osdel"] is False and got.get("write-outside-status") == "0", "disk=%r got=%r" % (disk, got))
    got, disk, out = rows_q("zzsh")
    row("D4: zzsh (SH yes, OS.EXECUTE no) is contained like zzoff: SH does not open paths",
        got.get("read-outside") == "REFUSED" and disk["osw"] is None and disk["osdel"] is True, "%r %r" % (got, disk))
    for junk in (os.path.join(BOX, "user_accounts", "zzoff", "zzqw.txt"),):
        if os.path.exists(junk):
            os.remove(junk)


def sec_d2():
    # --- D2. the other routes to an OS path -----------------------------------------------------------------------
    # 13 Oct 26 (second sitting).  THE FIRST VERSION OF THIS SUITE ASKED ABOUT OPENSEQ AND OPENPATH ONLY, AND AN
    # ACCOUNT WITH BOTH GATES OFF STILL READ /etc, LISTED IT, COPIED FILES OUT OF AND INTO OTHER DIRECTORIES, DELETED
    # A FILE OUTSIDE ITS OWN AND PRINTED INTO ONE: DIR() and SELECT.DIR, !OSCOPY / !IOSCOPY / the OSCOPY verb,
    # DELETESEQ of a bare pathname, and SETPTR ... AS PATHNAME / the SETPU statement.  Each was measured on a build of
    # the first S.63 commit (disk evidence, below), then closed; the rows are the evidence it stays closed.
    # EVIDENCE IS THE DISK, read by this suite: a file that appears, a file that is gone, a file that is still there.
    say("\n--- D2. the other routes to an OS path: DIR, SELECT.DIR, OSCOPY, DELETESEQ, SETPTR / SETPU print files -----------")
    outside = os.path.join(BOX, "zzoutside")          # made here, outside every account; the suite removes it again
    shutil.rmtree(outside, ignore_errors=True)
    os.makedirs(os.path.join(outside, "subdir"))
    put(os.path.join(outside, "secret.txt"), "SECRET-OUTSIDE-12345\n")
    put(os.path.join(outside, "subdir", "x.txt"), "x\n")
    # The fixtures are in their original state here (section I, which fills every blank gate field with yes, comes last).
    for name in ("zzoff", "zzsh", "zzon", "zzos"):
        d = os.path.join(BOX, "user_accounts", name)
        osx = FIXTURES[name][1].lower() == "yes"
        victim = os.path.join(outside, "victim-%s.txt" % name)
        dropped = os.path.join(outside, "dropped-%s.txt" % name)
        printed = os.path.join(outside, "printed-%s.txt" % name)
        printed_tcl = os.path.join(outside, "printedtcl-%s.txt" % name)
        for junk in (victim, dropped, printed, printed_tcl, os.path.join(d, "got1.txt"), os.path.join(d, "gotdir"),
                     os.path.join(d, "copy-in-account.txt"), os.path.join(d, "mine-to-delete.txt"),
                     os.path.join(d, "tcl-got.txt"), os.path.join(d, "tcl-own.txt")):
            if os.path.isdir(junk):
                shutil.rmtree(junk)
            elif os.path.exists(junk):
                os.remove(junk)
        put(victim, "to be deleted\n")
        put(os.path.join(d, "mine-to-delete.txt"), "an ordinary file of the account\n")
        put(os.path.join(d, "bp", "zzroute"), "\n".join([
            "   crt 'T begin'",
            "   s1 = 99",
            "   call !oscopy('%s/secret.txt', 'got1.txt', 1, s1)" % outside,
            "   crt 'T oscopy-read ':s1",
            "   s2 = 99",
            "   call !oscopy('inside.txt', '%s', 1, s2)" % dropped,
            "   crt 'T oscopy-write ':s2",
            "   s3 = 99",
            "   call !ioscopy('%s/subdir', 'gotdir', s3)" % outside,
            "   crt 'T ioscopy ':s3",
            "   s4 = 99",
            "   call !oscopy('inside.txt', 'copy-in-account.txt', 1, s4)",
            "   crt 'T oscopy-inside ':s4",
            "   x = dir('%s')" % outside,
            "   crt 'T dir-outside ':dcount(x, @fm)",
            "   y = dir('.')",
            "   crt 'T dir-own ':(dcount(y, @fm) > 0)",
            "   deleteseq '%s' then" % victim,
            "      crt 'T deleteseq-outside DONE'",
            "   end else",
            "      crt 'T deleteseq-outside ELSE ':status()",
            "   end",
            "   deleteseq 'mine-to-delete.txt' then",
            "      crt 'T deleteseq-own DONE'",
            "   end else",
            "      crt 'T deleteseq-own ELSE ':status()",
            "   end",
            "   crt 'T end'", "end", ""]))
        put(os.path.join(d, "bp", "zzprint"), "\n".join([
            "   crt 'T print-begin'",
            "   setpu 1, 1, 3",
            "   setpu 11, 1, '%s'" % printed,
            "   print on 1 'T printed-line-from-setpu'",
            "   printer close on 1",
            "   crt 'T print-end'", "end", ""]))
        # The "$hold name" marker is the ordinary way to name a hold file, and a SETPU program can write it itself.
        # The kernel turns it into $hold/name with no check that name stays below $hold, so "..", three times from
        # the account's own $hold directory, lands in the outside directory.  $hold must exist for the unguarded build
        # to be able to make the file at all, so this fixture makes it (a real account has one from CREATE.ACCOUNT).
        os.makedirs(os.path.join(d, "$hold"), exist_ok=True)
        holdfile = os.path.join(outside, "hold-%s.txt" % name)
        if os.path.exists(holdfile):
            os.remove(holdfile)
        put(os.path.join(d, "bp", "zzhold"), "\n".join([
            "   crt 'T hold-begin'",
            "   setpu 1, 1, 3",
            "   setpu 11, 1, '$hold ../../../zzoutside/hold-%s.txt'" % name,
            "   print on 1 'T printed-via-hold-marker'",
            "   printer close on 1",
            "   crt 'T hold-end'", "end", ""]))
        out = plain(name, ["BASIC bp zzroute zzprint zzhold", "RUN bp zzroute"])
        if not has(out, r"^Compiled 3 program\(s\) with no errors"):
            row("D2: %s's probe programs compiled" % name, False, "output=%r" % (out[-4:],))
            continue
        if not has(out, r"^T end$"):
            row("D2: %s's route probe ran to its end" % name, False, "output=%r" % (out[-5:],))
            continue
        secret_in = os.path.join(d, "got1.txt")
        if osx:
            row("D2: %s (OS.EXECUTE yes) !OSCOPY reads a file outside the account: status 0, and the content is here" % name,
                has(out, r"^T oscopy-read 0$") and os.path.exists(secret_in)
                and "SECRET-OUTSIDE-12345" in open(secret_in).read(), "output=%r" % (out[:6],))
            row("D2: %s !OSCOPY writes a file outside the account, and !IOSCOPY copies a directory in" % name,
                has(out, r"^T oscopy-write 0$") and os.path.exists(dropped) and has(out, r"^T ioscopy 0$")
                and os.path.isdir(os.path.join(d, "gotdir")), "output=%r" % (out[:6],))
            row("D2: %s DIR() lists the directory outside the account (secret.txt and subdir at least)" % name,
                any(re.match(r"^T dir-outside (\d+)$", ln) and int(ln.split()[-1]) >= 2 for ln in out), "output=%r" % (out,))
            row("D2: %s DELETESEQ removes a file outside the account: ... DONE, and it is gone" % name,
                has(out, r"^T deleteseq-outside DONE$") and not os.path.exists(victim), "exists=%s" % os.path.exists(victim))
        else:
            row("D2: %s (OS.EXECUTE no) !OSCOPY of a file outside is refused, status -4: nothing was copied in" % name,
                has(out, r"^T oscopy-read -4$") and not os.path.exists(secret_in), "output=%r" % (out[:6],))
            row("D2: %s !OSCOPY into a place outside is refused (-4): no file was made there" % name,
                has(out, r"^T oscopy-write -4$") and not os.path.exists(dropped), "exists=%s" % os.path.exists(dropped))
            row("D2: %s !IOSCOPY of a directory outside is refused (-4): nothing was copied in" % name,
                has(out, r"^T ioscopy -4$") and not os.path.exists(os.path.join(d, "gotdir")), "output=%r" % (out[:6],))
            row("D2: %s DIR() of a directory outside gives nothing (0 entries)" % name,
                has(out, r"^T dir-outside 0$"), "output=%r" % (out,))
            row("D2: %s DELETESEQ of a file outside is refused (ELSE 3035) and the file is still there" % name,
                has(out, r"^T deleteseq-outside ELSE 3035$") and os.path.exists(victim),
                "output=%r exists=%s" % (out[-4:], os.path.exists(victim)))
        row("D2: %s may still copy inside its own directory, list it and delete its own file (controls)" % name,
            has(out, r"^T oscopy-inside 0$") and os.path.exists(os.path.join(d, "copy-in-account.txt"))
            and has(out, r"^T dir-own 1$") and has(out, r"^T deleteseq-own DONE$")
            and not os.path.exists(os.path.join(d, "mine-to-delete.txt")), "output=%r" % (out,))

        # the verbs, and the print unit
        out = plain(name, ["OSCOPY %s/secret.txt tcl-got.txt" % outside, "SELECT.DIR %s" % outside,
                           "OSCOPY inside.txt tcl-own.txt", "SELECT.DIR sub",
                           "SETPTR 1,80,60,0,0,3,AS PATHNAME %s,BRIEF" % printed_tcl])
        gotf = os.path.join(d, "tcl-got.txt")
        if osx:
            row("D2: %s the OSCOPY verb copies a file in from outside, and SELECT.DIR lists outside" % name,
                has(out, r"copied to tcl-got\.txt$") and os.path.exists(gotf) and has(out, r"^\d+ record\(s\) selected")
                and not has(out, "has no OS access"), "output=%r" % (out,))
            row("D2: %s SETPTR ... AS PATHNAME outside the account is accepted" % name,
                not has(out, "has no OS access") and not has(out, "Unexpected token"), "output=%r" % (out[-3:],))
        else:
            row("D2: %s the OSCOPY verb is refused in 11180's words, and nothing came in" % name,
                has(out, re.escape("%s has no OS access, so outside its own account it can reach by pathname only a directory" % name))
                and not os.path.exists(gotf) and not has(out, r"copied to tcl-got"), "output=%r" % (out,))
            refusals = sum(1 for ln in out if "has no OS access" in ln)
            selected = [ln for ln in out if re.match(r"^\d+ record\(s\) selected", ln)]
            row("D2: %s SELECT.DIR of a directory outside is refused: three refusals in all (OSCOPY, SELECT.DIR, SETPTR), "
                "and the one SELECT.DIR that answered is its own empty sub (0 records)" % name,
                refusals == 3 and selected == ["0 record(s) selected to select list 0"], "output=%r" % (out,))
            row("D2: %s SETPTR ... AS PATHNAME outside the account is refused (11180) and no file was made" % name,
                refusals == 3 and not os.path.exists(printed_tcl), "output=%r" % (out[-3:],))
        row("D2: %s the OSCOPY verb still copies inside the account, and SELECT.DIR of its own sub works" % name,
            has(out, r"inside\.txt copied to tcl-own\.txt$") and os.path.exists(os.path.join(d, "tcl-own.txt")),
            "output=%r" % (out,))

        out = plain(name, ["RUN bp zzprint"])
        if osx:
            row("D2: %s the SETPU statement prints into a file outside the account (the file is there, with the line)" % name,
                os.path.exists(printed) and "T printed-line-from-setpu" in open(printed).read() and has(out, r"^T print-end$"),
                "output=%r exists=%s" % (out, os.path.exists(printed)))
        else:
            row("D2: %s the SETPU statement cannot print into a file outside the account: refused at print time, no file, "
                "the program stopped, and the refusal names the account (20 Oct 26: the C caller printed '%%1' unsubstituted)" % name,
                has(out, re.escape("%s has no OS access" % name)) and not os.path.exists(printed) and not has(out, r"^T print-end$"),
                "output=%r exists=%s" % (out, os.path.exists(printed)))
        out = plain(name, ["RUN bp zzhold"])
        if osx:
            row("D2: %s a '$hold ../../..' print name reaches outside the account (it may: it holds OS.EXECUTE)" % name,
                os.path.exists(holdfile) and has(out, r"^T hold-end$"), "output=%r exists=%s" % (out, os.path.exists(holdfile)))
        else:
            row("D2: %s a '$hold ../../..' print name does NOT climb out of the account: refused, no file, the program stopped, "
                "and the refusal names the account" % name,
                has(out, re.escape("%s has no OS access" % name)) and not os.path.exists(holdfile) and not has(out, r"^T hold-end$"),
                "output=%r exists=%s" % (out, os.path.exists(holdfile)))
    shutil.rmtree(outside, ignore_errors=True)


def sec_opentemp():
    # --- D4. OPENTEMP (14 Oct 26, openQM 431 and 440; owner: "security first") -----------------------------------------
    # OPENTEMP makes a dynamic file and deletes it when the file variable is closed.  A pathname it is given, and the file it
    # makes itself in the temp directory (SYSTEM(38), outside every account), are both OS paths and both ask the account's
    # OS-access question: an account with OS.EXECUTE no may use OPENTEMP only on a name inside its own directory.  Evidence is
    # the disk: no file made outside (or in the temp directory) for an account without the gate, none left behind for one
    # with it, and an existing file or directory is never taken (it would be deleted at close).
    say("\n--- D4. OPENTEMP: the temp directory and a named path ask the OS-access gate; the file goes at close ---------")
    outside4 = os.path.join(BOX, "zzoutside4")
    shutil.rmtree(outside4, ignore_errors=True)
    os.makedirs(outside4)
    for name in ("zzoff", "zzsh", "zzon", "zzos"):
        d = os.path.join(BOX, "user_accounts", name)
        osx = FIXTURES[name][1].lower() == "yes"
        put(os.path.join(d, "bp", "zztmp"), "\n".join([
            "   crt 'T begin'",
            "   td = system(38)",
            "   crt 'T tempdir ':td",
            "   opentemp to f1 then",
            "      crt 'T null OPENED'",
            "      write 'hello' on f1, 'k1'",
            "      read r1 from f1, 'k1' then crt 'T null-read ':r1 else crt 'T null-read NONE'",
            "      close f1",
            "      crt 'T null-closed'",
            "   end else",
            "      crt 'T null REFUSED ':status()",
            "   end",
            "   opentemp 'zztmpin' to f2 then",
            "      crt 'T inside OPENED'",
            "      close f2",
            "   end else",
            "      crt 'T inside REFUSED ':status()",
            "   end",
            "   opentemp '%s/zztmpout' to f3 then" % outside4,
            "      crt 'T outside OPENED'",
            "      close f3",
            "   end else",
            "      crt 'T outside REFUSED ':status()",
            "   end",
            "   opentemp 'bp' to f4 then",
            "      crt 'T existing OPENED'",
            "      close f4",
            "   end else",
            "      crt 'T existing REFUSED ':status()",
            "   end",
            "   opentemp 'zztmpnt' non.transactional to f5 then",
            "      crt 'T options OPENED'",
            "      close f5",
            "   end else",
            "      crt 'T options REFUSED ':status()",
            "   end",
            "   crt 'T end'", "end", ""]))
        out = plain(name, ["BASIC bp zztmp", "RUN bp zztmp"])
        if not has(out, r"^Compiled 1 program\(s\) with no errors"):
            row("D4: %s's OPENTEMP probe compiled" % name, False, "output=%r" % (out[-4:],))
            continue
        tdir = None
        for ln in out:
            m = re.match(r"^T tempdir (.+)$", ln)
            if m:
                tdir = m.group(1)
        before = set(os.listdir(tdir)) if tdir and os.path.isdir(tdir) else None
        out = plain(name, ["RUN bp zztmp"])
        after = set(os.listdir(tdir)) if tdir and os.path.isdir(tdir) else None
        if not has(out, r"^T end$") or before is None or after is None:
            row("D4: %s's OPENTEMP probe ran to its end and the temp directory %r could be listed" % (name, tdir), False,
                "output=%r" % (out[-6:],))
            continue
        leftover = sorted(n for n in after - before if n.startswith("sdtmp"))
        row("D4: %s OPENTEMP leaves nothing behind: no sdtmp file in %s, none of zztmpin / zztmpout / zztmpnt on disk, and the "
            "directory 'bp' it was pointed at is still there" % (name, tdir),
            not leftover and not os.path.exists(os.path.join(d, "zztmpin")) and not os.path.exists(os.path.join(outside4, "zztmpout"))
            and not os.path.exists(os.path.join(d, "zztmpnt")) and os.path.isdir(os.path.join(d, "bp")),
            "leftover=%r" % leftover)
        row("D4: %s OPENTEMP of an existing name is refused, in every account (it would be deleted at close)" % name,
            has(out, r"^T existing REFUSED ") and not has(out, r"^T existing OPENED$"), "output=%r" % (out,))
        row("D4: %s OPENTEMP of a name inside its own directory works, and takes NON.TRANSACTIONAL" % name,
            has(out, r"^T inside OPENED$") and has(out, r"^T options OPENED$"), "output=%r" % (out,))
        if osx:
            row("D4: %s (OS.EXECUTE yes) OPENTEMP in the temp directory works: a record written and read back, then closed" % name,
                has(out, r"^T null OPENED$") and has(out, r"^T null-read hello$") and has(out, r"^T null-closed$"), "output=%r" % (out,))
            row("D4: %s (OS.EXECUTE yes) OPENTEMP of a path outside the account works" % name, has(out, r"^T outside OPENED$"),
                "output=%r" % (out,))
        else:
            row("D4: %s (OS.EXECUTE no) OPENTEMP in the temp directory is REFUSED (ELSE 3035), nothing made there" % name,
                has(out, r"^T null REFUSED 3035$") and not leftover, "output=%r leftover=%r" % (out, leftover))
            row("D4: %s (OS.EXECUTE no) OPENTEMP of a path outside the account is REFUSED (ELSE 3035)" % name,
                has(out, r"^T outside REFUSED 3035$"), "output=%r" % (out,))
    shutil.rmtree(outside4, ignore_errors=True)


def sec_d5():
    # --- D5. SKT$INFO.TRACE (15 Oct 26, openQM 162) -------------------------------------------------------------------------
    # SET.SOCKET.MODE(skt, SKT$INFO.TRACE, path) makes a log of the data sent and received, in a file the program names, so it is an
    # OS path like OPENSEQ's: an account with OS.EXECUTE no may trace only into its own directory.  Evidence is the disk: the log
    # outside the account exists, with the data in it, only for an account with the gate; the log inside exists for all of them;
    # a null path ends the trace (what is sent after it is not in the log); a link at the path is not followed.  The server is a
    # thread of this process that echoes what it receives.
    say("\n--- D5. SKT$INFO.TRACE: a log of a socket's traffic is an OS path, and the gate decides where it may go --------")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv_port = srv.getsockname()[1]
    srv_stop = threading.Event()

    def echo_one(conn):
        conn.settimeout(10)
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def echo_server():
        srv.settimeout(0.5)
        while not srv_stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=echo_one, args=(conn,), daemon=True).start()

    srv_thread = threading.Thread(target=echo_server, daemon=True)
    srv_thread.start()
    outside5 = os.path.join(BOX, "zzoutside5")
    shutil.rmtree(outside5, ignore_errors=True)
    os.makedirs(outside5)
    for name in ("zzoff", "zzsh", "zzon", "zzos"):
        d = os.path.join(BOX, "user_accounts", name)
        osx = FIXTURES[name][1].lower() == "yes"
        out_log = os.path.join(outside5, "skt-%s.log" % name)
        own_log = os.path.join(d, "skt-own.log")
        link_log = os.path.join(d, "skt-link.log")
        link_target = os.path.join(outside5, "link-target-%s.txt" % name)
        for junk in (out_log, own_log, link_log, link_target):
            if os.path.lexists(junk):
                os.remove(junk)
        put(link_target, "NOT A LOG\n")
        os.symlink(link_target, link_log)
        put(os.path.join(d, "bp", "zzskt"), "\n".join([
            "$include keys.h",
            "   sk1 = open.socket('127.0.0.1', %d, 0, 5)" % srv_port,
            "   if status() # 0 then crt 'T open-failed ':status() ; stop",
            "   ok1 = set.socket.mode(sk1, SKT$INFO.TRACE, '%s')" % out_log,
            "   crt 'T trace-outside ':ok1",
            "   n = write.socket(sk1, 'hello':char(1), 0, 0)",
            "   r = read.socket(sk1, 100, SKT$BLOCKING, 5)",
            "   close.socket sk1",
            "   sk2 = open.socket('127.0.0.1', %d, 0, 5)" % srv_port,
            "   ok2 = set.socket.mode(sk2, SKT$INFO.TRACE, 'skt-own.log')",
            "   crt 'T trace-inside ':ok2",
            "   n = write.socket(sk2, 'A':char(1):'B', 0, 0)",
            "   r = read.socket(sk2, 100, SKT$BLOCKING, 5)",
            "   ok3 = set.socket.mode(sk2, SKT$INFO.TRACE, '')",
            "   crt 'T trace-off ':ok3",
            "   n = write.socket(sk2, 'afteroff', 0, 0)",
            "   r = read.socket(sk2, 100, SKT$BLOCKING, 5)",
            "   close.socket sk2",
            "   sk3 = open.socket('127.0.0.1', %d, 0, 5)" % srv_port,
            "   ok4 = set.socket.mode(sk3, SKT$INFO.TRACE, 'skt-link.log')",
            "   crt 'T trace-link ':ok4",
            "   n = write.socket(sk3, 'viaLink', 0, 0)",
            "   r = read.socket(sk3, 100, SKT$BLOCKING, 5)",
            "   close.socket sk3",
            "   crt 'T end'", "end", ""]))
        out = plain(name, ["BASIC bp zzskt", "RUN bp zzskt"])
        if not has(out, r"^Compiled 1 program\(s\) with no errors"):
            row("D5: %s's trace probe compiled" % name, False, "output=%r" % (out[-4:],))
            continue
        if not has(out, r"^T end$"):
            row("D5: %s's trace probe ran to its end" % name, False, "output=%r" % (out[-6:],))
            continue
        own_text = open(own_log, errors="replace").read() if os.path.exists(own_log) else None
        row("D5: %s a trace into its own directory works for every account: the log has SEND 3 bytes and RECV 3 bytes, "
            "and the bytes 41 01 42 in hexadecimal and A.B as characters" % name,
            has(out, r"^T trace-inside 1$") and own_text is not None and "SEND 3 bytes" in own_text and "RECV 3 bytes" in own_text
            and "41 01 42" in own_text and "A.B" in own_text, "output=%r log=%r" % (out, own_text))
        row("D5: %s a null path ends the trace: what was sent after it ('afteroff') is not in the log" % name,
            has(out, r"^T trace-off 1$") and own_text is not None and "afteroff" not in own_text and "SEND 8 bytes" not in own_text,
            "log=%r" % own_text)
        row("D5: %s the log is made owner-only (mode 0600)" % name,
            os.path.exists(own_log) and (os.stat(own_log).st_mode & 0o777) == 0o600,
            "mode=%s" % (oct(os.stat(own_log).st_mode & 0o777) if os.path.exists(own_log) else None))
        row("D5: %s a link at the log path is not followed: SET.SOCKET.MODE gives 0 and the file it pointed at is untouched" % name,
            has(out, r"^T trace-link 0$") and open(link_target).read() == "NOT A LOG\n", "target=%r output=%r" % (open(link_target).read(), out))
        if osx:
            out_text = open(out_log, errors="replace").read() if os.path.exists(out_log) else None
            row("D5: %s (OS.EXECUTE yes) a trace into a place outside the account works: the log is there, with SEND 6 bytes, "
                "RECV 6 bytes and the bytes 68 65 6c 6c 6f 01" % name,
                has(out, r"^T trace-outside 1$") and out_text is not None and "SEND 6 bytes" in out_text
                and "RECV 6 bytes" in out_text and "68 65 6c 6c 6f 01" in out_text, "output=%r log=%r" % (out, out_text))
        else:
            row("D5: %s (OS.EXECUTE no) a trace into a place outside the account is REFUSED: SET.SOCKET.MODE gives 0 and no log "
                "was made there" % name,
                has(out, r"^T trace-outside 0$") and not os.path.exists(out_log), "output=%r exists=%s" % (out, os.path.exists(out_log)))
    srv_stop.set()
    srv.close()
    shutil.rmtree(outside5, ignore_errors=True)


def sec_d3():
    # --- D3. a VOC pointer is a way to name a file ------------------------------------------------------------------
    # 13 Oct 26 (second sitting; owner: "try to make tighter ... q pointers should only be allowed into an account the
    # user can logto in any case").  The first S.63 asked about a path a program NAMED, and a file named THROUGH THE VOC was
    # an SD file and not asked, so an account could write an F-pointer into its own VOC - or make one with CREATE.FILE ...
    # PATHNAME - at any directory its Linux user could read.  _VOC_REF now asks, for everybody but SDSYS: an F-pointer must
    # end inside the account, or inside the account a Q-pointer was followed into, or be the stock pointer of the same id in
    # NEWVOC, or the account holds os-on; a Q-pointer into a registered account is followed only if the user could LOGTO it
    # (a member of its group, not suspended), WHETHER OR NOT the account holds os-on; a path is the OS gate's question.
    say("\n--- D3. VOC pointers: an F-pointer outside the account, and a Q-pointer into an account the user could not LOGTO ---")
    my_gids = set(os.getgroups()) | {os.getgid()}
    foreign = None
    for g in grp.getgrall():
        if g.gr_gid not in my_gids and USER not in g.gr_mem:
            foreign = g.gr_name
            break
    if foreign is None:
        bail("no group exists that the sandbox user is not in, so a Q-pointer into an account it could not LOGTO cannot be staged")
    out3 = os.path.join(BOX, "zzoutside3")
    shutil.rmtree(out3, ignore_errors=True)
    os.makedirs(out3)
    put(os.path.join(out3, "secret.txt"), "SECRET-OUTSIDE-12345\n")
    for name in ("zznolog", "zzsusp"):
        build_account(name)
    rec = (reg_read("zznolog") + [""] * 8)[:8]
    rec[2] = foreign
    reg_write("zznolog", rec)
    rec = (reg_read("zzsusp") + [""] * 8)[:8]
    rec[4] = "SUSPENDED"
    reg_write("zzsusp", rec)
    for name in ("zzon", "zznolog", "zzsusp"):
        put(os.path.join(BOX, "user_accounts", name, "bp", "qprobe"), "hello-from-%s\n" % name)
        # 3 Nov 26: bp gets a dictionary part (field 3 of its VOC entry, written below) so that OPEN 'DICT', 'account:bp' can be judged
        os.makedirs(os.path.join(BOX, "user_accounts", name, "bp.dic"), exist_ok=True)
        put(os.path.join(BOX, "user_accounts", name, "bp.dic", "dprobe"), "dict-of-%s\n" % name)
    put(os.path.join(SYS, "bp", "zzdic3"), "\n".join([
        "$internal",
        "   accts = 'zzon':@fm:'zznolog':@fm:'zzsusp'",
        "   for i = 1 to dcount(accts, @fm)",
        "      openpath '%s/user_accounts/':accts<i>:'/voc' to v else crt 'DIC3 no voc ':accts<i> ; stop" % BOX,
        "      write 'F':@fm:'bp':@fm:'bp.dic' to v, 'bp'",
        "      close v",
        "   next i",
        "   crt 'DIC3 done'",
        "end", ""]))
    out = adm(["BASIC bp zzdic3", "RUN bp zzdic3"], internal=True)
    if not has(out, r"^DIC3 done$"):
        bail("the D3 dictionary fixture was not written:\n" + "\n".join(out[-6:]))
    put(os.path.join(SYS, "bp", "zzvoc3"), "\n".join([
        "$internal",
        "   accts = 'zzoff':@fm:'zzsh':@fm:'zzon':@fm:'zzos'",
        "   for i = 1 to dcount(accts, @fm)",
        "      a = accts<i>",
        "      openpath '%s/user_accounts/':a:'/voc' to v else" % BOX,
        "         crt 'VOC3 cannot open the VOC of ':a",
        "         stop",
        "      end",
        "      write 'F':@fm:'%s' to v, 'outptr'" % out3,
        "      write 'Q':@fm:'zzon':@fm:'bp' to v, 'qok'",
        "      write 'Q':@fm:'zznolog':@fm:'bp' to v, 'qnolog'",
        "      write 'Q':@fm:'zzsusp':@fm:'bp' to v, 'qsusp'",
        "      write 'Q':@fm:'/etc':@fm:'voc' to v, 'qraw'",
        "      close v",
        "   next i",
        "   crt 'VOC3 done'",
        "end", ""]))
    out = adm(["BASIC bp zzvoc3", "RUN bp zzvoc3"], internal=True)
    if not has(out, r"^VOC3 done$"):
        bail("the D3 fixture VOC records were not written:\n" + "\n".join(out[-6:]))
    vp_prog = "\n".join([
        "   crt 'V begin'",
        "   names = 'outptr':@fm:'qok':@fm:'qnolog':@fm:'qsusp':@fm:'qraw':@fm:'newptr':@fm:'sd.accounts':@fm:'syscom'"
        ":@fm:'$map':@fm:'bp':@fm:'zzon:bp':@fm:'zznolog:bp':@fm:'zzsusp:bp'",
        "   for i = 1 to dcount(names, @fm)",
        "      nm = names<i>",
        "      open nm to f then",
        "         crt 'V ':nm:' OPENED'",
        "         close f",
        "      end else",
        "         crt 'V ':nm:' REFUSED ':status()",
        "      end",
        "   next i",
        "   open 'outptr' to g1 then",
        "      read r1 from g1, 'secret.txt' then",
        "         crt 'V outptr-read ':r1<1>",
        "      end else",
        "         crt 'V outptr-read NONE'",
        "      end",
        "      close g1",
        "   end",
        "   open 'qok' to g2 then",
        "      read r2 from g2, 'qprobe' then",
        "         crt 'V qok-read ':r2<1>",
        "      end else",
        "         crt 'V qok-read NONE'",
        "      end",
        "      close g2",
        "   end",
        "   open 'zzon:bp' to g3 then",
        "      read r3 from g3, 'qprobe' then",
        "         crt 'V af-read ':r3<1>",
        "      end else",
        "         crt 'V af-read NONE'",
        "      end",
        "      close g3",
        "   end",
        "   dn = 'qdict':@fm:'afdict':@fm:'afdictno':@fm:'afdictsu'",
        "   dt = 'qok':@fm:'zzon:bp':@fm:'zznolog:bp':@fm:'zzsusp:bp'",
        "   for i = 1 to 4",
        "      open 'dict', dt<i> to g4 then",
        "         read r4 from g4, 'dprobe' then crt 'V ':dn<i>:'-read ':r4<1> else crt 'V ':dn<i>:'-read NONE'",
        "         crt 'V ':dn<i>:' OPENED'",
        "         close g4",
        "      end else",
        "         crt 'V ':dn<i>:' REFUSED ':status()",
        "      end",
        "   next i",
        "   crt 'V end'", "end", ""])

    def vp_states(lines):
        got = {}
        for ln in lines:
            m = re.match(r"^V (\S+) (OPENED|REFUSED \d+)$", ln)
            if m:
                got[m.group(1)] = m.group(2)
            m = re.match(r"^V (outptr-read|qok-read|af-read|qdict-read|afdict-read) (.*)$", ln)
            if m:
                got[m.group(1)] = m.group(2)
        return got

    stock = ("syscom", "$map", "bp")
    refused = "REFUSED 3035"
    states = {}
    for name in ("zzoff", "zzsh", "zzon", "zzos"):
        d = os.path.join(BOX, "user_accounts", name)
        osx = FIXTURES[name][1].lower() == "yes"
        put(os.path.join(d, "bp", "zzvp"), vp_prog)
        # CREATE.FILE makes the dictionary part beside the data directory, so each account gets a directory of its own
        # (a second CREATE.FILE at the same path says the file exists: 3007)
        np_dir = os.path.join(BOX, "zznp-%s" % name)
        os.makedirs(np_dir, exist_ok=True)
        put(os.path.join(np_dir, "secret.txt"), "SECRET-OUTSIDE-12345\n")
        out = plain(name, ["CREATE.FILE newptr DIRECTORY PATHNAME %s" % np_dir, "BASIC bp zzvp", "RUN bp zzvp"])
        if not has(out, r"^V end$"):
            row("D3: %s's pointer probe ran to its end" % name, False, "output=%r" % (out[-6:],))
            continue
        got = vp_states(out)
        states[name] = got
        row("D3: %s (os %s) STOCK pointers still open: syscom, $map and its own bp" % (name, FIXTURES[name][1]),
            all(got.get(k) == "OPENED" for k in stock), "%r" % ({k: got.get(k) for k in stock},))
        row("D3: %s may follow a Q-pointer into an account it could LOGTO (zzon, same group): opened, and it reads zzon's record"
            % name, got.get("qok") == "OPENED" and got.get("qok-read") == "hello-from-zzon", "qok=%r read=%r" % (got.get("qok"), got.get("qok-read")))
        row("D3: %s is refused a Q-pointer into an account whose group it is not in (3035) - whether or not it holds os-on" % name,
            got.get("qnolog") == refused, "qnolog=%r" % (got.get("qnolog"),))
        row("D3: %s is refused a Q-pointer into a SUSPENDED account (3035), as LOGTO would" % name,
            got.get("qsusp") == refused, "qsusp=%r" % (got.get("qsusp"),))
        # 3 Nov 26: the Account:File form (back, always on) is a Q-pointer the program names: the same three answers, with no VOC entry at all
        row("D3: %s opens zzon:bp (Account:File, an account it could LOGTO) and reads zzon's record, as the Q-pointer does" % name,
            got.get("zzon:bp") == "OPENED" and got.get("af-read") == "hello-from-zzon", "zzon:bp=%r read=%r" % (got.get("zzon:bp"), got.get("af-read")))
        row("D3: %s is refused zznolog:bp and zzsusp:bp (Account:File into an account it could not LOGTO, and a suspended one): 3035, as the Q-pointers are" % name,
            got.get("zznolog:bp") == refused and got.get("zzsusp:bp") == refused, "zznolog:bp=%r zzsusp:bp=%r" % (got.get("zznolog:bp"), got.get("zzsusp:bp")))
        # 3 Nov 26: OPEN 'DICT', 'account:file' (openQM's way to name the dictionary part) - the control is the same OPEN through the Q-pointer qok
        row("D3: %s OPEN 'DICT', 'zzon:bp' opens zzon's dictionary of bp and reads its record, as OPEN 'DICT', 'qok' does" % name,
            got.get("afdict") == "OPENED" and got.get("afdict-read") == "dict-of-zzon" and got.get("qdict") == "OPENED" and got.get("qdict-read") == "dict-of-zzon",
            "afdict=%r read=%r  qdict=%r read=%r" % (got.get("afdict"), got.get("afdict-read"), got.get("qdict"), got.get("qdict-read")))
        row("D3: %s OPEN 'DICT' of zznolog:bp and zzsusp:bp is refused (3035), as the data part is" % name,
            got.get("afdictno") == refused and got.get("afdictsu") == refused, "afdictno=%r afdictsu=%r" % (got.get("afdictno"), got.get("afdictsu")))
        if osx:
            row("D3: %s (os-on) opens an F-pointer to a directory outside the account, reads its record, and opens the pointer "
                "CREATE.FILE ... PATHNAME made" % name,
                got.get("outptr") == "OPENED" and got.get("outptr-read") == "SECRET-OUTSIDE-12345" and got.get("newptr") == "OPENED",
                "outptr=%r read=%r newptr=%r" % (got.get("outptr"), got.get("outptr-read"), got.get("newptr")))
            row("D3: %s (os-on) is NOT stopped by the gate on a Q-pointer that names a path (it fails, if at all, for another reason)"
                % name, got.get("qraw") != refused, "qraw=%r" % (got.get("qraw"),))
        else:
            row("D3: %s (os-off) is refused an F-pointer to a directory outside the account (3035), and reads nothing"
                % name, got.get("outptr") == refused and "outptr-read" not in got, "outptr=%r read=%r" % (got.get("outptr"), got.get("outptr-read")))
            row("D3: %s (os-off) is refused the pointer CREATE.FILE ... PATHNAME made at a directory outside (3035)" % name,
                got.get("newptr") == refused, "newptr=%r" % (got.get("newptr"),))
            row("D3: %s (os-off) is refused a Q-pointer that names a path outside the account (3035)" % name,
                got.get("qraw") == refused, "qraw=%r" % (got.get("qraw"),))
    # the stock Q-pointer into SDSYS is judged against the administrator's own result, so a sandbox whose SDSYS has no
    # `accounts` entry does not turn this into a row about something else
    adm_got = vp_states(sd(os.path.join(BOX, "user_accounts", "zzoff"), ["BASIC bp zzvp", "RUN bp zzvp"], admin=True, account="zzoff"))
    row("D3: the administrator opens every pointer: the one into an account nobody could LOGTO, the suspended one, the outside directory",
        adm_got.get("qnolog") == "OPENED" and adm_got.get("qsusp") == "OPENED" and adm_got.get("outptr") == "OPENED",
        "%r" % ({k: adm_got.get(k) for k in ("qnolog", "qsusp", "outptr")},))
    row("D3: the administrator opens the Account:File names too (zznolog:bp, zzsusp:bp): the form is refused only where a Q-pointer is",
        adm_got.get("zznolog:bp") == "OPENED" and adm_got.get("zzsusp:bp") == "OPENED" and adm_got.get("afdictno") == "OPENED",
        "%r" % ({k: adm_got.get(k) for k in ("zznolog:bp", "zzsusp:bp", "afdictno")},))
    # 17 Nov 26 (S.62, P-4645): the administrator's LOGTO into a SUSPENDED account is refused like anyone's (owner: "REFUSE, as Windows
    # and sd -a do"); only the install's internal mode is exempt.  The Q-pointer rows above are _voc_ref's and are unchanged.  WHO prints
    # "<user number> <account>": the last such line is the account the session stands in.  NOT RUN when written.
    def who_acct(lines):
        w = [m.group(1) for m in (re.match(r"^\d+ (\S+)", ln) for ln in lines) if m]
        return w[-1] if w else None
    adm_su = sd(os.path.join(BOX, "user_accounts", "zzoff"), ["LOGTO zzsusp", "WHO"], admin=True, account="zzoff")
    row("D3: the administrator's LOGTO zzsusp is REFUSED: 'Account zzsusp is suspended' (10107), and WHO still names zzoff",
        has(adm_su, r"Account zzsusp is suspended") and who_acct(adm_su) == "zzoff", "who=%r %r" % (who_acct(adm_su), adm_su[-4:]))
    adm_ok = sd(os.path.join(BOX, "user_accounts", "zzoff"), ["LOGTO zzon", "WHO"], admin=True, account="zzoff")
    row("D3: CONTROL - the administrator's LOGTO zzon (in service) enters it: WHO names zzon, nothing is refused",
        who_acct(adm_ok) == "zzon" and not has(adm_ok, r"is suspended|User not allowed"), "who=%r %r" % (who_acct(adm_ok), adm_ok[-4:]))
    for name, got in states.items():
        row("D3: %s opens sd.accounts (the stock Q-pointer into SDSYS, an account it could not LOGTO) exactly as the administrator does: %s"
            % (name, adm_got.get("sd.accounts")), got.get("sd.accounts") == adm_got.get("sd.accounts") and adm_got.get("sd.accounts") is not None,
            "%r vs %r" % (got.get("sd.accounts"), adm_got.get("sd.accounts")))
    shutil.rmtree(out3, ignore_errors=True)
    for name in ("zzoff", "zzsh", "zzon", "zzos"):
        shutil.rmtree(os.path.join(BOX, "zznp-%s" % name), ignore_errors=True)
        shutil.rmtree(os.path.join(BOX, "zznp-%s.dic" % name), ignore_errors=True)


def sec_e():
    # --- E. K$PATH.OK, the question an internal program asks for the user ---------------------------------------
    say("\n--- E. K$PATH.OK: the account's own answer, which an internal program (SED) must ask because it is exempt -------")
    out = plain("zzoff", ["ZZKP"])
    row("E: zzoff - outside=0 inside=1 sibling=0 dotdot=0 empty=0",
        has(out, r"^KP outside=0 inside=1 sibling=0 dotdot=0 empty=0$"), "output=%r" % (out[-3:],))
    row("E: zzoff - and yet an internal program's own OPENSEQ outside the account is NOT refused (that exemption is why "
        "SED has to ask)", has(out, r"^KP internal-openseq-outside OK$"), "output=%r" % (out[-3:],))
    out = plain("zzon", ["ZZKP"])
    row("E: zzon - outside=1 inside=1 sibling=1 dotdot=1 empty=0 (an empty name is never allowed)",
        has(out, r"^KP outside=1 inside=1 sibling=1 dotdot=1 empty=0$"), "output=%r" % (out[-3:],))


def sec_f():
    # --- F. the embedded Python -----------------------------------------------------------------------------
    say("\n--- F. the embedded Python runs arbitrary code, so it is behind OS.EXECUTE too ----------------------------------")
    for name, allowed in (("zzoff", False), ("zzsh", False), ("zzon", True), ("zzos", True)):
        d = os.path.join(BOX, "user_accounts", name)
        sent = os.path.join(d, "py.sentinel")
        if os.path.exists(sent):
            os.remove(sent)
        put(os.path.join(d, "bp", "zzpy"), "\n".join([
            "$include syscom sdpyfunc.h", "   x = py_initialize()", "   crt 'PY init=[':x:']'",
            "   y = py_runstring(\"open('%s','w').write('ran')\")" % sent, "   crt 'PY run=[':y:']'", "   crt 'PY end'", "end", ""]))
        out = plain(name, ["BASIC bp zzpy", "RUN bp zzpy"])
        ran = os.path.exists(sent)
        if allowed:
            row("F: %s may run Python: init=[0], the code ran (sentinel exists)" % name,
                has(out, r"^PY init=\[0\]$") and ran, "ran=%s output=%r" % (ran, out[-3:]))
        else:
            row("F: %s is refused Python: init returns null, the code did not run (no sentinel)" % name,
                has(out, r"^PY init=\[\]$") and (not ran) and has(out, "^PY end$"), "ran=%s output=%r" % (ran, out[-3:]))


def sec_g():
    # --- G. MODIFY.ACCOUNT --------------------------------------------------------------------------------------
    say("\n--- G. MODIFY.ACCOUNT sh-on / sh-off / os-on / os-off: two independent switches, written to the register ---------")
    reg_write("zzmod", ["/x", "", "sdu_zzmod"])
    reg_write("zzgrp", ["/x", "", "sdg_zzgrp"])

    def fields(name):
        r = reg_read(name)
        return tuple((r[i] if len(r) > i else "") for i in (6, 7))

    def mod(*words):
        return adm(["MODIFY.ACCOUNT " + " ".join(words)])

    row("G: before - zzmod has never been told (fields 7 and 8 blank)", fields("zzmod") == ("", ""), "%r" % (fields("zzmod"),))
    out = mod("zzmod", "SH-ON")
    row("G: sh-on - SH yes, OS.EXECUTE untouched: the report (10102) and the register agree",
        has(out, "^Account zzmod has SH yes, OS.EXECUTE no$") and fields("zzmod") == ("yes", ""),
        "out=%r reg=%r" % (out[-2:], fields("zzmod")))
    out = mod("zzmod", "SH-ON")
    row("G: sh-on again says it had that access already (10080) and writes nothing",
        has(out, "^zzmod already had that access; nothing changed$") and fields("zzmod") == ("yes", ""),
        "out=%r reg=%r" % (out[-2:], fields("zzmod")))
    out = mod("zzmod", "OS-ON")
    row("G: os-on - both yes", has(out, "^Account zzmod has SH yes, OS.EXECUTE yes$") and fields("zzmod") == ("yes", "yes"),
        "out=%r reg=%r" % (out[-2:], fields("zzmod")))
    out = mod("zzmod", "SH-OFF")
    row("G: sh-off - SH no and OS.EXECUTE still yes (SH-OFF says nothing about OS.EXECUTE)",
        has(out, "^Account zzmod has SH no, OS.EXECUTE yes$") and fields("zzmod") == ("no", "yes"),
        "out=%r reg=%r" % (out[-2:], fields("zzmod")))
    out = mod("zzmod", "OS-OFF")
    row("G: os-off - both no, written as the word no (an explicit decision, not a blank)",
        has(out, "^Account zzmod has SH no, OS.EXECUTE no$") and fields("zzmod") == ("no", "no"),
        "out=%r reg=%r" % (out[-2:], fields("zzmod")))
    out = mod("zzgrp", "SH-ON")
    row("G: a GROUP account (sdg_) takes SH-ON (S.325): field 7 yes, field 8 untouched, the usual line",
        has(out, "^Account zzgrp has SH yes, OS.EXECUTE no$") and fields("zzgrp") == ("yes", ""),
        "out=%r reg=%r" % (out[-2:], fields("zzgrp")))
    out = mod("zzgrp", "SH-OFF")
    row("G: ...and SH-OFF takes it off, written as no",
        has(out, "^Account zzgrp has SH no, OS.EXECUTE no$") and fields("zzgrp") == ("no", ""),
        "out=%r reg=%r" % (out[-2:], fields("zzgrp")))
    reg_write("zzoth", ["/x", "", GROUP])
    before = reg_read("zzoth")
    out = mod("zzoth", "OS-ON")
    row("G: an OTHER account (group %s, neither sdu_ nor sdg_) is still refused (10105) and its record is not touched" % GROUP,
        has(out, "^zzoth is a group account and has no Linux user, so it has no shell to permit$") and reg_read("zzoth") == before,
        "out=%r" % (out[-2:],))
    out = adm(["MODIFY.ACCOUNT"])
    row("G: the usage lists the four words", has(out, r"modify\.account <account> sh-on \| sh-off") and
        has(out, r"modify\.account <account> os-on \| os-off"), "out=%r" % (out[:6],))
    # 18 Oct 26: a word after the action used to be read by nobody, so the first action was done and the second dropped without a word; it was
    # then REFUSED (11714).  19 Oct 26 (owner: "modify.account should be changed to handle more than one gate at a time"): the words are now ALL
    # done, in a fixed order whatever order they are typed, or the whole command is refused BEFORE anything changes (an unknown word 11790, two
    # words that set one access to different states 11791, ADD / DELETE mixed with another word 11714), and a run of more than one action ends
    # with a line saying which were done (11793) or which were not (11794).  The usage rows above are unchanged.
    before = fields("zzmod")
    out = mod("zzmod", "SH-ON", "OS-ON")
    row("G: multi - sh-on and os-on in ONE command are both done, each reported, and a summary names them (11793)",
        has(out, "^Account zzmod has SH yes, OS.EXECUTE no$") and has(out, "^Account zzmod has SH yes, OS.EXECUTE yes$") and
        has(out, r"^Account zzmod: 2 actions carried out: sh-on, os-on$") and fields("zzmod") == ("yes", "yes") and before == ("no", "no"),
        "out=%r reg=%r (was %r)" % (out[-4:], fields("zzmod"), before))
    out = mod("zzmod", "SH-OFF", "OS-OFF")
    row("G: multi - sh-off and os-off in one command: both written as the word no",
        has(out, r"^Account zzmod: 2 actions carried out: sh-off, os-off$") and fields("zzmod") == ("no", "no"),
        "out=%r reg=%r" % (out[-3:], fields("zzmod")))
    out = mod("zzmod", "OS-ON", "SH-ON")
    at_sh = [i for i, ln in enumerate(out) if re.search(r"^Account zzmod has SH yes, OS.EXECUTE no$", ln)]
    at_os = [i for i, ln in enumerate(out) if re.search(r"^Account zzmod has SH yes, OS.EXECUTE yes$", ln)]
    row("G: multi - typed os-on first, sh-on second: done in the fixed order (sh first), the same end state and the same summary",
        at_sh and at_os and at_sh[0] < at_os[0] and has(out, r"^Account zzmod: 2 actions carried out: sh-on, os-on$") and fields("zzmod") == ("yes", "yes"),
        "out=%r reg=%r" % (out[-4:], fields("zzmod")))
    mod("zzmod", "SH-OFF", "OS-OFF")
    before = fields("zzmod")
    out = mod("zzmod", "SH-ON", "SH-OFF")
    row("G: multi - sh-on and sh-off together set one access to different states: refused (11791), naming both, NOTHING done",
        has(out, r"^sh-on and sh-off set the same access to different states, and nothing was changed: give one of them$") and
        fields("zzmod") == before == ("no", "no"), "out=%r reg=%r (was %r)" % (out[-3:], fields("zzmod"), before))
    out = mod("zzmod", "SH-ON", "BOGUS")
    row("G: multi - an unknown word in the list: refused (11790), naming it as typed, and the sh-on before it was NOT done either",
        has(out, r"^BOGUS is not a modify\.account action, and nothing was changed") and fields("zzmod") == before,
        "out=%r reg=%r (was %r)" % (out[-3:], fields("zzmod"), before))
    out = mod("zzmod", "BOGUS", "SH-ON")
    row("G: multi - an unknown word FIRST is refused the same way, and nothing after it is done",
        has(out, r"^BOGUS is not a modify\.account action, and nothing was changed") and fields("zzmod") == before,
        "out=%r reg=%r (was %r)" % (out[-3:], fields("zzmod"), before))
    out = mod("zzmod", "SSH", "API")
    row("G: multi - ssh and api together set the routes to different states: refused (11791) before anything, 'both' is the word",
        has(out, r"^ssh and api set the same access to different states, and nothing was changed") and fields("zzmod") == before,
        "out=%r reg=%r" % (out[-3:], fields("zzmod")))
    out = mod("zzmod", "SH-ON", "SH-ON")
    row("G: multi - the same word twice is done once (one report, no summary), as a control for the dedupe",
        len([ln for ln in out if re.search(r"^Account zzmod has SH", ln)]) == 1 and not has(out, r"actions carried out") and
        fields("zzmod") == ("yes", "no"), "out=%r reg=%r" % (out[-3:], fields("zzmod")))
    out = mod("zzmod", "SH-ON", "OS-ON")
    row("G: multi - an action the account already has says so (10080) and still counts as carried out beside the one that changed",
        has(out, r"^zzmod already had that access; nothing changed$") and has(out, r"^Account zzmod has SH yes, OS.EXECUTE yes$") and
        has(out, r"^Account zzmod: 2 actions carried out: sh-on, os-on$") and fields("zzmod") == ("yes", "yes"),
        "out=%r reg=%r" % (out[-4:], fields("zzmod")))
    mod("zzmod", "SH-OFF", "OS-OFF")
    out = mod("zzmod")
    row("G: multi - no action at all prints the usage (it used to say sdu_zzmod 'is not a valid Linux group', 10024) and changes nothing",
        has(out, r"modify\.account <account> sh-on \| sh-off") and not has(out, "valid Linux group") and fields("zzmod") == ("no", "no"),
        "out=%r reg=%r" % (out[:4], fields("zzmod")))
    # a GROUP account is allowed the switches its members can use and refused the ones that belong to one person, one action at a time: voc-on
    # is done, xfer-on is refused (14075), and the end says so (11794) with the register showing exactly the one that was done.
    reg_write("zzgrp", ["/x", "", "sdg_zzgrp"])
    grp_before = reg_read("zzgrp")
    out = mod("zzgrp", "VOC-ON", "XFER-ON")
    grp_after = reg_read("zzgrp")
    row("G: multi - on a group account voc-on is done and xfer-on refused (14075): the summary says which (11794) and the register shows only voc-on",
        has(out, r"^zzgrp is not a user account, and file transfer is only for a user account") and
        has(out, r"^Account zzgrp: NOT every action was carried out\. Done: voc-on\. Not done: xfer-on$") and
        len(grp_after) > 9 and grp_after[9] == "yes" and (len(grp_after) < 22 or grp_after[21] == ""),
        "out=%r reg=%r (was %r)" % (out[-4:], grp_after[:11], grp_before[:11]))
    reg_write("zzgrp", ["/x", "", "sdg_zzgrp"])
    # ADD is only read for an account whose Linux group exists, so this account carries the sandbox user's own group; the refusal comes
    # before the membership test and the sudo call, which is why nothing in /etc/group can change here.
    reg_write("zzadd", ["/x", "", GROUP])
    out = mod("zzadd", "ADD", "zzperson", "zzperson2")
    row("G: ADD with two user names is refused (11714, now about add and delete standing alone) before anything is done: no 'added' and no 'not a member' line",
        has(out, r"^add and delete take a user name and stand alone, and nothing was changed: zzperson2 was not carried out") and
        not has(out, r"added to group|not a member of|is already a member"), "out=%r" % (out[-3:],))
    add_before = reg_read("zzadd")
    out = mod("zzadd", "SH-ON", "ADD", "zzperson")
    row("G: multi - ADD after another action is refused the same way (11714), naming ADD, and sh-on was not done",
        has(out, r"^add and delete take a user name and stand alone, and nothing was changed: ADD was not carried out") and
        reg_read("zzadd") == add_before, "out=%r" % (out[-3:],))

    # the end-to-end row: the switch an administrator sets is what the next session in the account gets.  MODIFY.ACCOUNT
    # needs an sdu_ group in the record; the session needs a group the sandbox user is really in.  So: the record gets
    # the sdu_ name while MODIFY.ACCOUNT runs, and the real group back afterwards - the two fields it wrote are untouched.
    dyn = os.path.join(BOX, "user_accounts", "zzdyn")
    reg_write("zzdyn", [dyn, "", "sdu_zzdyn", "", "", "", "no", "no"])
    mod("zzdyn", "SH-ON")
    mod("zzdyn", "OS-ON")
    r = reg_read("zzdyn")
    r[2] = GROUP            # the sandbox cannot make the Linux group sdu_zzdyn; the two fields MODIFY.ACCOUNT wrote stay
    reg_write("zzdyn", r[:8])
    f = flags(plain("zzdyn", ["ZZKF"]))
    row("G: end to end - after MODIFY.ACCOUNT zzdyn sh-on and os-on, the next plain session in it holds both grants",
        f is not None and f[0] == "0" and f[1] == "1" and f[2] == "1", "KFLAGS line: %r register=%r" % (f, r[6:8]))
    r[6] = "no"
    r[7] = "no"
    reg_write("zzdyn", r[:8])
    f = flags(plain("zzdyn", ["ZZKF"]))
    row("G: and with both switched off again the next session holds neither", f is not None and f[1] == "0" and f[2] == "0",
        "KFLAGS line: %r" % (f,))


def sec_h():
    # --- H. the manifest and the report -------------------------------------------------------------------------
    say("\n--- H. the account archive manifest carries the gates (acc_os_info), so a restore keeps them --------------------")
    reg_write("zzoff", [os.path.join(BOX, "user_accounts", "zzoff"), "", "sdu_zzoff", "", "", "", "no", "no"])
    reg_write("zzon", [os.path.join(BOX, "user_accounts", "zzon"), "", "sdu_zzon", "", "", "", "yes", "yes"])
    reg_write("zzsh", [os.path.join(BOX, "user_accounts", "zzsh"), "", "sdu_zzsh", "", "", "", "yes", "no"])
    reg_write("zzos", [os.path.join(BOX, "user_accounts", "zzos"), "", "sdu_zzos", "", "", "", "no", "yes"])
    reg_write("zzblank", [os.path.join(BOX, "user_accounts", "zzblank"), "", "sdu_zzblank"])
    out = adm(["RUN gpl.bp zzinfo"], internal=True)
    for name, (s, o) in (("zzoff", ("0", "0")), ("zzon", ("1", "1")), ("zzsh", ("1", "0")), ("zzos", ("0", "1")),
                         ("zzblank", ("0", "0"))):
        row("H: %s -> os.sh: %s and os.execute: %s in the manifest" % (name, s, o),
            has(out, r"^INFO %s .*\|os\.sh: %s\|os\.execute: %s(\||\s)" % (name, s, o)), "out=%r" % ([l for l in out if name in l][:2],))


def sec_i():
    # --- I. the upgrade ---------------------------------------------------------------------------------------
    say("\n--- I. upgrade_gates: a BLANK field becomes yes, once; an explicit no is never undone ---------------------------")
    marker = os.path.join(SYS, "$gates.done")
    if os.path.exists(marker):
        os.remove(marker)
    reg_write("zzu_blank", ["/x", "", "sdu_zzu_blank"])
    reg_write("zzu_no", ["/x", "", "sdu_zzu_no", "", "", "", "no", "no"])
    reg_write("zzu_half", ["/x", "", "sdu_zzu_half", "", "", "", "yes", ""])
    reg_write("zzu_halfno", ["/x", "", "sdu_zzu_halfno", "", "", "", "no", ""])
    reg_write("zzu_both", ["/x", "", "sdu_zzu_both", "", "", "", "yes", "yes"])
    reg_write("zzu_grp", ["/x", "", "sdg_zzu_grp"])

    def blank_split():
        # expected from the register as it stands now: every sdu_ record with a BLANK sh or os field is changed
        need = both = 0
        for n in sorted(os.listdir(os.path.join(SYS, "accounts"))):
            r = reg_read(n)
            if len(r) > 2 and r[2].startswith("sdu_"):
                if (r[6] if len(r) > 6 else "").strip() != "" and (r[7] if len(r) > 7 else "").strip() != "":
                    both += 1
                else:
                    need += 1
        return need, both

    need, both = blank_split()
    sdsys_before = reg_read("sdsys")
    grp_before = reg_read("zzu_grp")
    others_before = {n: tuple(reg_read(n)[6:8]) for n in ("zzu_no", "zzu_both")}
    out = adm(["RUN gpl.bp upgrade_gates"], internal=True)
    row("I: the first run reports the count it should (%d switched on, %d already had both set) and COMPLETE" % (need, both),
        has(out, r"^OS-access gates: switched on for %d existing account\(s\); %d already had both set \(a no is left as it is\); 0 failed$"
            % (need, both)) and has(out, "^COMPLETE$"), "out=%r" % (out[-4:],))
    row("I: a blank record and a half-set one (yes / blank) end yes / yes",
        all(tuple(reg_read(n)[6:8]) == ("yes", "yes") for n in ("zzu_blank", "zzu_half")),
        "%r" % ({n: reg_read(n)[6:8] for n in ("zzu_blank", "zzu_half")},))
    row("I: an explicit no / no is NOT turned on (the defect of 24 Oct: a reinstall that kept the accounts switched it to yes / yes)",
        tuple(reg_read("zzu_no")[6:8]) == ("no", "no"), "%r" % (reg_read("zzu_no")[6:8],))
    row("I: no / blank keeps its no and fills only the blank (no / yes); yes / yes is untouched",
        tuple(reg_read("zzu_halfno")[6:8]) == ("no", "yes") and tuple(reg_read("zzu_both")[6:8]) == others_before["zzu_both"],
        "halfno=%r both=%r" % (reg_read("zzu_halfno")[6:8], reg_read("zzu_both")[6:8]))
    row("I: a GROUP account and SDSYS are not touched", reg_read("zzu_grp") == grp_before and reg_read("sdsys") == sdsys_before,
        "grp=%r sdsys=%r" % (reg_read("zzu_grp"), reg_read("sdsys")))
    row("I: the marker sdsys/$gates.done exists", os.path.exists(marker))
    mod("zzu_blank", "SH-OFF")
    mod("zzu_no", "OS-ON")
    out = adm(["RUN gpl.bp upgrade_gates"], internal=True)
    row("I: a second run changes nothing and says so, and still ends COMPLETE",
        has(out, "set for the existing accounts by an earlier install; nothing changed") and has(out, "^COMPLETE$"),
        "out=%r" % (out[-3:],))
    row("I: an administrator's later sh-off / os-on are NOT undone by the second run",
        tuple(reg_read("zzu_blank")[6:8]) == ("no", "yes") and tuple(reg_read("zzu_no")[6:8]) == ("no", "yes"),
        "blank=%r no=%r" % (reg_read("zzu_blank")[6:8], reg_read("zzu_no")[6:8]))
    # the keep-accounts cycle deletes the sdsys directory, marker included: the walk then runs again over the kept register
    os.remove(marker)
    snap = {n: reg_read(n) for n in os.listdir(os.path.join(SYS, "accounts"))}
    need2, both2 = blank_split()
    out = adm(["RUN gpl.bp upgrade_gates"], internal=True)
    row("I: with the marker lost (a keep-accounts reinstall) the walk finds nothing blank, switches on 0 and says so",
        need2 == 0 and has(out, r"^OS-access gates: switched on for 0 existing account\(s\); %d already had both set" % both2)
        and has(out, "^COMPLETE$"), "need=%d out=%r" % (need2, out[-3:]))
    row("I: ... and EVERY register record is byte for byte what it was (no no was turned into a yes)",
        all(reg_read(n) == snap[n] for n in snap) and set(os.listdir(os.path.join(SYS, "accounts"))) == set(snap),
        "changed=%r" % ([n for n in snap if reg_read(n) != snap[n]][:5],))
    row("I: ... and the marker is written again", os.path.exists(marker))


# ---------------------------------------------------------------------------------------------------------------------
# NETDIRS (17 Nov 26, S.62 round 1; the owner's decision of 17 Nov: "Linux Core GAINS it, delivered empty").  sd.conf's NETDIRS=d;d names
# directories OUTSIDE its account that a session the OS gate holds to its account may still read and write (os_path_ok_for_account(),
# op_sh.c, asks path_in_netdirs() last).  A session reads sd.conf itself when it starts, so these rows rewrite the sandbox's sd.conf
# below a marker line between sessions; only N8 restarts SD (the start is what names the ignored entries in the error log).
# THE DIRECTORIES ARE OUTSIDE THE SANDBOX: sd.conf lives in <box>, and an entry that holds or lies inside sd.conf's directory is ignored,
# so a directory under <box> could never be admitted.  EVIDENCE IS THE DISK: what a read gives back is the file's own text, a write is
# the file that appears (or does not), and N8 is the error log's text.  Request 29 over the API is NOT here (see the report: it asks
# K$PATH.IN, the geometry alone, not the OS gate, so NETDIRS does not reach it).

NETDIRS_MARK = "# sandbox-gates section netdirs: everything below this line is the suite's"


def nd_conf(*lines):
    """sd.conf as built, plus LINES below the marker (none: as built)."""
    conf = os.path.join(BOX, "sd.conf")
    with open(conf) as f:
        base = f.read().split(NETDIRS_MARK)[0].rstrip("\n") + "\n"
    with open(conf, "w") as f:
        f.write(base + ((NETDIRS_MARK + "\n" + "".join(l + "\n" for l in lines)) if lines else ""))
    say("    [sd.conf] below the marker: %s" % (" | ".join(lines) if lines else "(nothing: as built)"))


def nd_prog(acct, ops):
    """Write the probe zzndp into ACCT's bp: for each (tag, mode, path) it prints 'N <tag> <result>'.  mode read: the first line, EMPTY, or
    REFUSED <status>; write: DONE (the file was made and written), EXISTS, REFUSED <status>, CFAIL / WFAIL <status>; dir: the count DIR() gives."""
    lines = []
    for i, (tag, mode, path) in enumerate(ops):
        v = "f%d" % i
        if mode == "read":
            lines += ["   openseq '%s' to %s then" % (path, v),
                      "      readseq ln from %s then crt 'N %s ':ln else crt 'N %s EMPTY'" % (v, tag, tag),
                      "      close %s" % v,
                      "   end else crt 'N %s REFUSED ':status()" % tag]
        elif mode == "write":
            lines += ["   openseq '%s' to %s then" % (path, v),
                      "      crt 'N %s EXISTS'" % tag,
                      "      close %s" % v,
                      "   end else",
                      "      st = status()",
                      "      if st # 0 then",
                      "         crt 'N %s REFUSED ':st" % tag,
                      "      end else",
                      "         create %s then" % v,
                      "            writeseq 'ND-WRITTEN' to %s then crt 'N %s DONE' else crt 'N %s WFAIL ':status()" % (v, tag, tag),
                      "            close %s" % v,
                      "         end else",
                      "            crt 'N %s CFAIL ':status()" % tag,
                      "         end",
                      "      end",
                      "   end"]
        elif mode == "dir":
            lines += ["   x = dir('%s')" % path, "   crt 'N %s ':dcount(x, @fm)" % tag]
        else:
            bail("nd_prog: unknown mode %r" % mode)
    put(os.path.join(BOX, "user_accounts", acct, "bp", "zzndp"), "\n".join(["   crt 'N begin x'"] + lines + ["   crt 'N end x'", "end", ""]))


def nd_run(acct, compile=True, extra=()):
    """One ORDINARY session of ACCT: compile (unless told not to) and run zzndp, then EXTRA commands.  Returns ({tag: result}, output)."""
    out = plain(acct, (["BASIC bp zzndp"] if compile else []) + ["RUN bp zzndp"] + list(extra))
    got = {}
    for ln in out:
        m = re.match(r"^N (\S+) ?(.*)$", ln)
        if m:
            got[m.group(1)] = m.group(2)
    if compile and not has(out, r"^Compiled 1 program\(s\) with no errors"):
        got["__nocompile__"] = "1"
    return got, out


def nd_kp(lines):
    """{path: answer} from the zzndkp verb's 'NK <path> <0|1>' lines."""
    got = {}
    for ln in lines:
        m = re.match(r"^NK (\S+) ([01])$", ln)
        if m:
            got[m.group(1)] = m.group(2)
    return got


def nd_started():
    p = subprocess.run([SD, "-status"], capture_output=True, text=True, errors="replace", env=env(False), timeout=60)
    m = re.search(r"(?m)^Started\s+(20\d\d-.*)$", p.stdout + p.stderr)
    return m.group(1).strip() if m else None


def sec_netdirs():
    say("\n--- NETDIRS: directories outside the account that a session held to it may still read and write (sd.conf) -------------")
    out_root = os.path.join("/tmp", "zzgnd-" + os.path.basename(BOX))
    data, unl, dkey, upper = (os.path.join(out_root, n) for n in ("data", "unlisted", "datakey", "Data"))
    shutil.rmtree(out_root, ignore_errors=True)
    for d in (data, unl, dkey, upper, os.path.join(data, "sub"), os.path.join(data, "prog.bp")):
        os.makedirs(d)
    put(os.path.join(data, "f.txt"), "ND-DATA-1\n")
    put(os.path.join(data, "sub", "g.txt"), "ND-SUB-1\n")
    put(os.path.join(unl, "f.txt"), "ND-UNLISTED\n")
    put(os.path.join(dkey, "f.txt"), "ND-DATAKEY\n")
    put(os.path.join(upper, "f.txt"), "ND-CASE-UPPER\n")
    os.symlink(unl, os.path.join(data, "lnkout"))                    # a link INSIDE the listed directory that leads to an unlisted one
    os.symlink(os.path.join(data, "sub"), os.path.join(data, "lnkin"))   # a link that stays inside it (the control)
    say("    [fixture] %s: data/{f.txt, sub/g.txt, prog.bp/, lnkout -> unlisted, lnkin -> data/sub}, unlisted/f.txt, datakey/f.txt, Data/f.txt"
        % out_root)
    for n in ("zznd", "zzndon"):
        build_account(n)
    # the K$PATH.OK probe: an internal program (it asks for the USER, as SED's PATH: does), reached as a verb from both VOCs
    put(os.path.join(SYS, "gpl.bp", "zzndkp"), "\n".join([
        "$internal", "program zzndkp", "$catalog $zzndkp", "$include keys.h", "$include int$keys.h",
        "   p = field(trim(@sentence), ' ', 2)",
        "   crt 'NK ':p:' ':kernel(K$PATH.OK, p)", "end", ""]))
    put(os.path.join(SYS, "bp", "zzndvoc"), "\n".join([
        "$internal",
        "   for each a in 'zznd':@fm:'zzndon'",
        "      openpath '%s/user_accounts/':a:'/voc' to v else crt 'NDVOC no voc ':a ; stop" % BOX,
        "      write 'V':@fm:'CA':@fm:'$zzndkp' to v, 'zzndkp'",
        "      close v",
        "   next a",
        "   crt 'NDVOC done'", "end", ""]))
    out = adm(["BASIC gpl.bp zzndkp", "BASIC bp zzndvoc", "RUN bp zzndvoc"], internal=True)
    if not has(out, r"^NDVOC done$"):
        bail("the NETDIRS probe verb was not set up:\n" + "\n".join(out[-6:]))
    f = flags(plain("zznd", ["ZZKF"]))
    f2 = flags(plain("zzndon", ["ZZKF"]))
    row("N0: the fixtures are what the rows need: zznd is a plain session with os off (admin=0 osx=0), zzndon a plain session with os on (osx=1)",
        f is not None and f[0] == "0" and f[2] == "0" and f2 is not None and f2[0] == "0" and f2[2] == "1", "zznd %r zzndon %r" % (f, f2))
    if f is None or f[0] != "0" or f[2] != "0":
        bail("zznd is not a plain session held to its account, so no NETDIRS row below means anything")

    # N1 + N3 (null case first): no NETDIRS line - the listed-to-be directory is refused, read and write
    nd_conf()
    w1, w2 = os.path.join(data, "w-before.txt"), os.path.join(data, "w-listed.txt")
    nd_prog("zznd", [("rd", "read", data + "/f.txt"), ("wr", "write", w1), ("dr", "dir", data), ("own", "read", "inside.txt")])
    got, out = nd_run("zznd", extra=["SELECT.DIR " + data])
    row("N1: CONTROL - with no NETDIRS line zznd is refused %s/f.txt (3035), may not write there (no file on the disk), DIR() gives 0 and "
        "SELECT.DIR is refused; its own inside.txt is read" % data,
        got.get("rd") == "REFUSED 3035" and got.get("wr") == "REFUSED 3035" and not os.path.exists(w1) and got.get("dr") == "0"
        and has(out, "has no OS access") and got.get("own") == "an ordinary file in the account", "got=%r w1 exists=%s out=%r" % (got, os.path.exists(w1), out[-3:]))
    nd_conf("NETDIRS=" + data)
    nd_prog("zznd", [("rd", "read", data + "/f.txt"), ("wr", "write", w2), ("dr", "dir", data), ("du", "dir", unl), ("un", "read", unl + "/f.txt"),
                     ("key", "read", dkey + "/f.txt"), ("lout", "read", data + "/lnkout/f.txt"), ("lin", "read", data + "/lnkin/g.txt"),
                     ("dots", "read", data + "/missing/../../unlisted/f.txt")])
    listed_before = sorted(os.listdir(data))
    got, out = nd_run("zznd", extra=["SELECT.DIR " + data, "SELECT.DIR " + unl,
                                     "ZZNDKP " + data + "/f.txt", "ZZNDKP " + data + "/sub", "ZZNDKP " + unl + "/f.txt", "ZZNDKP inside.txt"])
    kp = nd_kp(out)
    row("N1: NETDIRS=%s - zznd reads %s/f.txt, and what it reads is the file's own text 'ND-DATA-1'" % (data, data),
        got.get("rd") == "ND-DATA-1", "got=%r" % (got,))
    row("N3: zznd WRITES a new file into the listed directory: DONE, and the disk holds it with 'ND-WRITTEN'",
        got.get("wr") == "DONE" and os.path.exists(w2) and open(w2).read().startswith("ND-WRITTEN"),
        "got=%r exists=%s" % (got.get("wr"), os.path.exists(w2)))
    sel = [ln for ln in out if re.match(r"^\d+ record\(s\) selected", ln)]
    row("N3: DIR() of the listed directory gives its entries (%d on the disk before the write, at least that many now) and DIR() of the "
        "unlisted one gives 0" % len(listed_before),
        got.get("dr", "").isdigit() and int(got["dr"]) >= len(listed_before) > 0 and got.get("du") == "0", "dr=%r du=%r" % (got.get("dr"), got.get("du")))
    row("N3: SELECT.DIR of the listed directory selects records; SELECT.DIR of the unlisted one is refused (one 'has no OS access' line in all)",
        len(sel) == 1 and not sel[0].startswith("0 ") and sum(1 for ln in out if "has no OS access" in ln) == 1, "selected=%r out=%r" % (sel, out[-6:]))
    row("N3: K$PATH.OK from an internal program asks for the user: 1 for a file and a directory in the listed directory, 0 for the unlisted "
        "file, 1 for its own inside.txt (control)",
        kp.get(data + "/f.txt") == "1" and kp.get(data + "/sub") == "1" and kp.get(unl + "/f.txt") == "0" and kp.get("inside.txt") == "1", "kp=%r" % (kp,))
    row("N2: an UNLISTED directory is still refused: %s/f.txt -> 3035" % unl, got.get("un") == "REFUSED 3035", "got=%r" % (got.get("un"),))
    row("N4: a link INSIDE the listed directory that leads to the unlisted one is refused (data/lnkout/f.txt -> 3035; the file is there: %s)"
        % os.path.exists(os.path.join(unl, "f.txt")),
        got.get("lout") == "REFUSED 3035" and os.path.exists(os.path.join(unl, "f.txt")), "got=%r" % (got.get("lout"),))
    row("N4: CONTROL - a link inside the listed directory that stays inside it is followed (data/lnkin/g.txt -> 'ND-SUB-1')",
        got.get("lin") == "ND-SUB-1", "got=%r" % (got.get("lin"),))
    row("N5: data/missing/../../unlisted/f.txt (a '..' past a name that does not exist, %s on the disk) is refused and nothing is read"
        % ("absent" if not os.path.exists(os.path.join(data, "missing")) else "PRESENT"),
        got.get("dots", "").startswith("REFUSED") and got.get("dots") != "ND-UNLISTED" and not os.path.exists(os.path.join(data, "missing")),
        "got=%r" % (got.get("dots"),))
    row("N6: a directory whose name merely BEGINS with the listed one is not inside it: %s/f.txt -> 3035" % dkey,
        got.get("key") == "REFUSED 3035", "got=%r" % (got.get("key"),))
    nd_prog("zzndon", [("un", "read", unl + "/f.txt")])
    got_on, _ = nd_run("zzndon")
    row("N2: CONTROL - zzndon (os on) reads the unlisted %s/f.txt: 'ND-UNLISTED' (the file is readable; only the gate refused zznd)" % unl,
        got_on.get("un") == "ND-UNLISTED", "got=%r" % (got_on,))

    # N7 case
    nd_conf("NETDIRS=" + upper)
    nd_prog("zznd", [("lo", "read", data + "/f.txt"), ("up", "read", upper + "/f.txt")])
    got, out = nd_run("zznd")
    row("N7: NETDIRS=%s (capital D): %s/f.txt is refused (3035), the comparison counts case" % (upper, data),
        got.get("lo") == "REFUSED 3035", "got=%r" % (got,))
    row("N7: CONTROL - %s/f.txt itself is read: 'ND-CASE-UPPER'" % upper, got.get("up") == "ND-CASE-UPPER", "got=%r" % (got,))

    # N8 bad entries, one good beside them; then a restart, and the error log
    probe_in_usr = os.path.join(BOX, "user_accounts", "zzndprobe.txt")
    put(probe_in_usr, "ND-USRDIR\n")
    # 18 Nov 26: TWO ROUNDS OF THREE bad entries, each beside the good one.  All six in one value came to 201 characters under
    #   regress.sh's sandbox path (the entries repeat the path), over the 191 NETDIRS takes, and the suite could not run there at all.
    #   Each round has the probes its own entries must refuse, and its own restart and error-log count.
    rounds = [(["zzrel/dir", "/", SYS], [("root", "read", "/etc/hostname"), ("sys", "read", os.path.join(SYS, "start.default"))],
               "/etc/hostname (entry /) and the sandbox system directory"),
              ([os.path.join(BOX, "user_accounts", "zzndon"), os.path.join(BOX, "user_accounts"), os.path.join(out_root, "missing")],
               [("acct", "read", os.path.join(BOX, "user_accounts", "zzndon", "inside.txt")), ("usr", "read", probe_in_usr)],
               "another fixture account's inside.txt and a file in the accounts directory (USRDIR)")]
    errlog = os.path.join(SYS, "errlog")
    for n_round, (bad, probes, what) in enumerate(rounds, 1):
        value = ";".join(bad + [data])
        if len(value) > 191:
            bail("the N8 round %d NETDIRS value is %d characters, over the 191 the parameter takes: use a shorter sandbox path" % (n_round, len(value)))
        nd_conf("NETDIRS=" + value)
        nd_prog("zznd", [("good", "read", data + "/f.txt")] + probes)
        got, out = nd_run("zznd")
        keys = [p[0] for p in probes]
        row("N8 round %d: with three bad entries beside it the good entry still admits: %s/f.txt -> 'ND-DATA-1'" % (n_round, data), got.get("good") == "ND-DATA-1", "got=%r" % (got,))
        row("N8 round %d: the bad entries admit nothing: %s are each refused with 3035" % (n_round, what),
            all(got.get(k) == "REFUSED 3035" for k in keys), "got=%r" % ({k: got.get(k) for k in keys},))
        before = open(errlog, errors="replace").read() if os.path.exists(errlog) else ""
        subprocess.run([sys.executable, TOOL, BOX, "stop"], capture_output=True, text=True, errors="replace", timeout=120)
        subprocess.run([sys.executable, TOOL, BOX, "start"], capture_output=True, text=True, errors="replace", timeout=180)
        after = open(errlog, errors="replace").read() if os.path.exists(errlog) else ""
        started = nd_started()
        counts = {e: after.count("NETDIRS: %s is ignored - " % e) - before.count("NETDIRS: %s is ignored - " % e) for e in bad + [data]}
        say("    [evidence] SD started %r; error log lines added by the start that name NETDIRS: %r"
            % (started, [ln for ln in after[len(before):].splitlines() if "NETDIRS" in ln] if after.startswith(before) else "(the log was trimmed)"))
        row("N8 round %d: after SD starts again the error log names EACH of the three ignored entries exactly once, and does not name the good one" % n_round,
            started is not None and all(counts[e] == 1 for e in bad) and counts[data] == 0, "started=%r counts=%r" % (started, counts))

    # N9 the length bound
    good_pad = data + ";/zzpad"
    v192 = good_pad + "x" * (192 - len(good_pad))
    v191 = good_pad + "x" * (191 - len(good_pad))
    nd_prog("zznd", [("rd", "read", data + "/f.txt")])
    nd_run("zznd")                      # compiled with sd.conf as N8 left it, so the two rows below only RUN it
    nd_conf("NETDIRS=" + v192)
    got, out = nd_run("zznd", compile=False)
    row("N9: a NETDIRS value of %d characters refuses a NEW session by name ('NETDIRS value is longer than 191 characters.'), and the probe never ran"
        % len(v192), has(out, r"NETDIRS value is longer than 191 characters\.") and "begin" not in got, "out=%r" % (out[-4:],))
    nd_conf("NETDIRS=" + v191)
    got, out = nd_run("zznd", compile=False)
    row("N9: CONTROL - %d characters: the session starts, nothing is refused, and the good entry at its head admits (ND-DATA-1)" % len(v191),
        got.get("rd") == "ND-DATA-1" and not has(out, "NETDIRS value"), "got=%r out=%r" % (got, out[-3:]))

    # N10 a change between two sessions, no restart
    s0 = nd_started()
    nd_conf("NETDIRS=" + data)
    g1, _ = nd_run("zznd", compile=False)
    nd_conf()
    g2, _ = nd_run("zznd", compile=False)
    nd_conf("NETDIRS=" + data)
    g3, _ = nd_run("zznd", compile=False)
    s1 = nd_started()
    row("N10: sd.conf changed between sessions with NO restart (SD's start time %r before and %r after): listed -> read, line removed -> 3035, "
        "line back -> read" % (s0, s1),
        s0 is not None and s0 == s1 and g1.get("rd") == "ND-DATA-1" and g2.get("rd") == "REFUSED 3035" and g3.get("rd") == "ND-DATA-1",
        "%r / %r / %r" % (g1.get("rd"), g2.get("rd"), g3.get("rd")))

    # N11 the edit gate inside a listed directory
    rec_prog = os.path.join(data, "prog.bp", "zzrec")
    rec_plain = os.path.join(data, "w-bpoff.txt")
    nd_prog("zznd", [("bp", "write", rec_prog), ("plain", "write", rec_plain)])
    cout = plain("zznd", ["BASIC bp zzndp"])     # compiled (NOT run: a run would make the files) while bp.edit is still yes
    if not has(cout, r"^Compiled 1 program\(s\) with no errors") or os.path.exists(rec_prog) or os.path.exists(rec_plain):
        bail("N11's probe did not compile, or its files exist before the rows: %r" % (cout[-3:],))
    path_nd = os.path.join(BOX, "user_accounts", "zznd")
    reg_write("zznd", [path_nd, "", GROUP, "", "", "", "no", "no", "", "yes", "no", "yes"])     # fields 10 voc, 11 bp, 12 dict (keys.h ACC$BP.EDIT 11)
    got, out = nd_run("zznd", compile=False)
    row("N11: bp.edit OFF - a write into a program file (prog.bp) inside the listed directory is refused: not DONE, and no file on the disk",
        got.get("bp") != "DONE" and "bp" in got and not os.path.exists(rec_prog), "got=%r exists=%s" % (got.get("bp"), os.path.exists(rec_prog)))
    row("N11: CONTROL - in the same session a plain file in the listed directory is written (DONE, on the disk): NETDIRS still admits",
        got.get("plain") == "DONE" and os.path.exists(rec_plain), "got=%r" % (got.get("plain"),))
    reg_write("zznd", [path_nd, "", GROUP, "", "", "", "no", "no", "", "yes", "yes", "yes"])
    got, out = nd_run("zznd", compile=False)
    row("N11: CONTROL - bp.edit ON: the same write into prog.bp is DONE and the file is on the disk",
        got.get("bp") == "DONE" and os.path.exists(rec_prog), "got=%r exists=%s" % (got.get("bp"), os.path.exists(rec_prog)))

    nd_conf()
    reg_write("zznd", [path_nd, "", GROUP, "", "", "", "no", "no"])
    for p_ in (probe_in_usr,):
        if os.path.exists(p_):
            os.remove(p_)
    shutil.rmtree(out_root, ignore_errors=True)


SECTIONS = [("ssh", sec_ssh), ("a", sec_a), ("b", sec_b), ("c", sec_c), ("d", sec_d), ("osrw", sec_osrw), ("d2", sec_d2),
            ("opentemp", sec_opentemp), ("d5", sec_d5), ("d3", sec_d3), ("netdirs", sec_netdirs), ("e", sec_e), ("f", sec_f),
            ("g", sec_g), ("h", sec_h), ("i", sec_i)]


if __name__ == "__main__":
    sys.exit(main())
