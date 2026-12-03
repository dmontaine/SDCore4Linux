#!/usr/bin/env python3
#
# sandbox-fromtree.py - a private SD built from THIS TREE, no install needed.
#
#   python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/sandbox-fromtree.py <dir> all [--s50]
#   python3 .../sandbox-fromtree.py <dir> start | stop
#   python3 .../sandbox-fromtree.py <dir> sess <cwd> "<command>" ["<command>" ...]
#
# NO SUDO, AND NEVER THE LIVE SYSTEM.  Exit 0 done (for "all": every bootstrap
# pass reached its own success wording), 1 a pass did not, 2 could not run.
#
# START-HISTORY:
# 01 Oct 26 dm  Written for S.50, when there was no install on this machine to
#               copy: sandbox-txnfail.py's sandbox copies /usr/local/sdsys, this
#               one replays installsdcore.sh's assembly and its bootstrap passes
#               (sd -i, SECOND.COMPILE, write_install_dicts, THIRD.COMPILE) on a
#               copy of the tree.  Its first real use found the bootstrap break
#               S.50's LOGIN change caused - and that sd exited 0 through it.
# 03 Dec 26 dm  S.323: the shim has runin-as (run.in run / debug as the account, S.322).  One Linux user cannot become another, so it
#               checks what the real helper checks (the names, the mode, not sdsys, the path is the account's own directory under
#               the accounts root), writes the ticket and starts the sandbox's sd -A<account> "RUN|DEBUG file prog" in that directory
#               as a plain session (no SDTEST_ADMIN).  login's ticket directory /run/sd-runin (root's) is the sandbox's /tmp/sdrt<n>,
#               the same depth.  "sudo -n ... sd-elevate runin-as" points at the shim; the other "sudo -n" call sites are unchanged.
#               S.327 (same day): debug's four hand-over words become ticket lines 3-6, as the real helper writes them.
# END-HISTORY
#
# WHAT IT CHANGES, IN THE COPY ONLY (each must match exactly once, or it refuses):
#   sandbox-txnfail.py's SANDBOX_PATCHES - IPC keys 0x53434C91/92 (live is
#     0x53434C01/02; SD Core for Linux Solo's are 0x53434C11/12, and an older
#     Solo still on 0x716d0301/02: never touched) and check_admin() stubbed;
#   pcode_bld.py's hard-coded /usr/local/sdsys -> the sandbox's sys;
#   the root tests in cproc (install arm), bbproc and write_install_dicts take
#     the invoking user's uid; that user plays sdsys in cproc; LOGIN's sdusers
#     gate is off (there is no sdusers group here).
#   --s50: every "sudo /usr/local/sbin/sd-elevate" in gpl.bp, and accos.h's two
#     commands, point at <dir>/elevate-shim and the tree's own sd-accarchive.
#     The shim runs the tree's REAL sd-elevate with --dry-run first, so every
#     argument check is the real one, then acts without root where it can
#     (tree-count, backup-pack, restore-place without the chown, akpath-set)
#     and only PRETENDS user and group management, which needs root.
#
# THE INSTRUMENT.  Each bootstrap pass is judged on the wording it prints only
# when it worked: pass 1 no "Errors in compile"; SECOND.COMPILE "Compiled N
# program(s) with no errors"; write_install_dicts "COMPLETE"; and none of them
# "Unable to load".  sd's exit status is printed but never trusted: it is 0
# through a pass that failed (measured 1 Oct 2026, and S.48 before it).

import argparse
import getpass
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
SD64 = os.path.dirname(HERE)
_spec = importlib.util.spec_from_file_location("sbx", os.path.join(HERE, "sandbox-txnfail.py"))
sbx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sbx)

UID = os.getuid()
USER = getpass.getuser()
ELEVATE = "sudo /usr/local/sbin/sd-elevate"
RUNIN_AS = "sudo -n /usr/local/sbin/sd-elevate runin-as"     # S.323: cproc's run.in run / debug

SHIM = r'''#!/bin/bash
# sandbox stand-in for "sudo /usr/local/sbin/sd-elevate" (sandbox-fromtree.py --s50)
REAL=%(tree)s/gplbld/sd-elevate
ARCH=%(tree)s/gplbld/sd-accarchive
SDIDX=%(sys)s/bin/sdidx
export SD_ACCT_ROOT=%(root)s
verb=${1:-}
if [[ $verb == runin-as ]]; then
  # S.323: run.in run / debug as the account.  The real helper's checks, by hand (its --dry-run would ask for a Linux user per account, which
  # a one-user sandbox does not have); then the ticket and a plain session of the account, as the same Linux user.
  die() { printf 'sd-elevate: REFUSED - %%s\n' "$1" >&2; exit 2; }
  acct=${2:-} path=${3:-} file=${4:-} prog=${5:-} mode=${6:-}
  [[ $acct =~ ^[a-z0-9][a-z0-9._-]{0,63}$ && $acct != sdsys ]] || die "runin-as: '$acct' is not an account it runs"
  [[ $file =~ ^[A-Za-z0-9][A-Za-z0-9._$%%#\&+=,-]{0,63}$ ]] || die "runin-as: '$file' is not a plain file name"
  [[ $prog =~ ^[A-Za-z0-9][A-Za-z0-9._$%%#\&+=,-]{0,63}$ ]] || die "runin-as: '$prog' is not a plain program name"
  case $mode in run) v=RUN ;; debug) v=DEBUG ;; *) die "runin-as: the mode is run or debug, not '$mode'" ;; esac
  real=$(realpath -e -- "$path" 2>/dev/null) || die "path '$path' does not exist"
  root=$(realpath -e -- "$SD_ACCT_ROOT")
  [[ $real == "$root/user_accounts/$acct" || $real == "$root/group_accounts/$acct" ]] || die "runin-as: '$real' is not the directory of the account '$acct'"
  install -d -m 0700 %(tkdir)s || die "could not make %(tkdir)s"
  tk=$(mktemp %(tkdir)s/t.XXXXXXXXXX) || die "could not make a ticket"
  printf '%%s\n%%s\n' "$acct" "$v $file $prog" > "$tk"
  # S.327: debug's breakpoint hand-over (source path, lines, run-on, token) as lines 3-6, checked as the real helper checks them
  if [[ -n ${10:-} ]]; then
    [[ $mode == debug && ${7} == "$real"/* && ${7} != *..* && ${8} =~ ^([0-9]{1,6}(,[0-9]{1,6}){0,19})?$ && ( ${9} == 0 || ${9} == 1 ) && ${10} =~ ^[a-z]{12}$ ]] \
      || { rm -f -- "$tk"; die "runin-as: the breakpoint hand-over is not one it takes"; }
    printf '%%s\n%%s\n%%s\n%%s\n' "$7" "$8" "$9" "${10}" >> "$tk"
  fi
  cd -- "$real" || die "could not enter $real"
  rc=0
  # SD_SESSION marks a running SD (sd.c refuses to nest); the real helper's env -i clears it with the rest, this keeps SD_CONFIG for the sandbox
  env -u SDTEST_ADMIN -u SD_SESSION SD_RUNIN_TICKET="$tk" %(sys)s/bin/sd "-A$acct" "$v $file $prog" || rc=$?
  rm -f -- "$tk"
  exit "$rc"
fi
if [[ $verb == backup-pack ]]; then
  bash "$REAL" --dry-run "$@" || exit $?
  shift
  exec python3 "$ARCH" pack "$@"
fi
if ! out=$(bash "$REAL" --dry-run "$@" 2>&1); then
  printf '%%s\n' "$out"
  exit 2
fi
case $verb in
  tree-count) exec python3 "$ARCH" count "$2" ;;
  restore-place)
    stage=$(dirname "$(dirname "$4")")
    old=$stage/old.$(basename "$5")
    mv -T -- "$5" "$old" || exit 3
    mv -T -- "$4" "$5" || { mv -T -- "$old" "$5"; exit 3; }
    rm -rf -- "$old"
    echo "sd-elevate: restored $5 ($2:$3) [sandbox: no chown]" ;;
  akpath-set)
    "$SDIDX" -p "$2" "$3" >/dev/null 2>&1
    q=$("$SDIDX" -q "$2" 2>&1)
    if [[ $q == *"Index directory is $3"* ]]; then echo "sd-elevate: index path of $2 is now $3"
    else printf '%%s\n' "$q"; exit 2; fi ;;
  bakdir-set)
    # S.53: the REAL conf_set_backupdir, cut out of the real sd-elevate, on the sandbox's own
    # sd.conf (SD_CONFIG, which the sandbox's sd passes down) - never /etc/sd.conf.
    eval "$(sed -n '/^# BEGIN bakdir_functions/,/^# END bakdir_functions/p' "$REAL")"
    die() { printf 'sd-elevate: REFUSED - %%s\n' "$1" >&2; exit 2; }
    conf_set_backupdir "${SD_CONFIG:?}" "$2" || exit 3
    echo "sd-elevate: BACKUPDIR is now $2 in $SD_CONFIG [sandbox: its own sd.conf]" ;;
  *) echo "sd-elevate (sandbox): checked, pretended: $*" ;;
esac
'''


def run(env, cmd, cwd=None, timeout=900):
    sbx.say("> %s (cwd %s)" % (" ".join(cmd), cwd))
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    out = sbx.ANSI.sub("", p.stdout + p.stderr)
    sbx.say(out[-2500:])
    sbx.say("exit %d" % p.returncode)
    return p.returncode, out


# 12 Nov 26 dm - S.221 (owner, 12 Nov 2026, on how Solo's carried full-screen programs are tested: "Run Core's with --solo").  SDBOX_SOLO=1 makes the sandbox
#   run SD Core for Linux Solo's FULL-SCREEN programs on this tree's kernel, for every suite at once.  Of the full-screen programs (the IDE, CED, the debugger,
#   SP.VIEW, the screen library and toolkit, the tool pages and the home screen) 150 are byte for byte the same in both trees on 12 Nov 26, so a plain run of a
#   suite already tests Solo's code for them; the ones that DIFFER (SOLO_FULLSCREEN, those that are in Solo and are not the same here), the Solo-only routines
#   they call (SOLO_CALLED), Solo's help records and the message texts these programs cite are copied over the sandbox's sdsys before the bootstrap compiles
#   them (the kernel is the same C in both products - solo_swap.py's reasoning, which four suites already use one program at a time).  Solo's WHOLE BASIC
#   cannot be swapped in: 101 programs differ, the compiler and the account programs among them, and on this tree's headers pass 1 fails (measured 12 Nov 26).
#   What is copied is printed, so a log says what was under test.  NOT a Solo install: Solo's installer, its one-account register, its ADMIN and its user
#   units are not here, so a row that tests a planned difference (Switch account, another account, the administrator as sdsys) fails for that reason and is
#   read as such.
SOLO_SD64 = "/home/don/SDCoreProject/SDCore4LinuxSolo/sdb_ai/sd64"
SOLO_FULLSCREEN = ("ced_edit", "debug", "ide", "spview", "tk_aiwall", "tk_help", "tool_ai", "tool_backups", "tool_config", "tool_gates", "tool_home",
                   "tool_menus", "tool_remote", "tool_sessions")
SOLO_CALLED = ("voc_refusal", "voc_guard", "viewlist", "pdf", "setviewer", "tool_viewers")


def solo_into_sandbox(sysd):
    sgpl = os.path.join(SOLO_SD64, "sdsys", "gpl.bp")
    if not os.path.isdir(sgpl):
        sbx.die("sandbox-fromtree: CANNOT RUN - SDBOX_SOLO=1 and there is no %s" % sgpl)
    cgpl = os.path.join(sysd, "gpl.bp")
    swapped, same = [], []
    for name in SOLO_FULLSCREEN + SOLO_CALLED:
        src = os.path.join(sgpl, name)
        if not os.path.isfile(src):
            sbx.die("sandbox-fromtree: CANNOT RUN - SDBOX_SOLO=1 and Solo has no gpl.bp/%s" % name)
        dst = os.path.join(cgpl, name)
        if os.path.exists(dst) and open(src, "rb").read() == open(dst, "rb").read():
            same.append(name)
            continue
        shutil.copyfile(src, dst)
        swapped.append(name)
    # The one Solo-only kernel key these programs ask: K$GLOBAL.SESSION (69, Solo's managed mode: a session signed in with the global password).  This tree's
    # kernel has no key 69 and kernel() of an unknown key ends the program, so in the sandbox the question is answered 0 - which is the true answer here: no
    # sandbox session signs in with a global password.  Said in the log; refused if the text is not there exactly once.
    if "voc_refusal" in swapped:
        sbx.replace_once(os.path.join(cgpl, "voc_refusal"), "if kernel(K$GLOBAL.SESSION, -1) then return 0", "if 0 then return 0",
                         "SDBOX_SOLO: no global session in a sandbox (Solo's kernel key 69 is not this kernel's)")
    # The message texts these programs use: those named in sysmsg(N), and every number of Solo's own blocks (11000-11999, 14000-14999) written in them, since a
    # routine may hand its message number back to its caller (voc_refusal's "return 11008", shown by spview as "[11008] Message not found" until 12 Nov 26).
    cited = set()
    for name in swapped:
        txt = open(os.path.join(sgpl, name), encoding="latin-1").read()
        cited |= set(re.findall(r"sysmsg\((\d+)", txt))
        cited |= set(re.findall(r"\b(1[14]\d{3})\b", txt))
    nmsg = 0
    for n in sorted(cited):
        src = os.path.join(SOLO_SD64, "sdsys", "messages", n)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(sysd, "messages", n))
            nmsg += 1
    nhelp = 0
    shelp = os.path.join(SOLO_SD64, "sdsys", "helptext")
    for name in sorted(os.listdir(shelp)):
        shutil.copyfile(os.path.join(shelp, name), os.path.join(sysd, "helptext", name))
        nhelp += 1
    sbx.say("    SDBOX_SOLO=1: Solo's programs swapped in (%d): %s" % (len(swapped), " ".join(swapped)))
    sbx.say("    SDBOX_SOLO=1: already the same in both trees (%d): %s; %d message texts and %d help records are Solo's" % (len(same), " ".join(same), nmsg, nhelp))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("step", choices=["all", "build", "assemble", "boot", "start", "stop", "sess"])
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--s50", action="store_true", help="point sd-elevate and the archiver at stand-ins")
    a = ap.parse_args()
    root = os.path.abspath(a.dir)
    tree, sysd, conf = os.path.join(root, "tree"), os.path.join(root, "sys"), os.path.join(root, "sd.conf")
    env = dict(os.environ, SD_CONFIG=conf)
    if UID == 0:
        sbx.die("sandbox-fromtree: REFUSED - run it as an ordinary user")
    box = sbx.Box(root, USER)
    box.sys, box.conf = sysd, conf

    if a.step in ("all", "build"):
        if os.path.exists(root) and os.listdir(root):
            sbx.die("sandbox-fromtree: REFUSED - %s is not empty" % root)
        if any(k in sbx.ipcs_keys() for k in sbx.BOX_KEYS):
            sbx.die("sandbox-fromtree: REFUSED - sandbox keys %s exist; stop the old sandbox first" % " ".join(sbx.BOX_KEYS))
        os.makedirs(root, exist_ok=True)
        sbx.build(tree, sbx.SANDBOX_PATCHES + [
            ("gplbld/pcode_bld.py", "SDSYS = '/usr/local/sdsys'", "SDSYS = %r" % sysd, "pcode_bld sdsys")])

    if a.step in ("all", "assemble"):
        patches = [
            ("sdsys/gpl.bp/cproc", "      if system(27) = 0 then           ;* entered as root?\n",
             "$ifdef IS_INSTALL\n      if system(27) = %d then\n$else\n      if system(27) = 0 then           ;* entered as root?\n$endif\n" % UID,
             "install arm grants the sandbox uid"),
            ("sdsys/gpl.bp/cproc", "if downcase(kernel(K$USERNAME, 0)) = 'sdsys' and",
             "if downcase(kernel(K$USERNAME, 0)) = '%s' and" % USER, "the sandbox user plays sdsys"),
            # 1 Nov 26 (S.95): the test is now in two arms of cproc, the local one (12 spaces before the grant) and the ssh one (15), so each is named by the line after it
            ("sdsys/gpl.bp/cproc", "if kernel(K$LOGIN.UID, 'sdsys') = 1 then\n            void kernel(K$ADMINISTRATOR, 1)",
             "if 1 then\n            void kernel(K$ADMINISTRATOR, 1)", "no sdsys login uid"),
            ("sdsys/gpl.bp/cproc", "if kernel(K$LOGIN.UID, 'sdsys') = 1 then\n               void kernel(K$ADMINISTRATOR, 1)",
             "if 1 then\n               void kernel(K$ADMINISTRATOR, 1)", "no sdsys login uid (the ssh arm)"),
            ("sdsys/gpl.bp/bbproc", "if system(27) # 0 then", "if system(27) # %d then" % UID, "bootstrap uid"),
            ("sdsys/gpl.bp/login", "if  not(is_grp_member(lgn.id,'sdusers')) then", "if @false then", "no sdusers group"),
            ("sdsys/gpl.bp/write_install_dicts", "IF SYSTEM(27) # 0 THEN", "IF SYSTEM(27) # %d THEN" % UID, "pass 3 uid"),
        ]
        for rel, old, new, label in patches:
            sbx.replace_once(os.path.join(tree, rel), old, new, "sandbox: " + label)
        # S.323, in every sandbox (with or without --s50): run.in run / debug go to the shim's runin-as, never to this machine's own root helper,
        #   and login's ticket directory is the sandbox's: two levels deep as login asks of /run/sd-runin, one per sandbox (its path's checksum)
        tkdir = "/tmp/sdrt%d" % zlib.crc32(os.path.abspath(root).encode())
        sbx.replace_once(os.path.join(tree, "sdsys", "gpl.bp", "login"), "field(rt.path, '/', 1, 3) = '/run/sd-runin'",
                         "field(rt.path, '/', 1, 3) = '%s'" % tkdir, "sandbox: run.in's ticket directory")
        shim = os.path.join(root, "elevate-shim")
        with open(shim, "w") as f:
            f.write(SHIM % {"tree": tree, "sys": sysd, "root": root, "tkdir": tkdir})
        os.chmod(shim, 0o755)
        sbx.replace_once(os.path.join(tree, "sdsys", "gpl.bp", "cproc"), RUNIN_AS, "bash " + shim + " runin-as", "sandbox: run.in runin-as -> shim")
        if a.s50:
            n = 0
            gpl = os.path.join(tree, "sdsys", "gpl.bp")
            for name in sorted(os.listdir(gpl)):
                p = os.path.join(gpl, name)
                txt = open(p, encoding="latin-1").read()
                if ELEVATE in txt:
                    open(p, "w", encoding="latin-1").write(txt.replace(ELEVATE, "bash " + shim))
                    n += txt.count(ELEVATE)
            sbx.replace_once(os.path.join(tree, "sdsys", "syscom", "accos.h"),
                             "'%s'" % ELEVATE, "'bash %s'" % shim, "s50: accos.h elevate -> shim")
            sbx.replace_once(os.path.join(tree, "sdsys", "syscom", "accos.h"),
                             "'python3 /usr/local/sbin/sd-accarchive'",
                             "'python3 %s'" % os.path.join(tree, "gplbld", "sd-accarchive"), "s50: accos.h archiver")
            sbx.say("    --s50: %d sd-elevate call sites in gpl.bp now run %s" % (n, shim))
        shutil.copytree(os.path.join(tree, "sdsys"), sysd)
        if os.environ.get("SDBOX_SOLO") == "1":
            solo_into_sandbox(sysd)
        open(os.path.join(sysd, "gcat", "$cproc"), "w").close()   # 06 Oct 26: lower case, as config.c looks for it
        open(os.path.join(sysd, "errlog"), "w").close()
        if os.environ.get("SDBOX_NEWVOC_MODS"):     # 16 Oct 26: QM4 item 501, bbproc applies @SDSYS/newvoc.mods in pass 1 (sandbox-oq2.py)
            os.makedirs(os.path.join(sysd, "newvoc.mods"), exist_ok=True)
            with open(os.path.join(sysd, "newvoc.mods", "ZZ.BBPROC.MODS"), "w", encoding="latin-1") as f:
                f.write("X\nbbproc newvoc.mods test entry\n")
        for d in ("bin", "gplsrc", "gplobj", "terminfo"):
            if os.path.isdir(os.path.join(tree, d)):
                shutil.copytree(os.path.join(tree, d), os.path.join(sysd, d), dirs_exist_ok=True)
        # 19 Nov 26 dm - S.262: the tree no longer builds a client library.  The suites that drive the API server through it
        #   (sandbox-qmclient, sandbox-apispin) load the clean-room one, copied here into the sandbox's bin under both names:
        #   SD_CLIENT_LIB names the .so, else the private SDClientLib build.  It is not on GitHub, so a clone may have none; the
        #   copy is then left out and those suites say CANNOT RUN (they test for the file); every other suite needs no client.
        cl = os.environ.get("SD_CLIENT_LIB") or "/home/don/SDCoreProject/SDClientLib/build/sdclilib.so"
        if os.path.isfile(cl):
            for nm in ("sdclilib.so", "libsdcli.so"):
                shutil.copy2(cl, os.path.join(sysd, "bin", nm))
        os.makedirs(os.path.join(sysd, "gplbld"), exist_ok=True)
        shutil.copytree(os.path.join(tree, "gplbld", "FILES_DICTS"), os.path.join(sysd, "gplbld", "FILES_DICTS"))
        for src in ("bbproc", "bcomp", "pathtkn"):
            rc, out = run(env, ["python3", "gplbld/bbcmp.py", sysd, "gpl.bp/" + src, "gpl.bp.out/" + src], cwd=tree)
            if rc != 0:
                sbx.die("sandbox-fromtree: CANNOT RUN - bbcmp of %s failed" % src)
        run(env, ["python3", "gplbld/pcode_bld.py"], cwd=tree)
        for f in ("Makefile", "gpl.src", "terminfo.src"):
            shutil.copy2(os.path.join(tree, f), sysd)
        shutil.copytree(os.path.join(tree, "gplbld", "microcfg"), os.path.join(sysd, "microcfg"))
        for d in ("dumps", "$cred", "batch.jobs"):
            os.makedirs(os.path.join(sysd, d), exist_ok=True)
        with open(os.path.join(sysd, "accounts", "sdsys"), "w") as f:
            f.write("%s\n\nsdsys\n" % sysd)
        # 22 Oct 26 (S.75): a session on a terminal starts in the home screen unless the system default says terminal (the delivered default is menu).  Every pty suite types
        # commands at the prompt, so a sandbox starts at the terminal; sandbox-home.py changes it for its own rows.
        with open(os.path.join(sysd, "start.default"), "w") as f:
            f.write("terminal\n")
        for d in ("user_accounts", "group_accounts"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        with open(conf, "w") as f:
            f.write("[sd]\nSDSYS=%s\nGRPSIZE=4\nNUMUSERS=20\nSORTMEM=4096\nERRLOG=50\nUSRDIR=%s\nGRPDIR=%s\nDUMPDIR=%s\n"
                    % (sysd, os.path.join(root, "user_accounts"), os.path.join(root, "group_accounts"),
                       os.path.join(sysd, "dumps")))

    if a.step in ("all", "boot"):
        sd = os.path.join(sysd, "bin", "sd")
        box.start()
        verdicts = []
        try:
            rc, out = run(env, [sd, "-i"], cwd=sysd)
            verdicts.append(("pass 1 (sd -i)", "Errors in compile" not in out and "Unable to load" not in out
                             and "0 error(s)" in out))
            rc, out = run(env, [sd, "-internal", "SECOND.COMPILE"], cwd=sysd)
            m = re.search(r"Compiled (\d+) program\(s\) with no errors", out)
            # 02 Oct 26 - THE COMPILER'S "is not assigned a value" WARNING IS A FAILURE EVEN AT
            # "0 error(s)": SD Core for Windows found setbakdir including keys.h without int$keys.h
            # so K$ADMINISTRATOR read as an unassigned variable - a warning, 0 errors, a program
            # that fails at run time (its mail 2026-10-02T2100).  The log only PRINTS the last 2500
            # characters, so this reads the whole output.
            unassigned = "is not assigned a value" in out
            verdicts.append(("pass 2 (SECOND.COMPILE) %s%s" % (m.group(0) if m else "- no success line",
                                                                 " BUT a warning says a constant is not assigned a value" if unassigned else ""),
                             m is not None and "Unable to load" not in out and not unassigned))
            rc, out = run(env, [sd, "RUN", "gpl.bp", "write_install_dicts", "NO.PAGE"], cwd=sysd)
            verdicts.append(("pass 3 (write_install_dicts)", re.search(r"^COMPLETE$", out, re.M) is not None
                             and "Unable to load" not in out))
            rc, out = run(env, [sd, "THIRD.COMPILE"], cwd=sysd)
            verdicts.append(("THIRD.COMPILE", "Unable to load" not in out and "rror" not in out))
        finally:
            box.stop()
        sbx.say("\nbootstrap verdicts:")
        for label, ok in verdicts:
            sbx.say("  [%s] %s" % ("PASS" if ok else "FAIL", label))
        if not all(ok for _, ok in verdicts):
            return 1

    if a.step == "start":
        box.start()
    if a.step == "stop":
        box.stop()
    if a.step == "sess":
        if len(a.rest) < 2:
            sbx.die("sandbox-fromtree: sess needs <cwd> and at least one command")
        body = "\nTERM 200,9999\n" + "".join(l + "\n" for l in a.rest[1:]) + "OFF\n"
        # 07 Oct 26: errors="replace" - SD prints a raw field mark (0xFE) when a verb shows a record
        # it was given, and a strict decode killed the session's whole output (PAL-1 D2 witness).
        p = subprocess.run([os.path.join(sysd, "bin", "sd")], input=body, cwd=a.rest[0], env=env,
                           capture_output=True, text=True, errors="replace", timeout=600)
        sbx.say(sbx.ANSI.sub("", p.stdout + p.stderr))
        sbx.say("exit %d" % p.returncode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
