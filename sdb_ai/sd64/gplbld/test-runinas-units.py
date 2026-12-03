#!/usr/bin/env python3
"""test-runinas-units.py - S.322: run.in run / debug as the account's OS identity (account-work-spec P2, P3), held in the source.

    python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-runinas-units.py
    python3 .../test-runinas-units.py --selftest     each mutant below must turn a check red (the live files are not touched)

The owner, 2 Dec 2026: "It is critical that sdsys be able to run programs as other users.  The whole purpose of being able to logto
another user is to be able to test programs as that user.  Same with group accounts".  Agreed with SD Core for Windows the same day
(spec draft 3, P2 and P3): run.in's run and debug start the program in a SEPARATE process whose OS identity is the account's; a group
account's identity is one installer-made no-login user (sdrunin) holding only that account's group.

  H1  sd-elevate dispatches runin-as with five arguments, or nine for debug (S.327), to runin_as
  H2  runin_as: the account is a valid name and not sdsys; file and program are plain words; the mode is run or debug and nothing else
  H3  ...a real run refuses unless sudo's caller is the sdsys user (SUDO_UID equal to sdsys's uid)
  H4  ...the directory must be EXACTLY <root>/user_accounts/<account> or <root>/group_accounts/<account> after realpath
  H5  ...a user account runs as that user (require_sd_user), group sdu_<account>, its own groups (--init-groups)
  H6  ...a group account runs as sdrunin with ONLY sdg_<account> and sdusers as supplementary groups (never --init-groups)
  H7  ...the command is env -i (TERM, HOME, USER, LOGNAME, PATH) + setpriv + sd -A<account> "RUN|DEBUG <file> <program>", exec'd from the
      account's directory: no shell between, nothing typed passed through
  C1  cproc int.runin takes run (two names) and sends run and debug to `sd-elevate runin-as` BEFORE anything of the session changes
      (before the ri.* state is kept and before the directory change), audits begin and end, and says 14198 on a non-zero status
  L1  login: sdrunin, and only it, passes the forced account's membership test by holding the group (K$IN.GROUP)
  I1  the installer makes sdrunin (system, sdusers, nologin, no home) when absent; the uninstaller removes it with sdsys
  D1  dry runs: a program name with a ';', a directory that is not the account's, and the mode 'sh' are each REFUSED before anything else
  K1-K5 (S.327, agreed with SD Core for Windows' T1415) the IDE's breakpoints through run.in debug: cproc sends /idebrk/'s path, lines, run-on and
      a token only for debug and only when the IDE armed it, and reads <account>/.idebrk.<token> back as line numbers only; sd-elevate checks
      the four (path inside the account, ascending numbers, 0 or 1, twelve letters) and writes them as ticket lines 3-6; login checks them again
      and arms the common; the debugger writes ibk.out to ibk.back only when it is set, and the IDE's own arming leaves it empty
  D2  dry runs: a good hand-over is taken; a path outside the account, lines not ascending, a bad token, and a hand-over with run are REFUSED

NOT MEASURED HERE: that the process really runs as the account (whoami) - that is witness-accountwork.py's T9 on an install.
Exit 0 all pass, 1 a check failed, 2 could not run.

START-HISTORY:
3 Dec 26  New (S.322).
3 Dec 26  S.327: H1 and C1 take the debug hand-over; K1-K5, D2 and five mutants.
END-HISTORY
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SD = os.path.normpath(os.path.join(HERE, os.pardir))
REPO = os.path.normpath(os.path.join(SD, os.pardir, os.pardir))
FILES = {
    "elev": os.path.join(HERE, "sd-elevate"),
    "cproc": os.path.join(SD, "sdsys", "gpl.bp", "cproc"),
    "login": os.path.join(SD, "sdsys", "gpl.bp", "login"),
    "inst": os.path.join(REPO, "installsdcore.sh"),
    "del": os.path.join(REPO, "deletesdcore.sh"),
    "debug": os.path.join(SD, "sdsys", "gpl.bp", "debug"),
    "ide": os.path.join(SD, "sdsys", "gpl.bp", "ide"),
    "idebrk": os.path.join(SD, "sdsys", "gpl.bp", "idebrk.h"),
}


def read_all():
    out = {}
    for k, p in FILES.items():
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                out[k] = f.read()
        except OSError:
            return None
    return out


def between(text, a, b):
    i = text.find(a)
    j = text.find(b, i + 1) if i >= 0 else -1
    return text[i:j] if 0 <= i < j else ""


def checks(s, run_dry=True):
    out = []

    def ck(name, ok, detail=""):
        out.append((name, bool(ok), detail))

    el = s["elev"]
    fn = between(el, "# BEGIN runin_as_functions", "# END runin_as_functions")
    disp = between(el, "\n  runin-as)\n", ";;")
    ck("H1 dispatch: runin-as takes five arguments, or nine for debug (the IDE's hand-over, S.327), and calls runin_as with them",
       '[[ $# -eq 5 || ( $# -eq 9 && $5 == debug ) ]] || die' in disp and 'runin_as "$@"' in disp)
    ck("K1 runin_as checks the hand-over before anything starts (debug only; the source path inside the account's directory, no '..'; ascending numbers, "
       "20 at most; run-on 0 or 1; twelve letters) and writes it as ticket lines 3-6",
       '[[ $mode == debug ]] || die "runin-as: a breakpoint hand-over is for debug only"' in fn
       and '[[ $bsrc == "$real"/* && $bsrc =~ ^/[A-Za-z0-9._/$%#\\&+=,-]{1,4000}$ && $bsrc != *..* ]] || die' in fn
       and "[[ $blines =~ ^([0-9]{1,6}(,[0-9]{1,6}){0,19})?$ ]] || die" in fn and '(( 10#$n > last )) || die' in fn
       and "[[ $bgo == 0 || $bgo == 1 ]] || die" in fn and "[[ $btok =~ ^[a-z]{12}$ ]] || die" in fn
       and fn.find('rel=${real#"$root"/}', fn.find('runin_as()')) < fn.find('if [[ -n $btok ]]; then') < fn.find('    "user_accounts/$acct")', fn.find('runin_as()'))
       and "[[ -z $btok ]] || printf '%s\\n%s\\n%s\\n%s\\n' \"$bsrc\" \"$blines\" \"$bgo\" \"$btok\" >> \"$tk\"" in fn, "")
    ck("H2 the account is a valid name and not sdsys; file and program plain words; the mode run or debug only",
       'require_name "account" "$acct"' in fn and '[[ $acct != sdsys ]] || die' in fn
       and fn.count("=~ ^[A-Za-z0-9][A-Za-z0-9._$%#\\&+=-]{0,63}$ ]] || die") == 2   # 3 Dec 26: record ids in any case, no space, quote, ';' or ',' (S.331)
       and re.search(r"case \$mode in\s*\n\s*run\)\s+verb=RUN ;;\s*\n\s*debug\) verb=DEBUG ;;\s*\n\s*\*\) die", fn) is not None)
    ck("H3 a real run is refused unless sudo's caller is the sdsys user",
       re.search(r'if \[\[ \$DRY -ne 1 \]\]; then\s*\n\s*suid=\$\{SUDO_UID:-\}\s*\n\s*sdsys_uid_v=\$\(id -u sdsys', fn) is not None
       and '[[ -n $suid && $suid == "$sdsys_uid_v" ]] || die' in fn)
    ck("H4 the directory is exactly the account's: resolve_in_accounts_root, then user_accounts/<account> or group_accounts/<account>, else refused",
       'resolve_in_accounts_root "$path"' in fn and '"user_accounts/$acct")' in fn and '"group_accounts/$acct")' in fn
       and re.search(r'\n    \*\)\n      die "runin-as: .\$real. is not the directory', fn) is not None)
    ua = between(fn, '"user_accounts/$acct")', ";;")
    ga = between(fn, '"group_accounts/$acct")', ";;")
    ck("H5 a user account: require_sd_user, the user itself, group sdu_<account>, --init-groups",
       'require_sd_user "$acct"' in ua and "user=$acct" in ua and "group=sdu_$acct" in ua and "gopts=(--init-groups)" in ua)
    ck("H6 a group account: sdrunin, group sdg_<account> (shared: sdusers), supplementary ONLY sdg_<account> and sdusers",
       "user=sdrunin" in ga and "group=sdg_$acct" in ga and 'gopts=("--groups=sdg_$acct,sdusers")' in ga and "init-groups" not in ga)
    ck("H7 env -i with TERM, HOME, USER, LOGNAME and PATH only, setpriv, then sd -A<account> \"VERB file program\", exec'd in the account's directory",
       "cmd=(env -i)" in fn and '"HOME=$real" "USER=$user" "LOGNAME=$user" "PATH=' in fn
       and '"$sp" "--reuid=$user" "--regid=$group" "${gopts[@]}" -- "$SD_SYS_ROOT_REAL/bin/sd" "-A$acct" "$verb $file $prog")' in fn
       and 'cd -- "$real" || die' in fn and "eval" not in fn and "bash -c" not in fn and "sh -c" not in fn
       # 3 Dec 26: the one sentence is admitted by a root-written ticket in /run/sd-runin (login's batch.permitted), removed when the program ends
       and "install -d -o root -g root -m 0755 /run/sd-runin" in fn and "tk=$(mktemp /run/sd-runin/t.XXXXXXXXXX)" in fn
       and "printf '%s\\n%s\\n' \"$acct\" \"$verb $file $prog\" > \"$tk\"" in fn and 'cmd=("${cmd[0]}" "${cmd[1]}" "SD_RUNIN_TICKET=$tk" "${cmd[@]:2}")' in fn and fn.find('cmd=(env -i)') >= 0
       and '"${cmd[@]}" || rc=$?' in fn and 'rm -f -- "$tk"' in fn and 'exit "$rc"' in fn)
    lgb = between(s["login"], "\nbatch.permitted:", "*  ONE TOKEN, NO ARGUMENTS")
    ck("L2 login admits a command-line sentence by ticket only from /run/sd-runin/t.<alnum>, naming this account and exactly this sentence, RUN or DEBUG",
       "rt.path = env('SD_RUNIN_TICKET')" in lgb and "field(rt.path, '/', 1, 3) = '/run/sd-runin'" in lgb and "rt.name[1, 2] = 't.'" in lgb
       and "if downcase(rt.l1) = downcase(initial.account) and rt.l2 = batch.command then" in lgb
       and "if field(rt.l2, ' ', 1) = 'RUN' or field(rt.l2, ' ', 1) = 'DEBUG' then" in lgb and "end else\n            close rt.f" in lgb)

    cp = s["cproc"]
    ri = between(cp, "\nint.runin:", "\nri.own.words:")
    i_run = ri.find("   if ri.cmd = 'run' or ri.cmd = 'debug' then")
    i_keep = ri.find("   ri.path = ospath('', os$cwd)")
    i_cd = ri.find("   if not(ospath(acc.rec, OS$CD)) then")
    blk = ri[i_run:i_keep] if 0 <= i_run < i_keep else ""
    ck("C1 int.runin: run takes two names; run and debug go to sd-elevate runin-as before the session's state is kept or its directory changed; "
       "begin and end audited; 14198 on a non-zero status; the branch returns",
       "      case ri.cmd = 'run'" in ri and 0 <= i_run < i_keep < i_cd
       and "os.execute \"sudo -n /usr/local/sbin/sd-elevate runin-as '\" : ri.acct : \"' '\" : acc.rec : \"' '\" : ri.file : \"' '\" : ri.prog : \"' \" : ri.cmd : ri.brk" in blk
       and "' as=account')" in blk and "' as=account status=' : ri.status)" in blk and "display sysmsg(14198, ri.acct, ri.status)" in blk
       and "(14198, ri.acct, ri.status)   ;* run.in: the program in account %1 ended with status %2\n      return\n   end\n" in blk, "")
    ck("K2 cproc: the hand-over is built only for debug and only when the IDE armed /idebrk/, from whole numbers and a path with no quote; the file is read "
       "back as line numbers only, ibk.out and LIVE then, and deleted; nothing came back is IDLE",
       "      if ri.cmd = 'debug' and ibk.mode + 0 = IBK.K.ARMED then" in blk and "if ri.bn matches '1N0N' then" in blk
       and "not(index(ibk.path, \"'\", 1))" in blk and "ri.back = acc.rec : @ds : '.idebrk.' : ri.tok" in blk
       and "ibk.mode = IBK.K.IDLE" in blk and "if ri.bl matches '1N0N' then ri.bo<-1> = ri.bl + 0" in blk
       and blk.find("ibk.out = ri.bo") < blk.find("ibk.mode = IBK.K.LIVE") and "deleteseq ri.back else null" in blk
       and "$include idebrk.h" in cp, "")
    lg = s["login"]
    rb = between(lg, "\nrunin.debug.brk:", "\nbatch.permitted:")
    ck("K3 login: lines 3-6 of a DEBUG ticket arm /idebrk/ only when every one passes again (a path from '/', no '..', run-on 0 or 1, twelve letters, "
       "ascending numbers, 20 at most); ibk.back is the account's directory's .idebrk.<token>",
       "if field(rt.l2, ' ', 1) = 'DEBUG' and rt.l6 # '' then gosub runin.debug.brk" in lg and "$include idebrk.h" in lg
       and "rt.ok = (rt.l3[1, 1] = '/' and not(index(rt.l3, '..', 1)) and rt.l5 matches '1N' and len(rt.l6) = 12)" in rb
       and "if rt.l5 > 1 then rt.ok = @false" in rb and "if rt.n + 0 > rt.last and rt.i <= 20 then" in rb
       and rb.find("   if rt.ok then\n      ibk.path = rt.l3") > 0 and "ibk.back = ospath('', OS$CWD) : @ds : '.idebrk.' : rt.l6" in rb
       and rb.find("ibk.mode = IBK.K.ARMED") > rb.find("ibk.back ="), "")
    dbs = between(s["debug"], "\nibk.sync:", "\nibk.say:")
    ck("K4 the debugger writes ibk.out's lines to ibk.back only when it is set (a status is a failure: nothing written)",
       "if ibk.back # '' then" in dbs and "openseq ibk.back overwrite to ib.f else ib.ok = (status() = 0)" in dbs
       and "writeseq ib.o<ib.i> to ib.f else null" in dbs and "            close ib.f" in dbs, "")
    ck("K5 the common has ibk.back last, and the IDE's own arming empties it (an in-process debug writes no file)",
       "ibk.alt,\n                   ibk.back" in s["idebrk"] and "ibk.back = ''" in between(s["ide"], "\nbk.arm:", "\nbk.take:"), "")
    ck("L1 login: the forced account's membership test passes sdrunin, and only it, when the process holds the group",
       "if  not(is_grp_member(lgn.id,acc.rec<ACC$GROUP>)) and not(lgn.id = 'sdrunin' and kernel(K$IN.GROUP, acc.rec<ACC$GROUP>)) then" in lg
       and lg.count("kernel(K$IN.GROUP") == 1)
    ck("I1 the installer makes sdrunin (system, group sdusers, nologin, no home) when absent; the uninstaller removes it in the DELETE path",
       "sudo useradd --system -g sdusers -G sdusers --shell /usr/sbin/nologin --home-dir /nonexistent --no-create-home sdrunin" in s["inst"]
       and "if ! getent passwd sdrunin &>/dev/null; then" in s["inst"]
       and re.search(r"if id sdrunin &>/dev/null; then\s*\n\s*sudo userdel sdrunin", s["del"]) is not None)

    if run_dry:
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "user_accounts", "zzu"))
            os.makedirs(os.path.join(root, "group_accounts", "zzg"))
            env = dict(os.environ, SD_ACCT_ROOT=root)

            def dry(*args):
                r = subprocess.run(["bash", FILES["elev"], "--dry-run", "runin-as"] + list(args), env=env, capture_output=True, text=True, timeout=60)
                return r.returncode, r.stdout + r.stderr
            r1 = dry("zzu", os.path.join(root, "user_accounts", "zzu"), "bp", "a;b", "run")
            r2 = dry("zzg", os.path.join(root, "user_accounts", "zzu"), "bp", "hello", "run")
            r3 = dry("zzu", os.path.join(root, "user_accounts", "zzu"), "bp", "hello", "sh")
            ck("D1 dry runs refuse a program name with ';', a directory that is not the account's, and the mode sh",
               r1[0] != 0 and "not a plain program name" in r1[1] and r2[0] != 0 and "is not the directory of the account 'zzg'" in r2[1]
               and r3[0] != 0 and "the mode is run or debug" in r3[1], repr((r1, r2, r3)))
            ua = os.path.join(root, "user_accounts", "zzu")
            g1 = dry("zzu", ua, "bp", "hello", "debug", ua + "/bp/hello", "2,4", "1", "abcdefghijkl")
            g2 = dry("zzu", ua, "bp", "hello", "debug", os.path.join(root, "group_accounts", "zzg", "bp", "hello"), "2", "1", "abcdefghijkl")
            g3 = dry("zzu", ua, "bp", "hello", "debug", ua + "/bp/hello", "4,2", "1", "abcdefghijkl")
            g4 = dry("zzu", ua, "bp", "hello", "debug", ua + "/bp/hello", "2", "1", "abc;def")
            g5 = dry("zzu", ua, "bp", "hello", "run", ua + "/bp/hello", "2", "1", "abcdefghijkl")
            # the good one passes the hand-over checks and goes on to the account's own (this machine has no Linux user zzu: that is the refusal it reaches)
            ck("D2 dry runs: a good debug hand-over passes its checks; a path outside the account, lines not ascending, a bad token, and a hand-over with run are refused",
               "user 'zzu' does not exist" in g1[1] and g2[0] != 0 and "source path" in g2[1] and g3[0] != 0 and "not ascending" in g3[1] and g4[0] != 0 and "token" in g4[1]
               and g5[0] != 0, repr((g1, g2, g3, g4, g5)))
    return out


MUTANTS = [
    ("the mode takes anything", "elev", "    *) die \"runin-as: the mode is run or debug, not '$mode'\" ;;", "    *) verb=$mode ;;"),
    ("a group account keeps sdrunin's other groups", "elev", 'gopts=("--groups=sdg_$acct,sdusers")', "gopts=(--init-groups)"),
    ("any caller may run it", "elev", '[[ -n $suid && $suid == "$sdsys_uid_v" ]] || die', '[[ -n $suid ]] || die'),
    ("the run is in-process again", "cproc", "   if ri.cmd = 'run' or ri.cmd = 'debug' then\n", "   if 0 then\n"),
    ("everybody passes by holding a group", "login", "not(lgn.id = 'sdrunin' and kernel(K$IN.GROUP", "not(kernel(K$IN.GROUP"),
    ("S.327: a hand-over path outside the account is taken", "elev", '[[ $bsrc == "$real"/* && ', '[[ '),
    ("S.327: the hand-over is built for run too", "cproc", "      if ri.cmd = 'debug' and ibk.mode + 0 = IBK.K.ARMED then", "      if ibk.mode + 0 = IBK.K.ARMED then"),
    ("S.327: anything read back is taken", "cproc", "if ri.bl matches '1N0N' then ri.bo<-1> = ri.bl + 0", "ri.bo<-1> = ri.bl"),
    ("S.327: login arms the common unchecked", "login", "   if rt.ok then\n      ibk.path = rt.l3", "   if 1 then\n      ibk.path = rt.l3"),
    ("S.327: the IDE's own debug writes a file too", "ide", "                  ibk.back = ''", "                  null"),
]


def main():
    s = read_all()
    if s is None:
        print("test-runinas-units: CANNOT RUN - a file could not be read")
        return 2
    if "--selftest" in sys.argv:
        missed = 0
        for label, key, old, new in MUTANTS:
            if s[key].count(old) != 1:
                print("  [CANNOT] %s: the text occurs %d times" % (label, s[key].count(old)))
                missed += 1
                continue
            m = dict(s)
            m[key] = s[key].replace(old, new, 1)
            bad = [n for n, ok, d in checks(m, run_dry=False) if not ok]
            if bad:
                print("  [PASS] mutant caught: %s  <- %s" % (label, bad[0][:60]))
            else:
                print("  [FAIL] MUTANT NOT CAUGHT: %s" % label)
                missed += 1
        print("test-runinas-units --selftest: %d mutants, %d missed" % (len(MUTANTS), missed))
        return 1 if missed else 0
    res = checks(s)
    nf = 0
    for n, ok, d in res:
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", n, ("   <- " + d[:300]) if (d and not ok) else ""))
        nf += 0 if ok else 1
    print("test-runinas-units: %d checks, %d failed" % (len(res), nf))
    return 1 if nf else 0


if __name__ == "__main__":
    sys.exit(main())
