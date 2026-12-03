#!/usr/bin/env python3
"""Unit test for gplbld/ssh-forcecommand.sh, SD Core for Linux.

Written 10 Sep 26 for PRE_RELEASE 13.

WHAT IT IS FOR.  ssh-forcecommand.sh edits sshd_config, the most lock-out-
sensitive file this project touches.  Its safety rests on four things: it writes
a byte-stable, exactly-reversible fenced block; it REFUSES a customised config
rather than stomping it; it validates a candidate with sshd -t BEFORE the live
file changes and never corrupts the live file; and it refuses to write at all
when it cannot validate.  This drives all four against a scratch sshd_config and
a stub sshd, so no root and no real ssh server are needed.

THE TWO HALVES MATTER EQUALLY (CLAUDE.md).  The REFUSE rows are the point; the
ALLOW/round-trip rows are the control, because a script that refused everything
would pass every REFUSE row and be useless.  The run REFUSES ITS OWN NULL CASE
at the end if either half is empty or the helper is missing, rather than
reporting 0 of 0 as a pass.

20 Sep 26 - S.29 PART 3 ADDS THE ROUTE ARM, AND ONE ROW HERE MEASURES sshd
ITSELF.  The block now has three arms and the narrow "Match Group
sdusers,!sdsys,!sdssh" one has to come FIRST, because sshd takes the first
obtained value for a keyword; get the order wrong and every SD account still
reaches sd, so the route words go back to being bookkeeping and nothing in the
transcript says so.  Two kinds of row cover it:

  * STRUCTURE rows read the written block - three arms, the narrow one before
    the general one, forwarding shut on the narrow one.  They test OUR string.
  * THE ORDER row asks the REAL sshd on this machine which of two identical
    Match arms wins, with a throwaway host key and no root.  It tests the
    ASSUMPTION the block is built on, which our own string cannot.  Where
    there is no sshd or no ssh-keygen it reports SKIP and is counted and
    printed as a skip - never as a pass.

17 Nov 26 (S.62 LC3): five STRUCTURE rows for the key arm (sdsshnokey, PubkeyAuthentication no) - one arm, one keyword, after the
sdsys arm and before the Match Group sdusers arms.  What the real sshd does with it is test-sshd-sdsys.py, section KEY.

3 Dec 26 (S.332): two rows in 13b - --not-local-only reads sshd -T back: exit 1 while sshd would still listen on loopback alone, exit 0 with
the addresses printed once it listens beyond it.

30 Nov 26 (S.315): rows 13b drive the local-only drop-in (--local-only, --not-local-only, --local-only-state) against a
scratch config that Includes "<config>.d/*.conf", with the stub's -T answer as sshd's view; rows 14c ask the REAL sshd.
The three ORDER rows now compare keywords without case: OpenSSH 10.2 (Ubuntu 26.04) prints them in lower case, and the
rows failed there on the committed code too.

And --refuse, the mode the refusal arm runs, is driven directly: it must exit
non-zero, name the user, and take its wording from the message file rather than
carry a copy.  A row drives it with the message file missing too, because a
refusal that fails open when it cannot find its text is not a refusal.
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, "ssh-forcecommand.sh")
MESSAGES = os.path.abspath(os.path.join(HERE, os.pardir, "sdsys", "messages"))
END_MARKER = "# --- END SD ssh-only model ---"
NARROW_ARM = "Match Group sdusers,!sdsys,!sdssh User *,!root"     # 7 Nov 26 S.157: root is in sdusers, and named out
GENERAL_ARM = "Match Group sdusers,!sdsys User *,!root"
SFTP_PATH = "/usr/local/sdsys/bin/sd-sftp"                         # S.242 stage 2: the helper's SFTP_CMD default

# A stub sshd: `sshd -t -f FILE`.  Exits 0, or 1 when STUB_FAIL=1, so the
# rollback path can be driven without a config sshd would genuinely reject.
# 30 Nov 26 (S.315): `sshd -T` prints STUB_T (printf %b), the effective
# configuration --local-only reads its listen addresses from.
STUB_SSHD = """#!/bin/bash
if [ "$1" = -T ]; then printf '%b' "${STUB_T:-}"; fi
exit ${STUB_FAIL:-0}
"""
LOOPBACK_T = "port 22\\nlistenaddress 127.0.0.1:22\\nlistenaddress [::1]:22\\n"
LOCAL_ONLY_NAME = "zz-sd-local-only.conf"

PRISTINE = """# a perfectly ordinary sshd_config
Port 22
PermitRootLogin prohibit-password
Subsystem sftp /usr/lib/openssh/sftp-server
"""

results = []  # (kind, desc, ok)  kind in {"allow","refuse","state","order"}
skipped = []  # (desc, why) - printed, counted, never scored as a pass


def record(kind, desc, ok):
    results.append((kind, desc, ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {kind:6} {desc}")


def skip(desc, why):
    skipped.append((desc, why))
    print(f"  [SKIP] {'order':6} {desc}: {why}")


def run(mode, config, *, sshd, force_cmd=None, stub_fail=False,
        refuse_bin=None, msg_dir=None, stub_t=None):
    env = dict(os.environ)
    if stub_t is not None:
        env["STUB_T"] = stub_t
    env["SD_SSHD_CONFIG"] = config
    env["SD_SSHD_BIN"] = sshd            # set => authoritative (empty => none)
    env["SD_SSH_FORCECOMMAND"] = force_cmd if force_cmd is not None else sshd
    # 20 Sep 26 - the refusal arm's command must exist for --install to write
    # the block, so it defaults to the same stub the other target does.
    env["SD_SSH_REFUSE_BIN"] = refuse_bin if refuse_bin is not None else sshd
    if msg_dir is not None:
        env["SD_MESSAGE_DIR"] = msg_dir
    if stub_fail:
        env["STUB_FAIL"] = "1"
    p = subprocess.run(["bash", HELPER, mode], capture_output=True, text=True, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def arm_order(text):
    """Line numbers of the narrow and the general Match arm, or (None, None).

    Line-based, because GENERAL_ARM is a PREFIX of NARROW_ARM - a substring
    search for the general arm finds the narrow one and the ordering row would
    compare a line with itself and pass whatever the block said.
    """
    narrow = general = None
    for i, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if stripped == NARROW_ARM and narrow is None:
            narrow = i
        elif stripped == GENERAL_ARM and general is None:
            general = i
    return narrow, general


def read(path):
    with open(path) as f:
        return f.read()


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def main():
    if not os.path.exists(HELPER):
        print(f"REFUSING - helper not found at {HELPER}", file=sys.stderr)
        return 2

    print(f"driving {HELPER} against scratch configs as uid {os.getuid()}\n")

    tmp = tempfile.mkdtemp(prefix="sd-sshfc-")
    stub = os.path.join(tmp, "sshd")
    write(stub, STUB_SSHD)
    os.chmod(stub, 0o755)

    cfg = os.path.join(tmp, "sshd_config")

    # 1. Pristine config: --install appends the block and reports success.
    write(cfg, PRISTINE)
    code, out = run("--install", cfg, sshd=stub)
    record("allow", "install into a pristine config succeeds",
           code == 0 and END_MARKER in read(cfg))
    record("state", "backup sshd_config.before-sd was created",
           os.path.exists(cfg + ".before-sd"))
    record("state", "the ForceCommand line is present",
           "ForceCommand" in read(cfg) and "Match Group sdusers,!sdsys" in read(cfg))
    record("state", "sdsys is denied network login in the block",
           "Match User sdsys" in read(cfg) and "DenyUsers sdsys" in read(cfg))

    # 1b. 20 Sep 26 (S.29 part 3): the route arm, and its ORDER.  The narrow
    #     arm has to precede the general one or sshd's first-obtained-value
    #     rule hands every SD account the sd ForceCommand and the sdssh route
    #     enforces nothing.  Both line numbers are required to exist: a block
    #     missing an arm must FAIL here, not compare None with None.
    narrow, general = arm_order(read(cfg))
    record("state", "the block carries the no-sdssh arm and the general arm",
           narrow is not None and general is not None)
    record("state", "the no-sdssh arm comes FIRST (sshd takes the first value)",
           narrow is not None and general is not None and narrow < general)
    record("state", "the no-sdssh arm's ForceCommand is --refuse, not sd",
           f"ForceCommand {stub} --refuse" in read(cfg))
    for directive in ("AllowTcpForwarding no", "AllowStreamLocalForwarding no",
                      "AllowAgentForwarding no", "PermitTunnel no"):
        record("state", f"no ssh route also means no tunnel: {directive}",
               directive in read(cfg))

    # 1c. 15 Nov 26 (S.242 stage 2): the sftp subsystem line.  It belongs to the
    #     ORDINARY arm only - not the sdsys arm (the administrator gets no
    #     transfer door) and not the refusal arm (no ssh route, no transfer) -
    #     and there is exactly one.  The arm is cut out line by line, because
    #     the general arm's header is a prefix of the narrow one's.
    sftp_line = f"    Subsystem sftp {SFTP_PATH}"
    arms = {}
    cur = None
    for ln in read(cfg).splitlines():
        if ln.startswith("Match "):
            cur = ln.strip()
            arms[cur] = []
        elif cur is not None and ln == END_MARKER:
            cur = None
        elif cur is not None:
            arms[cur].append(ln)
    in_block = read(cfg).split("# --- BEGIN SD", 1)[1]
    record("state", "exactly one Subsystem line in the block (the machine's own is outside it)",
           sum(1 for ln in in_block.splitlines() if ln.lstrip().startswith("Subsystem")) == 1)
    record("state", "the ordinary arm carries Subsystem sftp with the name sd recognises",
           sftp_line in arms.get(GENERAL_ARM, []))
    record("state", "the refusal arm carries no Subsystem line",
           not any(ln.lstrip().startswith("Subsystem") for ln in arms.get(NARROW_ARM, ["Subsystem"])))
    record("state", "the sdsys arm carries no Subsystem line",
           not any(ln.lstrip().startswith("Subsystem") for ln in arms.get("Match User sdsys", ["Subsystem"])))
    record("state", "the machine's own global Subsystem line is left alone",
           "Subsystem sftp /usr/lib/openssh/sftp-server" in read(cfg).split("# --- BEGIN SD")[0])

    # 1d. 17 Nov 26 (S.62 LC3): the key arm.  Exactly the header and ONE keyword, PubkeyAuthentication no, written after the sdsys arm and
    #     before both Match Group sdusers arms, root and sdsys named out.  The REAL sshd's answer for members and non-members is
    #     test-sshd-sdsys.py's section KEY; these rows hold OUR string.
    key_hdr = "Match Group sdsshnokey User *,!root,!sdsys"
    blk_lines = in_block.splitlines()
    key_at = [i for i, ln in enumerate(blk_lines) if ln.strip() == key_hdr]
    sdsys_at = [i for i, ln in enumerate(blk_lines) if ln.strip() == "Match User sdsys"]
    narrow_at = [i for i, ln in enumerate(blk_lines) if ln.strip() == NARROW_ARM]
    record("state", "S.62 LC3: the block has exactly one key arm, 'Match Group sdsshnokey User *,!root,!sdsys'", len(key_at) == 1)
    record("state", "S.62 LC3: the key arm sets PubkeyAuthentication no and nothing else",
           arms.get(key_hdr) == ["    PubkeyAuthentication no"])
    record("state", "S.62 LC3: the key arm comes after the sdsys arm and before the refusal arm and the general arm",
           len(key_at) == 1 and len(sdsys_at) == 1 and len(narrow_at) == 1 and sdsys_at[0] < key_at[0] < narrow_at[0])
    record("state", "S.62 LC3: no other line of the block says PubkeyAuthentication for anybody but sdsys (the closed sdsys arm says none)",
           sum(1 for ln in blk_lines if "PubkeyAuthentication" in ln) == 1)
    record("state", "S.62 LC3: --check prints the key arm (the instrument shows what it would write)",
           key_hdr in run("--check", cfg, sshd=stub)[1])

    # 2. Idempotent: a second install does not stack a second block.
    code, out = run("--install", cfg, sshd=stub)
    record("allow", "a second install is idempotent (exactly one block)",
           code == 0 and read(cfg).count(END_MARKER) == 1)

    # 3. Exact inverse: remove returns the file to byte-for-byte the original.
    code, out = run("--remove", cfg, sshd=stub)
    record("allow", "remove succeeds", code == 0)
    record("state", "remove restores the config byte-for-byte",
           read(cfg) == PRISTINE)

    # 4. Remove when there is no block: nothing to do, still exit 0.
    code, out = run("--remove", cfg, sshd=stub)
    record("allow", "remove with no block present is a clean no-op", code == 0)

    # 5. Conflict: an existing ForceCommand is the admin's policy -> REFUSE.
    write(cfg, PRISTINE + "ForceCommand /usr/bin/tmux\n")
    before = read(cfg)
    code, out = run("--install", cfg, sshd=stub)
    record("refuse", "install refuses when a ForceCommand already exists", code == 2)
    record("state", "the refused config is left untouched", read(cfg) == before)

    # 6. Conflict: an existing Match rule naming an SD group -> REFUSE.
    write(cfg, PRISTINE + "Match Group sdusers\n    X11Forwarding yes\n")
    code, out = run("--install", cfg, sshd=stub)
    record("refuse", "install refuses a pre-existing Match rule naming an SD group",
           code == 2)

    # 6b. 18 Sep 26 (S.28): a pre-existing DenyUsers sdsys says the same thing
    #    the block says, so it is NOT a conflict - install proceeds, and the
    #    block is still written exactly once.
    write(cfg, PRISTINE + "DenyUsers sdsys\n")
    code, out = run("--install", cfg, sshd=stub)
    record("allow", "install proceeds past a matching pre-existing DenyUsers sdsys",
           code == 0 and read(cfg).count(END_MARKER) == 1)

    # 7. Control: a benign connection restriction is NOT a conflict.  Guards
    #    against over-refusing, which would make the feature unusable on any
    #    machine whose admin set AllowGroups for unrelated reasons.
    write(cfg, PRISTINE + "AllowGroups sdusers sdadmin staff\n")
    code, out = run("--install", cfg, sshd=stub)
    record("allow", "install proceeds past an unrelated AllowGroups line",
           code == 0 and END_MARKER in read(cfg))

    # 8. sshd -t rejects the candidate: FAIL, and the live file is untouched.
    write(cfg, PRISTINE)
    before = read(cfg)
    code, out = run("--install", cfg, sshd=stub, stub_fail=True)
    record("refuse", "install fails when sshd -t rejects the candidate", code == 1)
    record("state", "a rejected candidate never reaches the live config",
           read(cfg) == before and END_MARKER not in read(cfg))

    # 9. No sshd to validate with: REFUSE rather than write blind.
    write(cfg, PRISTINE)
    before = read(cfg)
    code, out = run("--install", cfg, sshd="")   # empty => none found
    record("refuse", "install refuses when no sshd can validate the result", code == 2)
    record("state", "nothing is written when validation is impossible",
           read(cfg) == before)

    # 10. ForceCommand target missing: refuse to point at an absent sd.
    write(cfg, PRISTINE)
    code, out = run("--install", cfg, sshd=stub,
                    force_cmd=os.path.join(tmp, "no-such-sd"))
    record("refuse", "install refuses to write a ForceCommand to a missing sd",
           code == 2)

    # 11. 20 Sep 26 - the same rule for the refusal arm's command.  A block
    #     naming a command that is not there closes the connection with no
    #     explanation, so a withdrawn ssh route is indistinguishable from a
    #     broken install.
    write(cfg, PRISTINE)
    before = read(cfg)
    code, out = run("--install", cfg, sshd=stub,
                    refuse_bin=os.path.join(tmp, "no-such-refusal"))
    record("refuse", "install refuses to point the no-sdssh arm at a missing command",
           code == 2)
    record("state", "and nothing is written in that case", read(cfg) == before)

    # 12. --refuse itself: the mode an ssh login without the route actually
    #     runs.  Non-zero exit, the user named, the wording taken from the
    #     message file.  The repository's own sdsys/messages is used, so a row
    #     here fails if 10074 is ever deleted or reworded past recognition.
    if os.path.isfile(os.path.join(MESSAGES, "10074")):
        env_user = os.environ.get("USER") or str(os.getuid())
        p = subprocess.run(["bash", HELPER, "--refuse"], capture_output=True,
                           text=True, env={**os.environ, "SD_MESSAGE_DIR": MESSAGES})
        said = (p.stdout or "") + (p.stderr or "")
        record("refuse", "--refuse exits non-zero", p.returncode != 0)
        record("state", "--refuse says 10074's words",
               "is not permitted to reach SD over ssh" in said)
        record("state", "--refuse names the user in place of %1",
               env_user in said and "%1" not in said)
        record("state", "--refuse says nothing on stdout (stderr is the channel)",
               (p.stdout or "") == "")
    else:
        skip("--refuse reads message 10074", f"no 10074 under {MESSAGES}")

    # 13. --refuse with no readable message file STILL refuses.  A refusal that
    #     falls open when it cannot find its text is not a refusal, and this is
    #     the row that would catch it.
    p = subprocess.run(["bash", HELPER, "--refuse"], capture_output=True, text=True,
                       env={**os.environ, "SD_MESSAGE_DIR": os.path.join(tmp, "no-such-dir")})
    said = (p.stdout or "") + (p.stderr or "")
    record("refuse", "--refuse still exits non-zero with the message file missing",
           p.returncode != 0)
    record("state", "and it names the file it could not read",
           os.path.join(tmp, "no-such-dir", "10074") in said)

    # 13b. 30 Nov 26 (S.315, owner "Yes, like Windows"): THE LOCAL-ONLY DROP-IN.  A scratch config that
    #      Includes "<config>.d/*.conf" is the helper's stand-in for /etc/ssh/sshd_config; the stub's -T
    #      answer is what sshd would make of the whole configuration.
    lcfg = os.path.join(tmp, "lo_config")
    ldir = lcfg + ".d"
    lfile = os.path.join(ldir, LOCAL_ONLY_NAME)
    write(lcfg, f"Include {ldir}/*.conf\n" + PRISTINE)
    code, out = run("--local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T)
    body = read(lfile) if os.path.exists(lfile) else ""
    listens = [ln for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
    record("allow", "--local-only writes SD's drop-in and exits 0 when sshd says loopback only",
           code == 0 and listens == ["ListenAddress 127.0.0.1", "ListenAddress ::1"])
    record("state", "the drop-in is mode 0644", os.path.exists(lfile) and (os.stat(lfile).st_mode & 0o777) == 0o644)
    record("state", "it prints what sshd -T says it will listen on", "127.0.0.1:22 [::1]:22" in out)
    _, st = run("--local-only-state", lcfg, sshd=stub)
    record("state", "--local-only-state says yes while it is there", st.strip() == "local-only: yes")
    code, _ = run("--remove", lcfg, sshd=stub)
    record("state", "--remove (the uninstaller's) leaves the drop-in: nothing is opened on the way out",
           code == 0 and os.path.exists(lfile))
    code, out = run("--not-local-only", lcfg, sshd=stub)
    _, st = run("--local-only-state", lcfg, sshd=stub)
    record("allow", "--not-local-only takes it out, and the state says no",
           code == 0 and not os.path.exists(lfile) and st.strip() == "local-only: no")
    code, out = run("--not-local-only", lcfg, sshd=stub)
    record("state", "--not-local-only with nothing there exits 0 and says so", code == 0 and "nothing to take out" in out)
    # 3 Dec 26 (S.334, Windows' 453): with no file of SD's it still reads sshd -T back: the administrator's own loopback-only ListenAddress fails.
    code, out = run("--not-local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T)
    record("refuse", "S.334: --not-local-only with no SD file fails when sshd -T says loopback only (the administrator's own ListenAddress), changing nothing",
           code == 1 and "nothing to take out" in out and "still listens on this computer only" in out and not os.path.exists(lfile))
    # 3 Dec 26 (S.332): --not-local-only reads sshd -T back, and fails when sshd would still listen on loopback alone.
    run("--local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T)
    code, out = run("--not-local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T)
    record("refuse", "S.332: --not-local-only fails when sshd -T still says loopback only (another ListenAddress of the administrator's)",
           code == 1 and "still listens on this computer only" in out)
    run("--local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T)
    code, out = run("--not-local-only", lcfg, sshd=stub, stub_t="port 22\\nlistenaddress 0.0.0.0:22\\nlistenaddress [::]:22\\n")
    record("allow", "S.332: --not-local-only exits 0 and prints where sshd -T says it now listens (beyond loopback)",
           code == 0 and not os.path.exists(lfile) and "sshd -T listens   0.0.0.0:22 [::]:22" in out)
    code, out = run("--local-only", lcfg, sshd=stub,
                    stub_t=LOOPBACK_T + "listenaddress 0.0.0.0:22\\n")
    record("refuse", "another ListenAddress keeps sshd reachable: --local-only fails and takes its file out again",
           code == 1 and not os.path.exists(lfile) and "reachable from other computers" in out)
    code, out = run("--local-only", lcfg, sshd=stub, stub_t="port 22\\n")
    record("refuse", "sshd -T names no address: --local-only fails and takes its file out again",
           code == 1 and not os.path.exists(lfile))
    code, out = run("--local-only", lcfg, sshd=stub, stub_t=LOOPBACK_T, stub_fail=True)
    record("refuse", "sshd -t rejects the configuration with the drop-in: fails, file taken out",
           code == 1 and not os.path.exists(lfile))
    ncfg = os.path.join(tmp, "noinc_config")
    write(ncfg, PRISTINE)
    code, out = run("--local-only", ncfg, sshd=stub, stub_t=LOOPBACK_T)
    record("refuse", "a config that does not Include the drop-in directory: REFUSED (exit 2), nothing written",
           code == 2 and not os.path.exists(os.path.join(ncfg + ".d", LOCAL_ONLY_NAME)) and "does not Include" in out)
    code, out = run("--local-only", lcfg, sshd="", stub_t=LOOPBACK_T)
    record("refuse", "no sshd to check with: REFUSED (exit 2), nothing written", code == 2 and not os.path.exists(lfile))

    # 14. THE ORDER ROW: the real sshd on this machine, not our own string.
    #     Two identical Match arms with different ForceCommands; whichever the
    #     server reports is the rule the block is built on.  Match User, not
    #     Match Group, because a unit test cannot create Linux groups - the
    #     keyword-precedence rule is the same either way.
    real_sshd = None
    for cand in ("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"):
        if os.access(cand, os.X_OK):
            real_sshd = cand
            break
    keygen = subprocess.run(["sh", "-c", "command -v ssh-keygen"],
                            capture_output=True, text=True).stdout.strip()
    if real_sshd and keygen:
        hostkey = os.path.join(tmp, "orderkey")
        kg = subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostkey],
                            capture_output=True, text=True)
        if kg.returncode != 0:
            skip("sshd takes the FIRST matching arm's ForceCommand",
                 "ssh-keygen could not make a throwaway host key")
        else:
            who = os.environ.get("USER") or subprocess.run(
                ["id", "-un"], capture_output=True, text=True).stdout.strip()
            probe = os.path.join(tmp, "order.conf")
            write(probe, f"HostKey {hostkey}\n"
                         f"Match User {who}\n    ForceCommand /bin/sd-first\n"
                         f"Match User {who}\n    ForceCommand /bin/sd-second\n")
            q = subprocess.run([real_sshd, "-T", "-f", probe,
                                "-C", f"user={who},host=h,addr=127.0.0.1"],
                               capture_output=True, text=True)
            lines = [ln.strip() for ln in (q.stdout or "").splitlines()
                     if ln.strip().lower().startswith("forcecommand ")]
            if q.returncode != 0 or not lines:
                skip("sshd takes the FIRST matching arm's ForceCommand",
                     f"{real_sshd} -T did not report a ForceCommand: "
                     f"{(q.stderr or '').strip()[:120] or 'no output'}")
            else:
                print(f"  ({real_sshd} -T reported: {lines[0]})")
                record("order", "sshd takes the FIRST matching arm's ForceCommand",
                       lines[0].lower() == "forcecommand /bin/sd-first")   # 30 Nov 26: OpenSSH 10.2 prints keywords in lower case

            # 14b. S.242 stage 2, the assumption under the Subsystem line: a Subsystem
            #      inside a Match arm is ACCEPTED by this sshd (-t exits 0) and, for a
            #      user the arm matches, REPLACES the global line, while a user it does
            #      not match keeps the global one.  Match User again, for the same reason
            #      as above; the second probe names a user that is not this one.
            sub = os.path.join(tmp, "subsys.conf")
            write(sub, f"HostKey {hostkey}\n"
                       "Subsystem sftp /usr/lib/openssh/sftp-server\n"
                       f"Match User {who}\n    ForceCommand /bin/sd-first\n"
                       f"    Subsystem sftp {SFTP_PATH}\n")
            t = subprocess.run([real_sshd, "-t", "-f", sub], capture_output=True, text=True)
            record("order", "this sshd accepts a Subsystem line inside a Match arm (-t)",
                   t.returncode == 0)

            def subsystem_for(user):
                r = subprocess.run([real_sshd, "-T", "-f", sub, "-C", f"user={user},host=h,addr=127.0.0.1"],
                                   capture_output=True, text=True)
                got = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.lower().startswith("subsystem ")]
                return r.returncode, got
            rc_in, got_in = subsystem_for(who)
            rc_out, got_out = subsystem_for(who + "-not-a-user")
            print(f"  (-T for {who}: {got_in}; for another user: {got_out})")
            record("order", "a matching user's Subsystem is the arm's, not the global one",
                   rc_in == 0 and [g.lower() for g in got_in] == [f"subsystem sftp {SFTP_PATH}".lower()])
            record("order", "a user the arm does not match keeps the global Subsystem line",
                   rc_out == 0 and [g.lower() for g in got_out] == ["subsystem sftp /usr/lib/openssh/sftp-server"])

            # 14c. 30 Nov 26 (S.315): what the REAL sshd makes of SD's local-only drop-in.  ListenAddress adds
            #      up across every line, so the drop-in alone gives loopback only and one more line anywhere
            #      keeps sshd reachable - which --local-only must see from sshd -T, not from its own file.
            rcfg = os.path.join(tmp, "real_lo")
            write(rcfg, f"Include {rcfg}.d/*.conf\nHostKey {hostkey}\n")
            code, out = run("--local-only", rcfg, sshd=real_sshd)
            record("order", "with SD's drop-in the real sshd -T says loopback only, and --local-only exits 0",
                   code == 0 and "127.0.0.1:22" in out and "0.0.0.0" not in out)
            write(rcfg, f"Include {rcfg}.d/*.conf\nHostKey {hostkey}\nListenAddress 0.0.0.0\n")
            code, out = run("--local-only", rcfg, sshd=real_sshd)
            record("order", "the real sshd adds sshd_config's own ListenAddress to the drop-in's, and --local-only refuses that",
                   code == 1 and "0.0.0.0:22" in out and not os.path.exists(os.path.join(rcfg + ".d", LOCAL_ONLY_NAME)))
    else:
        skip("sshd takes the FIRST matching arm's ForceCommand",
             "no sshd binary and/or no ssh-keygen on this machine")

    # ---- tally + null-case refusal --------------------------------------
    print()
    n_allow = sum(1 for k, _, _ in results if k == "allow")
    n_refuse = sum(1 for k, _, _ in results if k == "refuse")
    passed = sum(1 for _, _, ok in results if ok)
    failed = len(results) - passed

    if n_allow == 0:
        print("REFUSING - no ALLOW rows ran; nothing proved the helper writes at all",
              file=sys.stderr)
        return 2
    if n_refuse == 0:
        print("REFUSING - no REFUSE rows ran; nothing tested the safety refusals",
              file=sys.stderr)
        return 2

    print(f"{passed} passed, {failed} failed, {len(skipped)} skipped "
          f"({n_refuse} refusals, {n_allow} writes, "
          f"{len(results) - n_allow - n_refuse} state/order checks)")

    # 20 Sep 26 - A SKIP IS PRINTED AGAIN AT THE END, not buried mid-transcript.
    # The order row is the only one that can skip, and it is the one whose
    # absence a reader must not mistake for a pass.
    if skipped:
        print("skipped (NOT passed):")
        for desc, why in skipped:
            print(f"  {desc}: {why}")

    if failed:
        print("\nfailures:", file=sys.stderr)
        for kind, desc, ok in results:
            if not ok:
                print(f"  [{kind}] {desc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
