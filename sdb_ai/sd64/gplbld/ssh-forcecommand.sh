#!/bin/bash
#
# ssh-forcecommand.sh - the ssh half of the SD boundary for SD Core for Linux.
#
# START-HISTORY:
# 03 Dec 26 dm S.334 (Windows' 453): --not-local-only reads sshd -T back when SD's local-only file is absent too, and fails when the administrator's own
#              ListenAddress keeps sshd on loopback alone (it changes nothing there); remote.ssh on and the installer's "local and remote" then say so.
# 03 Dec 26 dm S.337 (comments only): --local-only is also what remote.ssh off runs for an ssh server SD installed (Windows' 439, audit D8).
# 03 Dec 26 dm S.332 (audit D1): --not-local-only reads the result back from sshd -T and fails when sshd would still listen on loopback alone, so remote.ssh
#           on (which now also runs where no firewall is active) never reports a door opened that is not.
# 30 Nov 26 dm S.315 (owner, 30 Nov 2026, on local-only ssh: "Yes, like Windows" - SD Core for Windows scopes only an ssh server SD installed to 127.0.0.1):
#           --local-only writes SD's own drop-in sshd_config.d/zz-sd-local-only.conf (ListenAddress 127.0.0.1 and ::1), checks with sshd -t and sshd -T that
#           sshd would then listen on loopback only (another ListenAddress anywhere in the configuration would keep it reachable: the file is taken out and it
#           fails), restarts the listener (ssh.socket where Ubuntu activates sshd from it, else ssh.service) and reads what is listening.  --not-local-only
#           takes the file out (remote.ssh on); --local-only-state reports it.  --remove does NOT take it out: the uninstaller leaves an ssh server SD installed
#           listening on this computer only, as Windows' uninstaller leaves its rule ("an uninstaller must not open a network port on a machine on its way out").
# 18 Nov 26 dm S.267: --refuse runs /usr/local/bin/sd-sdsys instead of refusing when the requested command is exactly sd-sdsys (a listed user reaching SDSYS from
#           this computer; the root helper behind the wrapper decides, and refuses everyone else).  No change to the block sshd is given.
# 17 Nov 26 dm S.62 (LC3, the owner's decision of 17 Nov 2026: key sign-in is off as delivered for the accounts SD makes, and the administrator turns it on per account): a
#           fourth arm, "Match Group sdsshnokey User *,!root,!sdsys" with "PubkeyAuthentication no" and nothing else, written directly AFTER the sdsys arm and BEFORE the two
#           Match Group sdusers arms.  create.account puts a Linux user it MAKES in sdsshnokey; modify.account <name> ssh-key-on / ssh-key-off take it out and put it back.  A user
#           who is not in the group (an attached user, the installing user, root, sdsys, anyone outside sdusers) gets from sshd exactly what it got before: no other arm of the
#           block sets PubkeyAuthentication for them.  See "KEY SIGN-IN" below.
# 15 Nov 26 dm S.242 stage 2: the ordinary Match arm also writes "Subsystem sftp $SFTP_CMD" (a name sd recognises; nothing need exist there), so an sftp client reaches sd through the arm's ForceCommand.  Not in the sdsys or the refusal arm.  Kernel side: stage 3.
# 07 Nov 26 dm S.162: validate() makes /run/sshd (root, 0755) when it is missing, as Debian's unit does: on a socket-activated ssh `sshd -t` failed without it.
# 07 Nov 26 dm S.157: both Match Group arms end "User *,!root", so root's ssh is the machine's own again (root is in sdusers; see "ROOT IS NAMED OUT").
# 02 Nov 26 dm S.106 (owner, 2 Nov 2026: "remove the authenticator from both local and remote logins, we will depend on just password authentication for this release").  THE
#           AUTHENTICATOR CODE IS GONE.  The OPEN sdsys arm is now password authentication alone: AuthenticationMethods password, PasswordAuthentication yes, KbdInteractive no, and
#           every other keyword as before (no key, host-based or GSSAPI route, no authorized_keys file, three tries, every kind of forwarding shut, a tty, ForceCommand into sd);
#           verify_open no longer wants UsePAM.  --open-sdsys / --close-sdsys write no PAM line; --open-local / --close-local / --local-state are gone.  A LEGACY open arm
#           (keyboard-interactive, an older dev install's) is written CLOSED by --install, and --install, --open-sdsys, --close-sdsys and --remove take out the PAM fences that
#           install put in sshd's file and the console services' files (the fence-stripping code stays for that and for nothing else).  The sdsys door is shut as delivered.
# 02 Nov 26 dm S.101 stage C (withdrawn by S.106; the authenticator code at the console; the owner made the console's code opt-in the same day).  A SECOND PAM fence, the module's session line
#           that writes the login marker, goes directly after the file's "session ... pam_loginuid.so" line (the marker is named by the session id pam_loginuid sets);
#           --open-sdsys now writes both fences into /etc/pam.d/sshd and refuses a file with no pam_loginuid session line.  New modes --open-local / --close-local /
#           --local-state put both fences, with the module's "local" word, into login and each display manager whose file exists (gdm-password, lightdm, sddm; never
#           common-*); every file is made before any is written, one that cannot take the lines refuses the whole run.  --remove takes the console fences out too.
# 02 Nov 26 dm S.105 (owner, 2 Nov 2026: Fedora support taken out): comments only; the ssh/sshd unit loop
#           and the PAM fence are unchanged, both serve Debian and Ubuntu.
# 01 Nov 26 dm S.95 stage 2b (remote sdsys over ssh; the owner's rulings and the Opus review are in .claude/plan-s95-remote-sdsys.md).  THE sdsys ARM HAS TWO FORMS.  CLOSED (as
#           ever, and what an install writes): "Match User sdsys / DenyUsers sdsys".  OPEN: a Match User sdsys arm that sets EVERY keyword itself - keyboard-interactive only (the
#           code, then the password, both through sshd's PAM stack), no password, key, host-based or GSSAPI route, no authorized_keys file, three tries, every kind of forwarding
#           shut, no ~/.ssh/rc, a tty, and ForceCommand into sd.  It must set every keyword the later arms set, because there is no group named sdsys on a machine, so the
#           "!sdsys" in the two Match Group arms never keeps the user sdsys out of them and any keyword the sdsys arm leaves out is taken from the refusal arm (ForceCommand
#           --refuse included).  --open-sdsys puts the two fenced lines in /etc/pam.d/sshd (above its first auth line; never common-auth, which login, su and sudo share), writes
#           the open arm, and READS THE RESULT BACK from sshd itself (sshd -T -C user=sdsys): it refuses, and puts both files back as they were, if sshd would give sdsys anything
#           else than the arm says - an Include or an earlier Match block sets a keyword first, UsePAM is off, a DenyUsers names sdsys, an AllowUsers / AllowGroups leaves it out.
#           --close-sdsys writes the closed arm back (the PAM lines stay: harmless while the arm is closed); --install keeps whichever form is there; --remove takes both
#           fences out, the sshd block first.  --sdsys-state prints the form.  NOTE the Allow* trap in the description below has it BACKWARDS in one sentence: OpenSSH 10.5's
#           sshd_config(5) says AllowUsers is not consulted for a user DenyUsers names; the real trap is an AllowUsers / AllowGroups that leaves sdsys OUT, which shuts the open arm.
# 20 Sep 26 dm S.29 part 3: THE BLOCK NOW READS sdssh, AND THIS SCRIPT IS ALSO
#           THE REFUSAL.  Parts 1 and 2 made sdssh membership the ssh route and
#           gave MODIFY.ACCOUNT the words to change it; nothing read the group,
#           so NONE was reported and not enforced.  A third Match arm, written
#           FIRST so sshd's first-obtained-value rule picks it, sends an sdusers
#           member who is not in sdssh to "--refuse" instead of to sd, and shuts
#           the forwarding channels for that arm so "no ssh route" also means no
#           tunnel.  --refuse prints message 10074 and exits 1.
# 18 Sep 26 dm TEARDOWN (S.28).  The sdadmin split is gone: every sdusers
#           member is forced into sd over ssh, and the sdsys OS account is
#           denied network login outright - SDSYS is entered only from a local
#           session (W.6).
# 10 Sep 26 dm  Written for PRE_RELEASE 13, the owner's ruling of 9 Sep 2026: a
#               STANDARD account does not get a real login shell, the tier is a
#               BOUNDARY, and SD writes sshd_config to hold it.  Mechanism ruled
#               the same day: a fenced "Match Group sdusers,!sdadmin" block that
#               ForceCommands every non-administrator SD account into sd.
# END-HISTORY
#
# START-DESCRIPTION:
#
# WHAT THE BLOCK IS NOW.  Four arms: sdsys is denied network login outright,
# a Linux user SD made is not offered key sign-in unless the administrator
# turned it on, an SD account WITHOUT the ssh route is refused as soon as it
# connects, and every other SD account is ForceCommanded into sd.
#
#     Match User sdsys
#         DenyUsers sdsys
#     Match Group sdsshnokey User *,!root,!sdsys                (17 Nov 26, S.62 LC3)
#         PubkeyAuthentication no
#     Match Group sdusers,!sdsys,!sdssh
#         ForceCommand /usr/local/sbin/ssh-forcecommand --refuse
#         AllowTcpForwarding no
#         AllowStreamLocalForwarding no
#         AllowAgentForwarding no
#         PermitTunnel no
#     Match Group sdusers,!sdsys
#         ForceCommand /usr/local/sdsys/bin/sd
#         Subsystem sftp /usr/local/sdsys/bin/sd-sftp       (S.242 stage 2; see SFTP_CMD)
#
# MEMBERSHIP OF sdssh IS THE ssh ROUTE (S.29, the owner's ruling of 18/19 Sep
# 2026 relayed by the port).  CREATE.ACCOUNT joins the group by default and
# MODIFY.ACCOUNT <acc> SSH|API|BOTH|NONE takes it away and gives it back; this
# block is what makes those words mean something at the door.
#
# ORDER IS LOAD-BEARING AND IT IS THE ONE THING TO GET WRONG HERE.  sshd uses
# the FIRST obtained value for a keyword, so the narrow ,!sdssh arm must come
# BEFORE the general arm or every SD account gets sd and the route is bookkeeping
# again.  The two arms are mutually exclusive in intent but not in sshd's
# matching: both match a non-member, and only the order parts them.
#
# KEY SIGN-IN (17 Nov 26, S.62 LC3; the owner: key sign-in is forbidden as
# delivered and is a documented loosening for the administrator, and ONLY THE
# ACCOUNTS SD ITSELF MADE lose it - a Linux user who existed before SD keeps the
# keys it set up outside SD).  Membership of sdsshnokey means "this Linux user
# may NOT sign in with a key"; the arm sets PubkeyAuthentication no and nothing
# else, so a member still signs in with its password and every other setting it
# has comes from where it came before.  WHY A DENY GROUP HERE, when the route
# groups are allow groups: an allow group for keys ("Match Group sdusers,
# !sdsshkey") would take keys away from every member of sdusers that is not in
# it - the installing user and every attached user, on a server that may allow
# no password sign-in at all - which is the lock-out the owner was shown and
# declined.  The price is the deny group's: if the group is missing or the
# machine cannot read it, sshd matches nobody and keys are offered as the
# machine's own settings say.  sd-elevate will not delete the group, and only a
# user with SD's "SD account" stamp can be put in it.  WHERE IT GOES: directly
# after the sdsys arm.  sshd takes the first value of a keyword; no other arm of
# this block sets PubkeyAuthentication for anybody but sdsys (whose own arm,
# first, sets it no when open), so the arm decides the keyword for its members,
# and for everybody else nothing in the block changes.  root and sdsys are named
# out, so the arm is harmless for them even if they were ever in the group.
# WHAT IT CANNOT WIN AGAINST: a Match block of the administrator's own that sshd
# reads first (sshd_config.d drop-ins come first on Debian and Ubuntu) and that
# sets PubkeyAuthentication yes for the same user - that is the administrator's
# policy, and the first value wins.
#
# AN ALLOW GROUP, SO A MISSING sdssh REFUSES EVERY SD ACCOUNT rather than
# admitting every one: !sdssh matches when the group does not exist.  That is
# the direction part 1 chose on the port's objection (a deny group fails OPEN),
# and it is why sd-elevate will not delete sdssh.  It is not a login lock-out:
# root and non-SD users are untouched, and the refused account is told why.
#
# AND THE REFUSAL ARM SHUTS FORWARDING, which ForceCommand alone does not.
# ForceCommand replaces the command; it leaves -L, -R, -D, agent forwarding and
# PermitTunnel working, so without those four lines an account with NO ssh route
# could still open a tunnel through this host.  "No route" has to mean no route.
#
# SDSYS IS DENIED AT sshd, NOT LEFT TO SD ALONE.  CPROC and LOGIN both refuse a
# non-local sdsys session (W.6, the SSH_CONNECTION/SSH_TTY test), but a real
# login shell on the sdsys OS account would still be a remote shell on the
# administrator account - so sshd denies it first, and SD's own gates are the
# second half of the door.
#
# ROOT IS NAMED OUT OF BOTH Match Group ARMS (7 Nov 26, S.157).  The installer puts root in sdusers (`usermod -a -G sdusers root`,
# from upstream) and sd-elevate puts it in every sdu_<user> group, so "root is not in sdusers" was never true and the refusal arm
# caught root: "root is not permitted to reach SD over ssh" on a server whose own sshd permits root (the owner, on an RC1 install).
# "User *,!root" on each arm leaves root's ssh to the machine's own settings (PermitRootLogin), which is what this block always
# meant to do.  The owner chose this after being warned it is looser than what SD did by accident ("Yes, exclude root").
#
# WHY ForceCommand AND NOT AllowGroups.  AllowGroups decides who may AUTHENTICATE
# and locks everyone out if its group is empty or misnamed - the port's sharpest
# lock-out.  ForceCommand cannot lock anyone out of authentication: it only
# changes WHAT RUNS once an SD user is in.  DenyUsers for the one account is the
# smallest possible deny list, and the only one that can exist after the
# teardown.
#
# THE ONE THING THIS BLOCK CANNOT WIN AGAINST: sshd processes DenyUsers before
# AllowUsers, so a pre-existing "AllowUsers sdsys" (or an AllowGroups that
# includes sdsys) lets sdsys authenticate regardless.  The helper does not
# police Allow* directives - they are the administrator's own policy.  SD's
# second half of the door (CPROC and LOGIN refuse a non-local sdsys session,
# W.6) still holds.
#
# NOTHING HERE IS DISTRIBUTION-SPECIFIC, deliberately (Debian and Ubuntu are the
# supported distributions since S.105, 2 Nov 26).  /etc/ssh/sshd_config is the
# universal OpenSSH path on Linux; the sshd_config.d drop-in directory is not
# used.  The sshd binary is discovered rather than assumed, and the service is
# reloaded under both the "ssh" unit name and the "sshd" alias that Debian's
# openssh-server also ships.
#
# LOCK-OUT-SENSITIVE, so three rules are not optional:
#   1. A candidate file is validated with `sshd -t -f` BEFORE it replaces the
#      live config - the live file is never in a bad state even momentarily.
#   2. If no sshd binary can be found to validate with, it REFUSES rather than
#      writing an unchecked config.  No verdict from a check that did not run.
#   3. The original is copied to sshd_config.before-sd once, so there is always
#      a hand path back.
#
# INSTRUMENT RULE.  It prints the resolved config path, the resolved sshd used
# for validation, the ForceCommand target, and the exact block; it reports the
# block's presence BEFORE and AFTER; and --install confirms the block is really
# in the file before claiming success, so a write that silently did nothing
# fails rather than passes.
#
#   ssh-forcecommand.sh --check     print what it would do, touch nothing, no root
#   ssh-forcecommand.sh --install   write the block, validate, reload sshd
#   ssh-forcecommand.sh --remove    take SD's block back out, validate, reload
#   ssh-forcecommand.sh --refuse    the refusal arm's ForceCommand: say 10074, exit 1
#   ssh-forcecommand.sh --local-only        SD's drop-in: sshd listens on 127.0.0.1 and ::1 only (the installer; remote.ssh off)
#   ssh-forcecommand.sh --not-local-only    take that drop-in out again (remote.ssh on)
#   ssh-forcecommand.sh --local-only-state  print "local-only: yes" or "local-only: no"
#
# THE LOCAL-ONLY DROP-IN (S.315) is the one file this script writes in sshd_config.d, and only for an ssh server
# the installer itself installed: with "local ssh access only", and by remote.ssh off (S.337).  ListenAddress is the one keyword sshd ADDS UP from
# every line rather than taking the first, so a drop-in narrows the addresses only while no other line names
# one; --local-only asks sshd -T what the whole configuration comes to and refuses anything but loopback.
#
# Exit 0 done (or nothing to do), 1 failed (and --refuse), 2 refused.
#
# WHY --refuse LIVES HERE rather than in a second installed file: the policy and
# the refusal it implies are one decision, and the installer already puts this
# script at /usr/local/sbin/ssh-forcecommand, root:root 0755, before the block is
# written.  A second file would be a second thing to install, a second thing to
# get the mode of, and a second thing for a later session to find.
#
# ***--refuse READS THE MESSAGE FILE; IT DOES NOT CARRY A COPY OF THE TEXT.***
# /usr/local/sdsys/messages/10074 is the one source, world-readable, with %1
# replaced by the login name - so the wording an ssh user sees and the wording an
# SD session sees cannot drift.  If the file cannot be read it STILL REFUSES,
# naming the file it wanted: a refusal that fails open is not a refusal.
#
# TESTING SURFACE.  Point SD_SSHD_CONFIG at a scratch file and SD_SSHD_BIN at a
# stub to drive --install/--remove with no root and no real sshd; that is what
# gplbld/test-ssh-forcecommand.py drives.  SD_SSH_REFUSE_BIN names the command
# the refusal arm points at and SD_MESSAGE_DIR the directory --refuse reads
# 10074 from.  When SD_SSHD_CONFIG is left at the real /etc/ssh/sshd_config, root
# is required and the service is reloaded; with it overridden, neither happens.
#
# END-DESCRIPTION
#

set -uo pipefail

PROG=${0##*/}

# ---------------------------------------------------------------- configuration

# The config we edit.  Overridable only for the test harness; the real path is
# the default and the only one that triggers the root check and the reload.
CONFIG=${SD_SSHD_CONFIG:-/etc/ssh/sshd_config}
REAL_CONFIG=/etc/ssh/sshd_config
BACKUP="$CONFIG.before-sd"

# S.95 stage 2b (S.106: LEGACY).  The PAM stack of sshd, where an older dev install asked for the authenticator code (fenced lines).  Nothing writes them now; these names are
# only for taking them out.  Overridable for the test only, like the config; the real paths are the default and the only ones that want root.
REAL_PAM_FILE=/etc/pam.d/sshd
# A run against a scratch sshd_config must never reach the real PAM file: without SD_PAM_SSHD it gets a scratch name beside the config (which is not there, so a mode that
# needs it says so).
if [[ -n ${SD_PAM_SSHD:-} ]]; then PAM_FILE=$SD_PAM_SSHD
elif [[ $CONFIG == "$REAL_CONFIG" ]]; then PAM_FILE=$REAL_PAM_FILE
else PAM_FILE="$CONFIG.pam"
fi
PAM_BACKUP="$PAM_FILE.before-sd"
PAM_BEGIN='# --- BEGIN SD sdsys authenticator code (S.95) - do not edit within this fence ---'
PAM_END='# --- END SD sdsys authenticator code ---'
# S.101 stage C.  The second fence: the module's SESSION line, which writes the login marker cproc and sd-elevate look for.  It goes directly AFTER the file's own
# "session ... pam_loginuid.so" line (the marker is named by the kernel session id, which pam_loginuid sets), so it cannot sit in the auth fence above the first auth line.
PAMS_BEGIN='# --- BEGIN SD sdsys login marker (S.101) - do not edit within this fence ---'
PAMS_END='# --- END SD sdsys login marker ---'
# The console services an older install put fences into (S.106: only taken out now): the text console and the display managers, each only when its file exists; never common-auth or common-session, which su and sudo
# share.  Overridable for the test like the sshd PAM file; a run against a scratch sshd_config never reaches the real directory.
LOCAL_SERVICES=(login gdm-password lightdm sddm)
REAL_PAM_DIR=/etc/pam.d
if [[ -n ${SD_PAM_DIR:-} ]]; then PAM_DIR=$SD_PAM_DIR
elif [[ $CONFIG == "$REAL_CONFIG" ]]; then PAM_DIR=$REAL_PAM_DIR
else PAM_DIR="$CONFIG.pam.d"
fi
# The form of the sdsys arm block_lines writes: closed (DenyUsers) or open (the keywords below).  Set by the mode that is run.
SDSYS_MODE=closed
# S.315.  SD's local-only drop-in.  Beside a scratch config (the test) it is "$CONFIG.d/<name>", which that config must Include,
# so a run against a scratch file never reaches the real directory.
LOCAL_ONLY_NAME=zz-sd-local-only.conf
if [[ $CONFIG == "$REAL_CONFIG" ]]; then LOCAL_ONLY_FILE=/etc/ssh/sshd_config.d/$LOCAL_ONLY_NAME
else LOCAL_ONLY_FILE="$CONFIG.d/$LOCAL_ONLY_NAME"
fi
LOCAL_ONLY_DIR=${LOCAL_ONLY_FILE%/*}
# The connection sshd -T is asked about: the user, and a documentation address (192.0.2.0/24) that no Match Address of an administrator's names.
EFFECTIVE_SPEC="user=sdsys,host=sdcheck,addr=192.0.2.1"

# Where the installed sd is.  installsdcore.sh installs it here regardless of
# distribution, and symlinks /usr/local/bin/sd to it.  The canonical target is
# used so the block does not depend on PATH at ssh-login time.
SD_BIN=${SD_SSH_FORCECOMMAND:-/usr/local/sdsys/bin/sd}

# S.242 stage 2 (file transfer): the name the ordinary arm gives the sftp subsystem.  Nothing need exist at this path: the arm's ForceCommand
# replaces the subsystem, so sd runs and is handed this exact string as SSH_ORIGINAL_COMMAND, which is how it knows an sftp request from a login
# (measured 14 Nov 26, OpenSSH 10.5).  Only the ordinary arm carries it: the sdsys arm and the refusal arm get no transfer door, and the
# machine's own global Subsystem line is left alone (a Match-scoped line overrides it for the matching users only, measured the same day).
# It stays off until the administrator sets XFER and turns an account's switch on; sd refuses every other request for it.
SFTP_CMD=${SD_SSH_SFTP_CMD:-/usr/local/sdsys/bin/sd-sftp}

# 17 Nov 26 (S.62 LC3): the group whose members are not offered key sign-in.  A fixed name, never taken from the environment: the installer makes it, sd-elevate
# addgroup puts only a stamped SD user in it (create.account, modify.account <name> ssh-key-off) and never deletes it.
NOKEY_GROUP=sdsshnokey

# Where the refusal arm's command lives - this same script, as the installer
# puts it (installsdcore.sh installs gplbld/ssh-forcecommand.sh there before it
# writes the block).  Named rather than derived from $0 on purpose: the block
# must carry the INSTALLED path, and $0 is the repository copy when the
# installer or the unit test runs it from gplbld/.
REFUSE_BIN=${SD_SSH_REFUSE_BIN:-/usr/local/sbin/ssh-forcecommand}

# 18 Nov 26 (S.267): the wrapper `ssh -t <user>@localhost sd-sdsys` is handed to from the refusal arm.  A fixed path, never from the environment.
SDSYS_LOCAL_WRAPPER=/usr/local/bin/sd-sdsys

# Where --refuse reads message 10074 from.  The installed message directory,
# world-readable, is the single source of the wording.
MSG_DIR=${SD_MESSAGE_DIR:-/usr/local/sdsys/messages}

# Fence markers.  Comments, so they are inert to sshd; exactly these strings are
# matched on removal, so re-running replaces our block rather than stacking.
BEGIN='# --- BEGIN SD ssh-only model (PRE_RELEASE 13) - do not edit within this fence ---'
END='# --- END SD ssh-only model ---'

# ------------------------------------------------------------------- utilities

say()  { printf '%s: %s\n' "$PROG" "$1"; }
fail() { printf '%s: FAILED - %s\n'  "$PROG" "$1" >&2; exit 1; }
die()  { printf '%s: REFUSED - %s\n' "$PROG" "$1" >&2; exit 2; }

# Find an sshd to validate with.  REFUSE rather than skip validation: an
# unchecked sshd_config is the lock-out this whole script exists to avoid.
# If SD_SSHD_BIN is set it is authoritative - exactly that binary, or nothing -
# which both lets the installer pin it and lets the test drive the "no sshd
# found" refusal by setting it empty.
find_sshd() {
  local c
  if [[ -n ${SD_SSHD_BIN+set} ]]; then
    [[ -n $SD_SSHD_BIN && -x $SD_SSHD_BIN ]] && { printf '%s' "$SD_SSHD_BIN"; return 0; }
    return 1
  fi
  for c in /usr/sbin/sshd /usr/bin/sshd /sbin/sshd; do
    [[ -x $c ]] && { printf '%s' "$c"; return 0; }
  done
  c=$(command -v sshd 2>/dev/null) && [[ -n $c ]] && { printf '%s' "$c"; return 0; }
  return 1
}

# The block, as one list so the writer and the test agree on it.  The ,!sdssh
# arm is SECOND on purpose - sshd takes the first obtained value for a keyword,
# so the narrow arm has to precede the general one (see the description).
# The sdsys arm, in its two forms.  The OPEN form sets every keyword the two Match Group arms below set (and then some): see the 01 Nov 26 note in the history.
sdsys_arm_lines() {
  if [[ $SDSYS_MODE == open ]]; then
    printf '%s\n' \
      "Match User sdsys" \
      "    AuthenticationMethods password" \
      "    KbdInteractiveAuthentication no" \
      "    PasswordAuthentication yes" \
      "    PubkeyAuthentication no" \
      "    HostbasedAuthentication no" \
      "    GSSAPIAuthentication no" \
      "    AuthorizedKeysFile none" \
      "    MaxAuthTries 3" \
      "    DisableForwarding yes" \
      "    X11Forwarding no" \
      "    AllowAgentForwarding no" \
      "    AllowTcpForwarding no" \
      "    AllowStreamLocalForwarding no" \
      "    PermitTunnel no" \
      "    PermitUserRC no" \
      "    PermitTTY yes" \
      "    ForceCommand $SD_BIN"
  else
    printf '%s\n' \
      "Match User sdsys" \
      "    DenyUsers sdsys"
  fi
}

# 17 Nov 26 (S.62 LC3): the key arm sits between the sdsys arm and the two Match Group sdusers arms.  It sets ONE keyword; see "KEY SIGN-IN" above.
block_lines() {
  printf '%s\n' "$BEGIN"
  sdsys_arm_lines
  printf '%s\n' \
    "Match Group $NOKEY_GROUP User *,!root,!sdsys" \
    "    PubkeyAuthentication no" \
    "Match Group sdusers,!sdsys,!sdssh User *,!root" \
    "    ForceCommand $REFUSE_BIN --refuse" \
    "    AllowTcpForwarding no" \
    "    AllowStreamLocalForwarding no" \
    "    AllowAgentForwarding no" \
    "    PermitTunnel no" \
    "Match Group sdusers,!sdsys User *,!root" \
    "    ForceCommand $SD_BIN" \
    "    Subsystem sftp $SFTP_CMD" \
    "$END"
}

# --refuse: what the sdssh-less arm runs.  Message 10074 with %1 replaced by the
# login name, on stderr (stdout of a ForceCommand can be consumed by a client
# that asked for a command), and a non-zero exit so the ssh client reports
# failure rather than a clean session that did nothing.
#
# IT REFUSES WHETHER OR NOT IT CAN READ THE MESSAGE.  The exit code is the
# refusal; the text is a courtesy.  Naming the missing file is what turns "ssh
# closed with a blank error" into something an administrator can act on.
refuse_now() {
  local who=${USER:-$(id -un 2>/dev/null)} msg=$MSG_DIR/10074
  # 18 Nov 26 dm - S.267: `ssh -t <user>@localhost sd-sdsys` from an SD user whose ssh route is off reaches the same wrapper as from one whose login sd
  # runs (sd_localsdsys.c sdsys_local_detect).  The wrapper decides nothing and the root helper refuses everyone but a user the administrator listed with
  # local.sdsys ssh, from this computer; an exec failure falls through to the refusal below.
  if [[ ${SSH_ORIGINAL_COMMAND:-} == sd-sdsys && -n ${SSH_CONNECTION:-} && -x $SDSYS_LOCAL_WRAPPER ]]; then
    exec "$SDSYS_LOCAL_WRAPPER"
  fi
  if [[ -r $msg ]]; then
    sed -e "s|%1|${who:-this account}|g" -- "$msg" >&2
  else
    printf 'ssh refused for %s: no SD ssh route, and %s could not be read to say so properly\n' \
      "${who:-this account}" "$msg" >&2
  fi
  exit 1
}

# Print the config with any existing SD fence removed.  Exact inverse of the
# append below: BEGIN through END inclusive, and nothing else, comes out.  No
# blank-line handling games - the block carries no blank line, so round trips
# are byte-stable (the port learned this one the hard way, its entry 14).
strip_block() {
  awk -v b="$BEGIN" -v e="$END" '
    $0 == b { drop = 1; next }
    $0 == e { drop = 0; next }
    !drop   { print }
  ' "$CONFIG"
}

# Does the live config already carry our fence?
has_block() {
  [[ -f $CONFIG ]] && grep -qxF "$END" "$CONFIG"
}

# What, outside our own fence, conflicts with the block.  Two things do: a
# ForceCommand already in force (global or any Match), and a Match rule that
# already names one of our groups.  Either means the administrator has taken
# control of exactly what we would write, and the ruling is to REFUSE and say
# so rather than edit their policy silently.  Connection restrictions
# (AllowGroups/DenyGroups/...) are deliberately NOT treated as conflicts: a
# trailing ForceCommand Match block composes with them without contradiction.
# This predicate is the judgment call inside the ruling; it is stated here so a
# later session can widen or narrow it deliberately.
existing_conflict() {
  strip_block | awk '
    /^[[:space:]]*ForceCommand([[:space:]]|$)/ {
      print "a ForceCommand directive is already present: " $0; found = 1
    }
    /^[[:space:]]*Match([[:space:]]|$)/ && (/sdusers/ || /sdsys/) {
      print "a Match rule already names an SD group: " $0; found = 1
    }
    END { exit (found ? 0 : 1) }
  '
}

# Validate a candidate file with sshd -t -f.  Returns 0 / non-zero and leaves
# the reason on stdout for the caller to surface.
#
# 7 Nov 26 (S.162): `sshd -t` refuses every file with "Missing privilege separation directory: /run/sshd"
# when that directory is absent, and it is absent whenever ssh.service is not running - on a machine
# whose ssh is socket-activated (the test VPS) it exists only while the service runs.  Debian's own
# unit makes it (RuntimeDirectory=sshd, mode 0755) before its own `sshd -t`; this does the same, as
# root only and only when it is missing.  Without it the validation failed and the open arm was
# never written, whatever the file said.
validate() {
  local sshd=$1 file=$2
  if [ ! -d /run/sshd ] && [ "$(id -u)" = 0 ]; then
    install -d -m 0755 -o root -g root /run/sshd 2>/dev/null || true
  fi
  "$sshd" -t -f "$file" 2>&1
}

reload_sshd() {
  # Only on the real path.  Reload, not restart: existing sessions keep running
  # (so this cannot drop the administrator who is running the install), and new
  # connections pick up the block.  Both unit names: the service is "ssh" on
  # Debian and Ubuntu, and "sshd" is the alias an administrator may know it by.
  local unit
  for unit in ssh sshd; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      if systemctl reload "$unit" 2>/dev/null; then
        say "reloaded $unit.service"
      else
        say "could not reload $unit.service; the block applies on its next start"
      fi
      return 0
    fi
  done
  say "sshd is not running; the block applies whenever it next starts"
}

# Write $1 (a file) over the live config, keeping the config's own mode/owner by
# overwriting content in place.  Backs the original up once.
commit_file() {
  local src=$1
  [[ -f $BACKUP ]] || cp -- "$CONFIG" "$BACKUP"
  cp -- "$src" "$CONFIG"
}

production() { [[ $CONFIG == "$REAL_CONFIG" ]]; }

# ------------------------------------------------------- S.315: local-only ssh

local_only_lines() {
  printf '%s\n' \
    '# SD Core for Linux: "local ssh access only" for an ssh server its installer installed (ssh-forcecommand --local-only).' \
    '# remote.ssh on takes this file out.  The uninstaller leaves it, so the server is not opened to other computers on the way out.' \
    'ListenAddress 127.0.0.1' \
    'ListenAddress ::1'
}

# Does the config read the drop-in directory?  Debian's and Ubuntu's sshd_config start "Include /etc/ssh/sshd_config.d/*.conf";
# without such a line a file there would change nothing, and claiming local-only would be false.
includes_dropins() {
  awk -v want="$LOCAL_ONLY_DIR/*.conf" '
    tolower($1) == "include" { for (i = 2; i <= NF; i++) if ($i == want) found = 1 }
    END { exit (found ? 0 : 1) }' "$CONFIG"
}

# The addresses sshd would listen on, from `sshd -T` (the whole configuration, includes and all), one per line, "addr:port".
# Fails when sshd -T fails or reports none.
listen_addrs() {
  local sshd=$1 out
  out=$("$sshd" -T -f "$CONFIG" 2>&1) || { printf '%s' "$out"; return 1; }
  out=$(printf '%s\n' "$out" | awk 'tolower($1) == "listenaddress" { print $2 }')
  [[ -n $out ]] || return 1
  printf '%s\n' "$out"
}

# Every "addr:port" (or "[addr]:port") on stdin is loopback: 127.0.0.0/8 or ::1.  An empty list is not.
all_loopback() {
  awk '{ a = $1
         if (a ~ /^\[/) { sub(/^\[/, "", a); sub(/\].*$/, "", a) } else { sub(/:[0-9]+$/, "", a) }
         n++; if (!(a ~ /^127\./ || a == "::1")) bad++ }
       END { exit (n > 0 && bad == 0 ? 0 : 1) }'
}

# A changed ListenAddress needs a RESTART, not a reload.  Ubuntu 24.04 and later start sshd from ssh.socket, whose addresses a
# generator makes from sshd's ListenAddress at daemon-reload; the running ssh.service is stopped first (sessions already open
# survive: the unit's KillMode is process) so the socket can be restarted, and the next connection starts it again.  Debian 13
# runs ssh.service directly.
restart_listener() {
  local unit
  systemctl daemon-reload 2>/dev/null || say "systemctl daemon-reload failed"
  if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl is-active --quiet ssh.service 2>/dev/null && systemctl stop ssh.service 2>/dev/null
    if systemctl restart ssh.socket 2>/dev/null; then say "restarted ssh.socket (its addresses come from sshd's ListenAddress)"
    else say "could not restart ssh.socket; the addresses apply at its next start"
    fi
    return 0
  fi
  for unit in ssh sshd; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      if systemctl restart "$unit" 2>/dev/null; then say "restarted $unit.service"
      else say "could not restart $unit.service; the addresses apply at its next start"
      fi
      return 0
    fi
  done
  say "sshd is not running; the addresses apply whenever it next starts"
}

# What is listening on sshd's port now, read from the kernel (ss), "addr:port" per line; empty when nothing is or ss is absent.
listening_now() {
  local sshd=$1 port
  port=$("$sshd" -T -f "$CONFIG" 2>/dev/null | awk 'tolower($1) == "port" { print $2; exit }')
  [[ -n $port ]] || port=22
  command -v ss >/dev/null 2>&1 || return 0
  ss -Hltn "sport = :$port" 2>/dev/null | awk '{ print $4 }'
}
# Root is wanted for a change to either real file.
real_files() { [[ $CONFIG == "$REAL_CONFIG" || $PAM_FILE == "$REAL_PAM_FILE" ]]; }

# ------------------------------------------------- the sdsys arm: which form, and the PAM lines (S.95 stage 2b)

# closed | open | legacy | absent, read from the fenced block in $CONFIG.  LEGACY is the open arm an older dev install wrote (keyboard-interactive: the authenticator code, then the
# password): it is shut by --install and by --close-sdsys, never kept.
sdsys_mode_now() {
  local m
  if [[ ! -f $CONFIG ]] || ! has_block; then printf 'absent'; return 0; fi
  m=$(awk -v b="$BEGIN" -v e="$END" '
       $0 == b { f = 1; next }
       $0 == e { f = 0 }
       f && $0 == "    AuthenticationMethods password" { found = "open" }
       f && $0 == "    AuthenticationMethods keyboard-interactive" { found = "legacy" }
       END { print (found == "" ? "closed" : found) }' "$CONFIG")
  printf '%s' "$m"
}

pam_has_block() { local f=${1:-$PAM_FILE}; [[ -f $f ]] && grep -qxF "$PAM_END" "$f"; }
pam_has_session() { local f=${1:-$PAM_FILE}; [[ -f $f ]] && grep -qxF "$PAMS_END" "$f"; }

# S.106.  Nothing here WRITES a PAM line any more: the authenticator code is gone.  What stays is the taking-out of the fences an older dev install wrote (into sshd's file and the
# console services' files), so an upgrade and --remove leave no trace of them.
# The PAM file FILE (default the sshd one) with every fence of ours taken out (BEGIN through END inclusive, both kinds, nothing else).
pam_strip() {
  awk -v b="$PAM_BEGIN" -v e="$PAM_END" -v sb="$PAMS_BEGIN" -v se="$PAMS_END" '
    $0 == b || $0 == sb { drop = 1; next }
    $0 == e || $0 == se { drop = 0; next }
    !drop   { print }
  ' "${1:-$PAM_FILE}"
}

pam_commit_file() {
  local src=$1 f=${2:-$PAM_FILE}
  [[ -f $f.before-sd ]] || cp -- "$f" "$f.before-sd"
  cp -- "$src" "$f"
}

# S.101 stage C.  The console services' PAM files that exist, one path a line.
local_files() {
  local s
  for s in "${LOCAL_SERVICES[@]}"; do
    [[ -e $PAM_DIR/$s || -L $PAM_DIR/$s ]] && printf '%s\n' "$PAM_DIR/$s"
  done
  return 0
}

# Take both fences out of every console file that has one (the deleter's --remove and --close-local).  Prints what it did; fails if a fence is still there afterwards.
local_remove_all() {
  local f ltmp
  while IFS= read -r f; do
    [[ -f $f && ! -L $f ]] || continue
    pam_has_block "$f" || pam_has_session "$f" || continue
    ltmp=$(mktemp) || fail "could not create a temp file"
    pam_strip "$f" > "$ltmp"
    pam_commit_file "$ltmp" "$f"
    rm -f "$ltmp"
    { pam_has_block "$f" || pam_has_session "$f"; } && fail "removal did not take - a fence is still in $f"
    say "REMOVED - the authenticator code lines are out of $f"
  done < <(local_files)
  return 0
}

# What sshd itself says it would do with the user sdsys: keyword -> value, the keyword in lower case (OpenSSH before and after 10 print them in lower and mixed case).
declare -A EFF=()
parse_effective() {
  local line kw val
  EFF=()
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    kw=${line%% *}
    if [[ $line == *' '* ]]; then val=${line#* }; else val=; fi
    kw=${kw,,}
    case $kw in
      allowusers|denyusers|allowgroups|denygroups)      # sshd prints one line for EACH entry of these lists
        EFF[$kw]="${EFF[$kw]-}${EFF[$kw]:+ }$val" ;;
      *)
        EFF[$kw]=$val ;;
    esac
  done <<< "$1"
}

# sdsys's groups, for AllowGroups / DenyGroups.  The test may say them (SD_SDSYS_GROUPS, never on a real machine).
sdsys_groups() {
  if ! production && [[ -n ${SD_SDSYS_GROUPS+set} ]]; then printf '%s' "$SD_SDSYS_GROUPS"; return 0; fi
  id -Gn sdsys 2>/dev/null
}

# Does the name sdsys (or one of its groups, for the "groups" kind) match a pattern list of sshd's?  A token with a !, matching, takes it out; a user@host token is read as its user part.
list_admits() {   # list_admits KIND "token token ..."   KIND = user | group.  0 matched, 1 not, 2 the groups could not be read
  local kind=$1 tok pat g allowed=1 hit=0 neg
  local -a names toks
  if [[ $kind == user ]]; then names=(sdsys); else read -r -a names <<< "$(sdsys_groups)"; fi
  [[ ${#names[@]} -gt 0 ]] || return 2
  read -r -a toks <<< "$2"                    # split, never globbed: a token like * is a pattern, not a file name
  for tok in "${toks[@]}"; do
    pat=${tok%%@*}
    neg=0
    if [[ $pat == '!'* ]]; then neg=1; pat=${pat#!}; fi
    for g in "${names[@]}"; do
      # shellcheck disable=SC2053
      if [[ $g == $pat ]]; then
        if [[ $neg -eq 1 ]]; then allowed=0; else hit=1; fi
      fi
    done
  done
  [[ $allowed -eq 1 && $hit -eq 1 ]]
}

# Ask sshd what it would do with sdsys and check it against the OPEN arm.  Prints the first reason it is not and returns 1; prints nothing and returns 0 when it is.
verify_open() {
  local sshd=$1 out pair kw want got rc
  out=$("$sshd" -T -f "$CONFIG" -C "$EFFECTIVE_SPEC" 2>&1) || { printf 'sshd -T could not read %s: %s' "$CONFIG" "${out//$'\n'/ | }"; return 1; }
  parse_effective "$out"
  for pair in authenticationmethods=password kbdinteractiveauthentication=no passwordauthentication=yes pubkeyauthentication=no \
              hostbasedauthentication=no authorizedkeysfile=none maxauthtries=3 disableforwarding=yes x11forwarding=no allowagentforwarding=no allowtcpforwarding=no \
              allowstreamlocalforwarding=no permittunnel=no permituserrc=no permittty=yes "forcecommand=$SD_BIN"; do
    kw=${pair%%=*}
    want=${pair#*=}
    got=${EFF[$kw]-}
    if [[ -z ${EFF[$kw]+set} || ${got,,} != "${want,,}" ]]; then
      printf 'sshd would give sdsys "%s %s" where the open arm says "%s %s": something sshd reads before our block (an Include, or a Match block above it) sets that first' "$kw" "${got:-nothing}" "$kw" "$want"
      return 1
    fi
  done
  if [[ -n ${EFF[gssapiauthentication]+set} && ${EFF[gssapiauthentication],,} != no ]]; then
    printf 'sshd would give sdsys "gssapiauthentication %s" where the open arm says no' "${EFF[gssapiauthentication]}"
    return 1
  fi
  if [[ -n ${EFF[denyusers]-} ]] && list_admits user "${EFF[denyusers]}"; then      # "admits" here means: the list names sdsys
    printf 'a DenyUsers (%s) names sdsys: the open arm cannot open what DenyUsers shuts' "${EFF[denyusers]}"
    return 1
  fi
  if [[ -n ${EFF[allowusers]-} ]] && ! list_admits user "${EFF[allowusers]}"; then
    printf 'an AllowUsers (%s) leaves sdsys out, which would shut the open arm; add sdsys to it or remove it' "${EFF[allowusers]}"
    return 1
  fi
  if [[ -n ${EFF[allowgroups]-} ]]; then
    list_admits group "${EFF[allowgroups]}"; rc=$?
    if [[ $rc -eq 2 ]]; then printf 'an AllowGroups (%s) is set and the groups of sdsys cannot be read to see whether it admits sdsys' "${EFF[allowgroups]}"; return 1; fi
    if [[ $rc -ne 0 ]]; then printf 'an AllowGroups (%s) leaves sdsys'"'"'s groups out, which would shut the open arm; add one of them or remove it' "${EFF[allowgroups]}"; return 1; fi
  fi
  if [[ -n ${EFF[denygroups]-} ]]; then
    list_admits group "${EFF[denygroups]}"; rc=$?
    if [[ $rc -eq 0 ]]; then printf 'a DenyGroups (%s) names a group of sdsys: it would shut the open arm' "${EFF[denygroups]}"; return 1; fi
  fi
  return 0
}

# The same for the CLOSED arm: sshd must refuse sdsys at the door.
verify_closed() {
  local sshd=$1 out
  out=$("$sshd" -T -f "$CONFIG" -C "$EFFECTIVE_SPEC" 2>&1) || { printf 'sshd -T could not read %s: %s' "$CONFIG" "${out//$'\n'/ | }"; return 1; }
  parse_effective "$out"
  if [[ -z ${EFF[denyusers]-} ]] || ! list_admits user "${EFF[denyusers]}"; then
    printf 'sshd would not deny sdsys network login after the closed arm (DenyUsers: "%s"): something sshd reads first overrides it' "${EFF[denyusers]:-nothing}"
    return 1
  fi
  return 0
}

# Take the legacy PAM fence out of $PAM_FILE (the sshd block, when there is one, goes first: the door is shut before the lines that asked for the code are taken away).
remove_pam_block() {
  local ptmp
  ptmp=$(mktemp) || fail "could not create a temp file"
  pam_strip > "$ptmp"
  pam_commit_file "$ptmp"
  rm -f "$ptmp"
  pam_has_block && fail "removal did not take - the fence is still in $PAM_FILE"
  say "REMOVED - the authenticator code lines are out of $PAM_FILE"
}

# --------------------------------------------------------------------- reports

report_target() {
  say "config            $CONFIG"
  say "ForceCommand ->   $SD_BIN"
  say "no-sdssh arm ->   $REFUSE_BIN --refuse"
  say "no-key arm ->     members of $NOKEY_GROUP: PubkeyAuthentication no"
  say "10074 read from   $MSG_DIR"
  if has_block; then say "SD block present  yes (before)"; else say "SD block present  no (before)"; fi
  say "sdsys arm         $(sdsys_mode_now) (before)"
  if pam_has_block; then say "legacy PAM fence  yes in $PAM_FILE (before; it is taken out)"; else say "legacy PAM fence  no in $PAM_FILE (before)"; fi
}

print_block() {
  say "the block it writes:"
  block_lines | sed 's/^/    /'
}

# ------------------------------------------------------------------------ main

MODE=${1:-}
[[ -n $MODE ]] || die "no mode; want --check, --install, --remove, --refuse, --open-sdsys, --close-sdsys, --sdsys-state, --clean-legacy, --local-only, --not-local-only or --local-only-state"

case $MODE in

  # First, because this is the mode an ordinary ssh login runs: nothing above
  # it in this case statement, and nothing before it that needs root or a
  # readable sshd_config.
  --refuse)
    refuse_now
    ;;

  --check)
    [[ $(sdsys_mode_now) == open ]] && SDSYS_MODE=open
    report_target
    print_block
    if [[ ! -f $CONFIG ]]; then
      say "no $CONFIG yet - sshd has not written one; --install will refuse until it has"
      exit 0
    fi
    if has_block; then
      say "would replace the existing SD block (idempotent)"
    elif conflict=$(existing_conflict); then
      say "would REFUSE: $conflict"
      exit 2
    else
      say "would append the block"
    fi
    exit 0
    ;;

  --remove)
    if real_files && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to edit $CONFIG"
    fi
    if [[ ! -f $CONFIG ]]; then
      local_remove_all                                   # S.101 stage C: a machine with no sshd can still have the console's fences
      say "no $CONFIG present, nothing else to remove"
      exit 0
    fi
    if ! has_block; then
      pam_has_block && remove_pam_block
      local_remove_all                                   # S.101 stage C: the console services' fences go with the rest
      say "no SD block present, nothing removed"
      exit 0
    fi
    sshd=$(find_sshd) || die "no sshd binary found to validate the result with; refusing to edit $CONFIG blind"
    tmp=$(mktemp) || fail "could not create a temp file"
    trap 'rm -f "$tmp"' EXIT
    strip_block > "$tmp"
    if ! out=$(validate "$sshd" "$tmp"); then
      fail "sshd -t rejected the config with our block removed (leaving it in place). sshd said: ${out:-<nothing>}"
    fi
    commit_file "$tmp"
    has_block && fail "removal did not take - the block is still in $CONFIG"
    say "REMOVED - SD ssh-only block is out of $CONFIG"
    production && reload_sshd
    pam_has_block && remove_pam_block                    # the door is shut and sshd has the new config before the lines that ask for the code go
    local_remove_all                                     # S.101 stage C: the console services' fences go with the rest
    exit 0
    ;;

  --install)
    if production && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to edit $CONFIG"
    fi
    [[ $(sdsys_mode_now) == open ]] && SDSYS_MODE=open     # an install over an open arm keeps it open: the form is changed only by --open-sdsys and --close-sdsys; a LEGACY arm (the authenticator code's) is written closed
    # Refuse to point ForceCommand at an sd that is not there: a block naming a
    # missing binary would let a non-admin authenticate and then fail instantly,
    # which reads as a lock-out.  In production sd is installed before this runs.
    [[ -x $SD_BIN ]] || die "sd binary $SD_BIN is missing or not executable; not writing a ForceCommand to it"
    # The same rule for the refusal arm, and for the same reason turned round:
    # a ForceCommand naming a command that is not there closes the connection
    # with no explanation, so the account cannot tell a withdrawn ssh route
    # from a broken installation.  20 Sep 26, S.29 part 3.
    [[ -x $REFUSE_BIN ]] || die "refusal command $REFUSE_BIN is missing or not executable; not writing a ForceCommand to it"
    if [[ ! -f $CONFIG ]]; then
      die "no $CONFIG - the ssh server has not written its config yet; install and start it first"
    fi
    # Preflight: an existing block is ours to replace; a real conflict is the
    # administrator's policy and we refuse it.
    if ! has_block; then
      if conflict=$(existing_conflict); then
        die "$conflict - refusing to edit a customised sshd_config; remove the conflict or write the block by hand"
      fi
    fi
    sshd=$(find_sshd) || die "no sshd binary found to validate the result with; refusing to edit $CONFIG blind"
    say "validating with  $sshd -t -f"
    report_target
    tmp=$(mktemp) || fail "could not create a temp file"
    trap 'rm -f "$tmp"' EXIT
    # Strip any prior block, then append ours at EOF.  A Match block runs to the
    # next Match or to EOF, so appending keeps it self-contained after every
    # global directive and after any Match blocks the administrator already has.
    { strip_block; block_lines; } > "$tmp"
    if ! out=$(validate "$sshd" "$tmp"); then
      fail "sshd -t rejected the candidate (the live config is untouched). sshd said: ${out:-<nothing>}"
    fi
    commit_file "$tmp"
    has_block || fail "the block was validated but is not in $CONFIG after the write"
    say "INSTALLED - SD accounts with the sdssh route are forced into sd over ssh;"
    if [[ $SDSYS_MODE == open ]]; then
      say "            an SD account without it is refused (10074); sdsys is let in over ssh with its password (the open arm was kept)"
    else
      say "            an SD account without it is refused (10074); sdsys is denied network login"
    fi
    say "            a member of $NOKEY_GROUP (a Linux user SD made, until ssh-key-on) is not offered key sign-in"
    say "original kept at $BACKUP"
    production && reload_sshd
    pam_has_block && remove_pam_block                      # S.106: the door is as it should be and sshd has it before the lines an older install put in sshd's PAM file go
    local_remove_all                                       # and the console services' lines
    exit 0
    ;;

  # S.106.  Take out the PAM fences an older install put in sshd's file and the console services' files, and nothing else: the installer's step on an upgrade.  It refuses while
  # the sdsys arm is still the LEGACY one (the authenticator code's), because taking the code's lines out would leave that arm asking for a password alone; --install or
  # --close-sdsys writes it closed (and takes the fences out itself).
  --clean-legacy)
    if real_files && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to edit $PAM_FILE and the files in $PAM_DIR"
    fi
    [[ $(sdsys_mode_now) != legacy ]] || die "the sdsys arm in $CONFIG is still the authenticator code's: run --install or --close-sdsys first; nothing was changed"
    { pam_has_block || pam_has_session; } && remove_pam_block
    local_remove_all
    say "CLEAN - no authenticator code line is left in $PAM_FILE or the console services"
    exit 0
    ;;

  # S.95 stage 2b, S.106.  What it prints is the form the sdsys arm is in (closed, open, legacy or absent); nothing is changed and no root is wanted.
  --sdsys-state)
    printf 'sdsys-arm=%s\n' "$(sdsys_mode_now)"
    exit 0
    ;;

  # Let sdsys in over ssh with its password.  Everything is checked BEFORE the file changes, the open arm is written, sshd is asked what it now does with sdsys, and if the answer is
  # not the open arm's the file is put back as it was.  Any legacy PAM fence an older install left is taken out afterwards.
  --open-sdsys)
    if real_files && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to edit $CONFIG"
    fi
    [[ -f $CONFIG ]] || die "no $CONFIG - the ssh server has not written its config yet"
    has_block || die "the SD block is not in $CONFIG: run --install first"
    [[ -x $SD_BIN ]] || die "sd binary $SD_BIN is missing or not executable; not writing a ForceCommand to it"
    sshd=$(find_sshd) || die "no sshd binary found to validate the result with; refusing to edit $CONFIG blind"
    SDSYS_MODE=open
    tmp=$(mktemp) || fail "could not create a temp file"
    prev=$(mktemp) || fail "could not create a temp file"
    trap 'rm -f "$tmp" "$prev"' EXIT
    cp -- "$CONFIG" "$prev"
    { strip_block; block_lines; } > "$tmp"
    if ! out=$(validate "$sshd" "$tmp"); then
      fail "sshd -t rejected the open arm (the live config is untouched). sshd said: ${out:-<nothing>}"
    fi
    say "opening the sdsys arm in $CONFIG, then asking $sshd what it does with sdsys"
    commit_file "$tmp"
    if ! why=$(verify_open "$sshd"); then
      cp -- "$prev" "$CONFIG"
      fail "NOT OPENED - the config is back as it was. $why"
    fi
    [[ $(sdsys_mode_now) == open ]] || fail "the open arm was validated but is not in place after the write"
    say "OPENED - sdsys is let in over ssh with its password; every kind of forwarding is shut; the session is sd"
    say "original kept at $BACKUP"
    production && reload_sshd
    pam_has_block && remove_pam_block
    local_remove_all
    exit 0
    ;;

  --close-sdsys)
    if real_files && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to edit $CONFIG"
    fi
    [[ -f $CONFIG ]] || die "no $CONFIG - the ssh server has not written its config yet"
    has_block || die "the SD block is not in $CONFIG: nothing to close"
    sshd=$(find_sshd) || die "no sshd binary found to validate the result with; refusing to edit $CONFIG blind"
    SDSYS_MODE=closed
    tmp=$(mktemp) || fail "could not create a temp file"
    prev=$(mktemp) || fail "could not create a temp file"
    trap 'rm -f "$tmp" "$prev"' EXIT
    cp -- "$CONFIG" "$prev"
    { strip_block; block_lines; } > "$tmp"
    if ! out=$(validate "$sshd" "$tmp"); then
      fail "sshd -t rejected the closed arm (the live config is untouched). sshd said: ${out:-<nothing>}"
    fi
    commit_file "$tmp"
    if ! why=$(verify_closed "$sshd"); then
      cp -- "$prev" "$CONFIG"
      fail "NOT CLOSED - the config is back as it was. $why"
    fi
    say "CLOSED - sdsys is denied network login again"
    production && reload_sshd
    pam_has_block && remove_pam_block                      # S.106: an older install's PAM fences go, now that the door is shut
    local_remove_all
    exit 0
    ;;

  # S.315.  See "THE LOCAL-ONLY DROP-IN" above.  Exit 0 written and sshd says loopback only; 2 refused (nothing written);
  # 1 failed (the file is taken out again, or - only after the restart - the kernel shows sshd reachable from other computers).
  --local-only)
    if production && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to write $LOCAL_ONLY_FILE"
    fi
    [[ -f $CONFIG ]] || die "no $CONFIG - there is no ssh server's configuration to make local-only"
    includes_dropins || die "$CONFIG does not Include $LOCAL_ONLY_DIR/*.conf, so a file there would change nothing; not writing it"
    sshd=$(find_sshd) || die "no sshd binary found to check the result with; refusing to write $LOCAL_ONLY_FILE blind"
    say "local-only file   $LOCAL_ONLY_FILE"
    if [[ -f $LOCAL_ONLY_FILE ]]; then say "local-only file   present (before)"; else say "local-only file   absent (before)"; fi
    install -d -m 0755 "$LOCAL_ONLY_DIR" || fail "could not make $LOCAL_ONLY_DIR"
    local_only_lines > "$LOCAL_ONLY_FILE" || fail "could not write $LOCAL_ONLY_FILE"
    chmod 0644 "$LOCAL_ONLY_FILE"
    if ! out=$(validate "$sshd" "$CONFIG"); then
      rm -f -- "$LOCAL_ONLY_FILE"
      fail "sshd -t rejected the configuration with the local-only file (it was taken out again). sshd said: ${out:-<nothing>}"
    fi
    if ! addrs=$(listen_addrs "$sshd"); then
      rm -f -- "$LOCAL_ONLY_FILE"
      fail "sshd -T could not say which addresses it would listen on (the local-only file was taken out again): ${addrs:-<nothing>}"
    fi
    say "sshd -T listens   $(printf '%s' "$addrs" | tr '\n' ' ')"
    if ! printf '%s\n' "$addrs" | all_loopback; then
      rm -f -- "$LOCAL_ONLY_FILE"
      fail "another ListenAddress in sshd's configuration keeps it reachable from other computers; the local-only file was taken out again"
    fi
    say "LOCAL ONLY - sshd listens on this computer only (127.0.0.1 and ::1)"
    if production; then
      restart_listener
      now=$(listening_now "$sshd")
      if [[ -z $now ]]; then
        say "listening now     (nothing on sshd's port, or ss is not installed: not measured)"
      else
        say "listening now     $(printf '%s' "$now" | tr '\n' ' ')"
        printf '%s\n' "$now" | all_loopback || fail "sshd's configuration is local-only, but the kernel shows it listening for other computers too"
      fi
    fi
    exit 0
    ;;

  --not-local-only)
    if production && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      die "must run as root to remove $LOCAL_ONLY_FILE"
    fi
    if [[ ! -f $LOCAL_ONLY_FILE ]]; then
      say "no local-only file ($LOCAL_ONLY_FILE); nothing to take out"
    else
      rm -f -- "$LOCAL_ONLY_FILE"
      [[ -f $LOCAL_ONLY_FILE ]] && fail "$LOCAL_ONLY_FILE is still there after the removal"
      say "REMOVED - $LOCAL_ONLY_FILE; sshd listens on the addresses the rest of its configuration names"
      production && restart_listener
    fi
    # 3 Dec 26 S.334 (Windows' 453): read back with no file of SD's too - an sshd held on loopback by its own ListenAddress made remote.ssh on and
    # the installer's "local and remote" report ON while nothing outside could connect.  Nothing is changed here; the caller reports it.
    # 3 Dec 26 S.332: read the result back from sshd -T, as --local-only does: a remote.ssh on that leaves sshd on loopback alone has opened nothing.
    if sshd=$(find_sshd); then
      if addrs=$(listen_addrs "$sshd"); then
        say "sshd -T listens   $(printf '%s' "$addrs" | tr '\n' ' ')"
        printf '%s\n' "$addrs" | all_loopback && fail "sshd's configuration still listens on this computer only (another ListenAddress in it names loopback alone)"
      else
        say "sshd -T could not say which addresses it would listen on: not measured"
      fi
    else
      say "no sshd binary found: where it listens was not measured"
    fi
    exit 0
    ;;

  --local-only-state)
    if [[ -f $LOCAL_ONLY_FILE ]]; then echo "local-only: yes"; else echo "local-only: no"; fi
    exit 0
    ;;

  *)
    die "unknown mode '$MODE'; want --check, --install, --remove, --refuse, --open-sdsys, --close-sdsys, --sdsys-state, --clean-legacy, --local-only, --not-local-only or --local-only-state"
    ;;
esac
