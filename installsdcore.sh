#!/bin/bash
#   SD bash install script
#   (c) 2023-2026 Donald Montaine and Mark Buller
#   This software is released under the Blue Oak Model License
#   a copy can be found on the web here: https://blueoakcouncil.org/license/1.0.0
#
#   rev 2.0  Mar 15 2026 mab - echo -e to printf, allow install from local repository
#   - prior history suppressed 
#
#   rev 2.1 Apr 27 2026 dsm - change git repository to codeberg.org
#
#   rev 2.1ai May 24 2026 dsm - modified script to test ai version
#
#   09 Sep 2026 - two questions removed and the source fixed.  The installer no
#   longer asks whether to keep the download, and no longer asks which
#   repository to use: it always clones the main branch from
#   github.com/dmontaine/SDCore4Linux and always deletes the download when it
#   finishes.  The <D>evelopment branch and <L>ocal repository options are gone
#   with the question.  Debian and Ubuntu only for now - the pacman, dnf and
#   zypper branches are removed and a non-Debian system is refused by name
#   rather than silently taking a branch that installs nothing; Arch, Fedora and
#   openSUSE are served by the upstream sdb64 installer until this one is
#   stable.
#
#   03 Dec 2026 dm - S.342 (found by S.335's real-install witness): firewalld's zone check ran its command as one word under
#   this script's IFS, so a zone that already admitted a port (the home zone's ssh service) got SD's rule and a record line
#   anyway, and the zones a Keep reload reopens ("zones: public work") were one word, so none was reopened.  Both split now.
#
#   03 Dec 2026 dm - S.334 (network audit D3, D6): "local and remote ssh" takes SD's own loopback drop-in out when a
#   reinstall finds it (sshd stayed on loopback while the summary said ENABLED), and a rule for 22 that could not be
#   added is said in red with remote.ssh on, as the API's is (S.292), instead of being reported as added.
#
#   03 Dec 2026 dm - S.337 (agreed with SD Core for Windows, its 439): an ssh server this install added is recorded in
#   /etc/sdcore/sshd-by-sd (SSHD-BYSD), so remote.ssh off can make it listen on this computer only again.
#
#   03 Dec 2026 dm - S.333 (owner, 3 Dec 2026: "Every zone, as Windows"): with firewalld, the rules for 22 and the
#   API go into every active zone, runtime and saved, and each zone is recorded in /etc/sdcore/fw-zones; an
#   upgrade puts the API back only in the zones the uninstaller found it in (a zone closed by hand stays closed).
#
#   30 Nov 2026 dm - S.316 (owner's word): "Continue? (y/N)" is asked AFTER the questions, below a
#   summary of the answers (default no, nothing changed yet); the closing "Restart Computer?" is gone,
#   and a sign-out notice is printed only when the new sdusers membership is not active yet.
#
#   29 Nov 2026 dm - S.315: the two y/N remote-access questions are two menus with SD Core for
#   Windows' six outcomes (ssh: no server / local only / local and remote; the API the same);
#   openssh-server is installed only when asked for and never removed; Enter is the tightest.
#
#   18 Nov 2026 dm - S.267: /usr/local/bin/sd-sdsys is installed (root, 0755) and the sudoers
#   drop-in names sd-elevate sdsys-session for %sdusers; no local.sdsys list is made.
#
#   17 Nov 2026 dm - S.62 (LC3): the group sdsshnokey is made, empty (ssh key sign-in off for
#   the Linux users create.account makes from now on); no existing account is put in it.
#
#   02 Nov 2026 - S.105: Fedora support removed for 2.0-0 (owner, 2 Nov 2026).
#   Debian and Ubuntu only, and every other distribution is refused before the
#   banner and the first sudo (detect_distro, below).
#
#   10 Sep 2026 - two changes on the owner's ruling of that day.  The
#   installing user is registered as an SD ADMINISTRATOR (the ADMINISTRATOR
#   keyword on create-account) instead of a STANDARD account, so a fresh
#   install has a registered administrator and CPROC's bootstrap arm is a
#   fallback rather than the way in.  And a caller who cannot sudo is refused
#   at the first sudo, in words, instead of failing part-way with sudo's own
#   error.  Both are PRE_RELEASE 24.
#
#   13 Sep 2026 - the sdsys data directories are lower case on disk (plan M3
#   D1): accounts, newvoc, voc_template, messages, syscom, sd.voclib, and the
#   bootstrap's $ipc, $map, $map.dic, voc.dic, accounts.dic, dict.dic, dir_dict.
#   A saved register is looked for as /home/sd/accounts only.
#
#   13 Sep 2026 - and the program directories (plan M3 D2): gpl.bp,
#   gpl.bp.out, bp, bp.out and pcode.out.  sd.service is Type=oneshot
#   (PRE_RELEASE 29).
#
#   13 Sep 2026 - account names are lower case, the system account included:
#   its register record is accounts/sdsys.
#
#   14 Sep 2026 - the closing "two reboots / kickstart" note is gone: the
#   Type=oneshot unit held on every boot start since 13 Sep (PRE_RELEASE 29).
#
#   14 Sep 2026 - process dumps go to $sdsysdir/dumps (1730 sdsys:sdusers),
#   and DUMPDIR is added to a restored sd.conf that lacks it (PORT_ADOPTION 25).
#
#   14 Sep 2026 - the build runs as the calling user; only the install steps
#   use sudo (PRE_RELEASE 16).
#
#   15 Sep 2026 - the install ends by setting the SD password of the account it
#   makes for the installing user, with MODIFY.PASSWORD at the terminal - the
#   Windows port's finishing step.  For that account only: an SDSYS password,
#   which the port also sets, would unlock nothing on Linux.  W.4 phase 6, the
#   owner's ruling of that day.  REVERSED 18 Sep 2026 (owner): no SD password
#   is asked at install - a Linux login already reaches the SD account.
#
#   19 Sep 2026 - BACK, AND REQUIRED (owner, via the Windows port): the one
#   account an install makes without a credential is the installer's own, and
#   it has remote routes.  Asked up to three times, verified in $cred, never
#   passed as an argument; a kept credential is left alone.
#
#   17 Oct 2026 dm - S.65 slice 2c: the group sdfiles is created beside sdssh
#   and sdapi (the SDNet files-only API route; empty on a fresh install).
#
#   18 Oct 2026 dm - S.65 write group: the group sdfileswrite is created
#   beside them (the right to CHANGE files over that route; empty on a fresh
#   install, and created by an upgrade install that lacks it).
#
#   21 Oct 2026 dm - S.73 item 3: the group sdfilesadmin is created beside them (the
#   right to ADMINISTER files over that route; empty on a fresh install, and created
#   by an upgrade install that lacks it).
#
#   18 Oct 2026 dm - S.66: the install creates the shared account (a group
#   account named shared, group sdg_shared), after the installing user's own
#   account and before the kept accounts are brought forward.  shared_preflight
#   stops the install, before anything is changed, when an account named shared
#   already exists that is not SD's own.
#
#   19 Oct 2026 dm - the install asks once, up front, whether to open every
#   access gate for the installing user's own SD account (default No; not asked
#   when that account already exists).  A new SD account still starts with all of
#   them closed, the installing user's too; a y opens ssh, the API, the shell,
#   OS.EXECUTE, SD.ACCOUNTS, the three edit gates, SDNet, writing the shared
#   account's files and the files-only login, through MODIFY.ACCOUNT, and the
#   install says which ones the register and the Linux groups really hold.
#   (Removed 26 Oct 2026, "no question, keep it closed"; BACK 1 Nov 2026, below.)
#
#   1 Nov 2026 dm - the question is back (owner: "we need to add that back.  I just
#   received a use case for it"), default No, asked only for a new account, and a
#   y now opens EVERY gate (owner: "Every gate", confirmed after the warning): the
#   list above plus the recovery copy, the files-only login's admin group, the AI
#   group, pins, and the sdsys user in the account's group (given after the
#   sdsys group ruling, which would otherwise undo it).
#
#   26 Oct 2026 dm - W.11 F11: near the end of the install the files root runs
#   (bin/sd, bin/sdlnxd, bin/sdidx, bin/pcode) are made root's, with the
#   directory bin and everything in it, and bin is made immutable where the file
#   system keeps the attribute (the ROOTBIN block).
#
#   27 Oct 2026 dm - S.87: the RETIRED-CONF block takes the sd.conf parameters SD
#   no longer reads out of a restored sd.conf (SD refuses to start on a name it
#   does not know).
#
#   30 Oct 2026 dm - S.89: that block never removed anything, because this script's
#   IFS made its list of names one word; the names are now the literal words of the
#   for statement.
#
#   10 Nov 2026 dm - S.198: the SOURCE-GONE block compiles the last program and then
#   removes the source and the build files from the installed tree.

# Modified by Composer AI - 2026/06/10.
# Enable strict mode and predictable word splitting for safer installation.
# (no strict mode in original script)
set -euo pipefail
IFS=$'\n\t'
# --------------------

# all important url of repository, change this to use your own fork
#
# 09 Sep 26  Now GitHub, always the main branch, and no longer a choice.  The
#            repository moved to github.com/dmontaine/SDCore4Linux; codeberg is
#            where this came from and is not where it is maintained.
#            MIND THE CAPITALISATION - the lower-case form only works through a
#            redirect.
REPO_URL="https://github.com/dmontaine/SDCore4Linux"
REPO_BRANCH="main"
DOCS_URL="https://github.com/dmontaine/SDCore4LinuxDocs"
# define where we expect to find the package
# 09 Sep 26  THE DOWNLOAD GOES UNDER $HOME, NOT INTO WHATEVER DIRECTORY THE
#            SCRIPT WAS RUN FROM.  It used to be "$(pwd)/.sdb64tmp", so running
#            the installer from a clone of this repository dropped a 4 MB build
#            tree inside the project and made "git status" dirty - and a clean
#            git status is a working instrument here.  Absolute, so it does not
#            move when the script cd's into the build tree.
dflt_git_folder="${HOME}/.sdb64tmp"
#
# 09 Sep 26  THE CLONE'S SOURCE TREE IS ONE LEVEL DOWN, AND THIS IS THE TRAP.
#            The old codeberg repository WAS the source tree - its root held
#            sd64/ - so the installer built from the clone root.  SDCore4Linux
#            holds the installer at the root and the source under sdb_ai/, so
#            the clone gives <tmp>/sdb_ai/sd64.  Building from <tmp> would fail
#            the "not an sd install repo" check with nothing to explain it.
repo_src_subdir="sdb_ai"

#function to test git repo availability
repo_available() {
# Modified by Composer AI - 2026/06/10.
# Test repository reachability directly instead of inspecting $? after echo.
# Attempt to list remote references silently
#   git ls-remote -q "$REPO_URL" &>/dev/null
# Check the exit status of the previous command
#   if [ $? -eq 0 ]; then
  if git ls-remote -q "$REPO_URL" &>/dev/null; then
# --------------------
    echo "The Git repository at github.com is available."
    echo "Creating temporary source code repository."
    return 0
  else
    printf "%b\n" "$RED"
    echo "The SDCore4Linux repository is not available."
    echo "Verify your internet connection and then try again."
    printf "%b\n" "$NC"
    # exit
    exit 1
  fi
 
}

# Modified by Composer AI - 2026/06/10.
# Verify required host tools before package installation begins.
require_command() {
  if ! command -v "$1" &>/dev/null; then
    printf "%bRequired command not found: %s%b\n" "$RED" "$1" "$NC" 1>&2
    exit 1
  fi
}
# --------------------

# 04 Oct 26 - S.57: THE NETWORK IS CHECKED BEFORE ANYTHING ELSE IS ASKED OR
#            CHANGED (owner, 4 Oct 2026: on Linux a USB stick carries only this
#            installer and the documentation; the install downloads SD, because
#            there are several target distributions to build for).  repo_available
#            below already says so, but it runs after the questions, after sudo
#            and after the build packages, and it needs git, which a bare
#            machine may not have yet.  This needs only bash and getent.  It
#            refuses ONLY when it is sure: any proxy variable, or
#            SD_SKIP_NET_CHECK=1, skips it, because a false refusal is worse
#            than the late message.  test-netpreflight-units.py runs this.
net_preflight() {   # net_preflight HOST PORT
  local host="$1" port="$2" v why
  [ "${SD_SKIP_NET_CHECK:-}" = "1" ] && return 0
  for v in https_proxy HTTPS_PROXY all_proxy ALL_PROXY; do
    [ -n "${!v:-}" ] && return 0
  done
  if ! getent hosts "$host" >/dev/null 2>&1; then
    why="cannot look up $host"
  elif ! timeout 8 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" >/dev/null 2>&1; then
    why="cannot connect to $host port $port"
  else
    return 0
  fi
  printf "%b\n" "$RED"
  echo "This computer is not online: $why."
  echo "This installer downloads SD from $host and the build packages from your"
  echo "distribution, so the computer must be connected to the internet while it"
  echo "runs.  A USB stick carries this installer and the documentation, not SD."
  echo "Nothing has been changed.  Connect to the internet and run it again."
  echo "If you do reach $host through a proxy this check cannot see, run it again"
  echo "as: SD_SKIP_NET_CHECK=1 bash <this script>"
  printf "%b\n" "$NC"
  exit 1
}
# --------------------

# 18 Oct 26 - S.66: THE NAME shared BELONGS TO SD'S SHARED ACCOUNT.  The install makes
#            a group account of that name (the creation block further down), and
#            CREATE.ACCOUNT refuses the name to everybody else.  An account the
#            administrator already made with that name cannot become SD's: its group,
#            its members and its files were not chosen for this, and every account
#            would be able to read it by file name.  So the install stops, BEFORE
#            ANYTHING IS CHANGED, and says which register record to look at.
#            An account is "ours" only when its register record says what this
#            installer writes: line 1 /home/sd/group_accounts/shared and line 3
#            sdg_shared (a kept install from an earlier run of this script).  Both
#            places a register can be are looked at: the saved one (/home/sd/accounts,
#            what a DELETE that keeps accounts leaves) and the live one.  It needs
#            sudo (a register record is owned by sdsys), so it runs right after sudo -v.
#            It returns 1 and prints; the caller exits.  test-install-shared.sh runs this.
shared_preflight() {
  local reg line1 line3
  for reg in "/home/sd/accounts/shared" "${sdsysdir}/accounts/shared"; do
    sudo test -f "$reg" || continue
    line1=$(sudo sed -n '1p' "$reg" 2>/dev/null || true)
    line3=$(sudo sed -n '3p' "$reg" 2>/dev/null || true)
    if [ "$line1" = "/home/sd/group_accounts/shared" ] && [ "$line3" = "sdg_shared" ]; then
      continue
    fi
    printf "%b\n" "$RED"
    echo "An SD account named shared already exists, and it is not SD's own."
    echo "The name shared is reserved for the shared account that this installer makes,"
    echo "whose files every account can open by file name."
    echo "Nothing has been changed."
    echo "Rename the existing account by hand, then run this installer again."
    echo "Its register record is:  $reg"
    echo "  line 1 is '${line1:-<empty>}' (SD's own is /home/sd/group_accounts/shared)"
    echo "  line 3 is '${line3:-<empty>}' (SD's own is sdg_shared)"
    printf "%b\n" "$NC"
    return 1
  done
  return 0
}
# 1 Nov 26   THE INSTALLING USER'S ACCESS GATES, OPENED ONLY AFTER A y - BROUGHT BACK, AND NOW EVERY GATE.  The 19 Oct question was dropped on 26 Oct ("no
#            question, keep it closed") and the owner asked for it back on 1 Nov 2026 ("we need to add that back.  I just received a use case for it"); asked
#            which gates a y opens, he chose "Every gate", and, warned that ai-on spends the administrator's money, files-admin-on is administration of files over
#            the files-only login and sdsys-on puts the sdsys user in the account's group, he confirmed "Yes, every gate".  An SD account still starts with every
#            gate closed, the installing user's too, and that stays the delivered state: the GATES-ASK block below asks once, the answer is No unless y is typed,
#            and nothing here runs without it.  It is MODIFY.ACCOUNT, one word at a time, run the way CREATE.ACCOUNT is (sudo bin/sd -internal, on the install's
#            own cproc): a refused word leaves the others done and a WARNING names it.  sd exits 0 when it refused, so the result is JUDGED ON WHAT THE SYSTEM
#            HOLDS - the register lines (line N for field N) and the Linux groups - never on the exit status.  The word list is every word modify.account takes to
#            turn something on, but shared-read-on (it is on already) and sdsys-on, which open_installer_sdsys gives AFTER sdsys_groups_default (the F6 ruling, replaced 1 Nov by S.103, would
#            otherwise take the sdsys user out of the group again on a fresh install).  test-install-opengates.sh holds the list to modifya, so a gate added later
#            fails there until it is decided here.  Its input is /dev/null, so a question would end rather than hang the install.
open_installer_gates() {   # open_installer_gates LINUX_USER ACCOUNT REGISTER_RECORD
    local user="$1" acct="$2" reg="$3"
    local gate_words gate_word gate_missing gate_members
    # This script's IFS is $'\n\t': a SPACE DOES NOT SPLIT a word, so the list is split with a local IFS (the first real install of 19 Oct 2026 gave sd the
    # single argument "both sh-on os-on ..." and nothing opened).  Local to this function and its helpers.
    local IFS=' '
    # 16 Nov 26 dm - xfer-on (S.242's file transfer switch, register field 22) joins the list under the owner's "Every gate": test-install-opengates.sh S2 named it
    #            as a gate added later.  The system's own switch, XFER=1 in sd.conf, stays off: the account's switch alone moves nothing.
    # 17 Nov 26 dm - S.62 (LC3): ssh-key-on is NOT in the list, because it does not apply to this user: the installing user is ATTACHED, not made by SD, so it is never
    #            put in sdsshnokey and keeps the keys it set up outside SD; modify.account refuses ssh-key-on for it (14170).  test-install-opengates.sh S2d holds it out.
    gate_words="both sh-on os-on sd-on voc-on bp-on dict-on recovery-on net-on shared-write-on files-on files-write-on files-admin-on ai-on pins-on xfer-on"
    gate_missing=""
    echo "  Opening every access gate for ${user}, as you asked."
    for gate_word in $gate_words; do
        sudo bin/sd -internal modify.account "$acct" "$gate_word" < /dev/null || true
    done
    gate_reg() {   # gate_reg LINE WORD: does register line LINE hold yes?  If not, WORD is still to be given
        [ "$(sudo sed -n "${1}p" "$reg" 2>/dev/null | LC_ALL=C tr 'A-Z' 'a-z')" = yes ] || gate_missing="${gate_missing} $2"
    }
    gate_grp() {   # gate_grp GROUP WORD: is the Linux user in GROUP?  If not, WORD (once) is still to be given
        gate_members=$(getent group "$1" 2>/dev/null | cut -d: -f4) || gate_members=""
        case ",${gate_members}," in
            *",${user},"*) ;;
            *) case " ${gate_missing} " in *" $2 "*) ;; *) gate_missing="${gate_missing} $2" ;; esac ;;
        esac
    }
    gate_reg 7 sh-on
    gate_reg 8 os-on
    gate_reg 9 sd-on
    gate_reg 10 voc-on
    gate_reg 11 bp-on
    gate_reg 12 dict-on
    gate_reg 14 shared-write-on
    gate_reg 15 net-on
    gate_reg 18 pins-on
    gate_reg 19 recovery-on
    gate_reg 22 xfer-on
    gate_grp sdssh both
    gate_grp sdapi both
    gate_grp sdfiles files-on
    gate_grp sdfileswrite files-write-on
    gate_grp sdfilesadmin files-admin-on
    gate_grp sdaiusers ai-on
    if [ -z "$gate_missing" ]; then
        echo "  Opened every access gate for ${user}, read back from the register and the Linux groups:"
        echo "      ssh, the API, the shell, OS.EXECUTE, SD.ACCOUNTS, changing the VOC, programs and dictionaries, the recovery copy,"
        echo "      SDNet, writing the shared account's files, the files-only login with its write and admin groups, the AI, pins, and file transfer"
        echo "      (file transfer also needs XFER=1 in sd.conf, which stays off)."
        echo "  The AI is used only once SDSYS has chosen a provider and given its key (tool.ai)."
        echo "  Signed in as sdsys, close any again with  modify.account ${acct} <word>-off  (ssh and the API: modify.account ${acct} none)."
    else
        printf "%b\n" "$RED"
        echo "WARNING: these access gates are NOT open for ${user}:${gate_missing}"
        echo "  Signed in as sdsys, give each one (several words may be given in one command):  modify.account ${acct} <word> ..."
        printf "%b\n" "$NC"
    fi
}
# The last gate of a y, sdsys-on: the sdsys user in the account's own group (SDSYS writes inside its files; the master-file copies are retired, S.96 M6).  Given after sdsys_groups_default (a repair now: S.103 puts the sdsys user in every account's group), and read back from the group.
open_installer_sdsys() {   # open_installer_sdsys LINUX_USER ACCOUNT
    local user="$1" acct="$2" sdsys_members
    sudo bin/sd -internal modify.account "$acct" sdsys-on < /dev/null || true
    sdsys_members=$(getent group "sdu_${acct}" 2>/dev/null | cut -d: -f4) || sdsys_members=""
    case ",${sdsys_members}," in
        *",sdsys,"*) echo "  The sdsys user is in the group of ${user}'s account (sdsys-on), as you asked: SDSYS can write inside its files." ;;
        *)
            printf "%b\n" "$RED"
            echo "WARNING: the sdsys user is NOT in the group sdu_${acct}: sdsys-on was not carried out."
            echo "  Signed in as sdsys:  modify.account ${acct} sdsys-on"
            printf "%b\n" "$NC"
            ;;
    esac
}
# 19 Oct 26  THE RECORD FILES OF A GROUP ACCOUNT MADE BEFORE 981a36a (owner, 19 Oct 2026: "in the installer's upgrade, for each group
#            account except shared, give voc/%0, voc/%1 and $hold.dic/%0|%1 the group of the account directory (owner sdsys)").
#            create.account group used to leave those four files - the two parts of the account's VOC and of the dictionary of its
#            print-hold file - in the group sdusers with mode 664, and every SD user is in sdusers, so any of them could write a group
#            account's VOC from outside SD.  sd-elevate refused them ("is not a directory"); since 981a36a it chowns them and so does
#            create.account for a new account.  This gives the same to the accounts already made.  It asks sd-elevate for each file
#            (`chown-account sdsys <group> <file>`), so the helper's own rules judge the file (inside the accounts directory, called %0
#            or %1, no second hard link) and nothing here chowns by itself.  What it adds is the part the helper cannot know, which
#            account the file belongs to: the directory's group must be an sdg_ group (the shared account's is sdusers, by design, and
#            is skipped by name), and neither the account directory, nor voc, nor the file may be or sit behind a symbolic link, because
#            a member of the group can write in its directory and could otherwise aim this at another account's files.  A file that is
#            already sdsys:<group> is not touched, so a second install does nothing.  A refusal is reported in a WARNING and the install
#            goes on.  Only the files that exist are looked at.  It runs under this script's IFS and set -e: every list is literal.
repair_group_account_files() {   # repair_group_account_files ACCOUNTS_ROOT
    local root="$1" gdir gname gcanon ggroup rel f fcanon cur
    local fixed=0 left=0
    for gdir in "$root"/group_accounts/*; do
        [ -d "$gdir" ] || continue
        gname="${gdir##*/}"
        if [ "$gname" = shared ]; then
            continue
        fi
        gcanon=$(realpath -e -- "$gdir" 2>/dev/null) || continue
        if [ "$gcanon" != "$(realpath -e -- "$root")/group_accounts/$gname" ]; then
            echo "  group account ${gname}: its directory is a symbolic link; left alone"
            left=$((left+1))
            continue
        fi
        ggroup=$(stat -c %G "$gdir" 2>/dev/null) || ggroup=""
        case "$ggroup" in
            sdg_?*) ;;
            *)
                echo "  group account ${gname}: its directory belongs to '${ggroup:-?}', not to an sdg_ group; left alone"
                left=$((left+1))
                continue ;;
        esac
        for rel in voc/%0 voc/%1 '$hold.dic/%0' '$hold.dic/%1'; do
            f="$gdir/$rel"
            if [ ! -e "$f" ] && [ ! -L "$f" ]; then
                continue
            fi
            fcanon=$(realpath -e -- "$f" 2>/dev/null) || fcanon=""
            if [ "$fcanon" != "$gcanon/$rel" ]; then
                echo "  group account ${gname}: ${rel} is a link or sits behind one; left alone"
                left=$((left+1))
                continue
            fi
            cur=$(stat -c %U:%G "$f" 2>/dev/null) || cur=""
            if [ "$cur" = "sdsys:${ggroup}" ]; then
                continue
            fi
            if sudo /usr/local/sbin/sd-elevate chown-account sdsys "$ggroup" "$f"; then
                echo "  group account ${gname}: ${rel} now belongs to ${ggroup} (it was ${cur:-unknown})"
                fixed=$((fixed+1))
            else
                echo "  group account ${gname}: sd-elevate refused ${rel}; left as it is"
                left=$((left+1))
            fi
        done
    done
    if [ "$left" -gt 0 ]; then
        printf "%b\n" "$RED"
        echo "WARNING: ${left} record file(s) of the group accounts were left as they are (listed above)."
        echo "  Each is a file of a group account's VOC or print-hold dictionary that is not in the account's own group, so any SD user"
        echo "  can write it.  Look at each, then give it its group:  sudo /usr/local/sbin/sd-elevate chown-account sdsys <sdg_ group> <file>"
        printf "%b\n" "$NC"
    fi
    if [ "$fixed" -gt 0 ]; then
        echo "  Gave ${fixed} record file(s) of the group accounts their own group."
    elif [ "$left" -eq 0 ]; then
        echo "  Every group account's record files are already in its group."
    fi
}

# 1 Nov 26  S.103 (owner: "sdsys always read/write access to the /home/sd tree. It is up to the administrator the level of external security implemented - realize
#            this is a looser security rule, but the system can not grow to be too complex given our likely audience").  THE sdsys USER IS IN THE GROUP OF EVERY USER
#            ACCOUNT AS DELIVERED, which reverses the F6 ruling of 26 Oct (sdsys in no account's group, a question here asking whether to keep an older membership).
#            The question is gone.  create.account puts the sdsys user in the group of a new account; this puts it in the group of the accounts that are already there,
#            ONCE, and makes each account's VOC and dictionaries writable by the group (sd-elevate sdsys-join, then group-write; what SD itself makes in an account is
#            group-writable already, measured 1 Nov on the don account).  modify.account <account> sdsys-off takes it out of one account, sdsys-on puts it back and
#            repairs the modes.  ONCE is the marker /home/sd/$sdsys.access: with it present this does nothing at all, so that an administrator's later sdsys-off stands
#            across installs.  It is a different file from the marker of the F6 ruling ($groups.ruled, left alone), so that an install made under that ruling gets this
#            default once too.  The marker is in /home/sd, outside the sdsys directory on purpose: deletesdcore.sh removes the sdsys directory on every cycle, and a
#            marker there would be lost by a delete that keeps the accounts.  /home/sd is kept with the accounts and removed with them.
#            Nothing here stops the install: a group the helper could not join, or an account whose modes the helper refused to repair, is reported with the command
#            that repairs it, and the marker is NOT written then, so running this installer again tries again (since 2 Nov 26 an account whose registered place
#            the helper is never given - outside the account directories, no path, a path that does not exist - is reported but does not hold back the marker: below).  It prints what it did.  test-install-sdsysgroups.sh runs this.
# 2 Nov 26   PROJECT_STATUS (95) follow-ups 2 and 3, TIGHTER.  (2) Only the group of a REGISTERED user account is joined: an sdu_ group is walked only when the register
#            (${sdsysdir}/accounts/<name>, read with sudo, the way shared_preflight reads it) holds a record for <name> whose line 3 is that same group.  An sdu_ group
#            that no registered account owns is left alone - it may be an account deleted with its group kept, or a group someone else made - and the install says so in
#            one line; that is not a failure and does not hold back the marker.  (3) The modes are repaired at the account's REGISTERED path (line 1), not at
#            /home/sd/user_accounts/<name>.  sd-elevate group-write is NOT widened: it accepts only a canonical directory directly inside /home/sd/user_accounts or
#            /home/sd/group_accounts.  A registered path outside those is not handed to it at all; the account is named as not repaired and why, in a WARNING of its own,
#            and the marker is still written (running the installer again could not repair it: the place is the reason).  A path inside them is handed over as
#            the register gives it (only a trailing / taken off), so the helper's own refusal of a link or a non-canonical path is what the install reports.
#            After the review the same day: a record with no path, and a path inside them that does not exist, are named with their own reason (the second used to be
#            skipped without a word), in the same WARNING.
sdsys_groups_default() {   # sdsys_groups_default MARKER    (the register is ${sdsysdir}/accounts, as shared_preflight reads it)
    local marker="$1" register="${sdsysdir}/accounts" missing group name reg rgroup dir out rc n_all=0 n_done=0 n_fail=0 failed="" unowned="" outside=""
    if [ -e "$marker" ]; then
        echo "  The place of the sdsys user in the account groups was settled at an earlier install ($marker); nothing is changed."
        return 0
    fi
    missing=$(getent group 2>/dev/null | awk -F: '$1 ~ /^sdu_./ && ("," $4 ",") !~ /,sdsys,/ { print $1 }' | LC_ALL=C sort || true)
    for group in $missing; do
        name="${group#sdu_}"
        rgroup=""
        dir=""
        case "$name" in
            */*|.|..|'') ;;
            *)
                reg="$register/$name"
                if sudo test -f "$reg"; then
                    rgroup=$(sudo sed -n '3p' "$reg" 2>/dev/null || true)
                    dir=$(sudo sed -n '1p' "$reg" 2>/dev/null || true)
                fi
                ;;
        esac
        if [ "$rgroup" != "$group" ]; then
            unowned="${unowned} ${group}"
            continue
        fi
        n_all=$((n_all+1))
        rc=0
        out=$(sudo /usr/local/sbin/sd-elevate sdsys-join "$group" 2>&1) || rc=$?
        # judged on what sd-elevate prints and nothing else: exit 0 without the command is not "joined"
        case "$rc:$out" in
            0:*"usermod -aG ${group} -- sdsys"*)
                n_done=$((n_done+1))
                echo "  the sdsys user is now in the group ${group}"
                dir="${dir%/}"
                case "$dir" in
                    /home/sd/user_accounts/?*|/home/sd/group_accounts/?*)
                        case "${dir#/home/sd/*_accounts/}" in
                            */*) outside="${outside} ${name}"
                                 echo "  the modes of account ${name} were not repaired: its registered path '${dir}' is not directly inside /home/sd/user_accounts or /home/sd/group_accounts, the only places sd-elevate group-write repairs"
                                 dir="" ;;
                        esac
                        ;;
                    '')
                        outside="${outside} ${name}"
                        echo "  the modes of account ${name} were not repaired: its register record has no path (line 1)"
                        ;;
                    *)
                        outside="${outside} ${name}"
                        echo "  the modes of account ${name} were not repaired: its registered path '${dir}' is not directly inside /home/sd/user_accounts or /home/sd/group_accounts, the only places sd-elevate group-write repairs"
                        dir=""
                        ;;
                esac
                if [ -n "$dir" ] && [ ! -d "$dir" ]; then
                    outside="${outside} ${name}"
                    echo "  the modes of account ${name} were not repaired: its registered path '${dir}' does not exist"
                    dir=""
                fi
                if [ -n "$dir" ]; then
                    rc=0
                    out=$(sudo /usr/local/sbin/sd-elevate group-write "$dir" 2>&1) || rc=$?
                    case "$rc:$out" in
                        0:*"sd-elevate: group-write: "*) ;;
                        *)
                            n_fail=$((n_fail+1))
                            failed="${failed} ${group}"
                            echo "  the modes of ${dir} could not be repaired: $(printf '%s\n' "$out" | tail -n 1)"
                            ;;
                    esac
                fi
                ;;
            *)
                n_fail=$((n_fail+1))
                failed="${failed} ${group}"
                echo "  the sdsys user could not be put in ${group}: $(printf '%s\n' "$out" | tail -n 1)"
                ;;
        esac
    done
    if [ "$n_all" -eq 0 ]; then
        echo "  The sdsys user is in the group of every user account already."
    else
        echo "  The sdsys user was put in the group of ${n_done} of ${n_all} account(s)."
    fi
    if [ -n "$unowned" ]; then
        echo "  Left alone, no registered SD account owns them:${unowned}"
    fi
    if [ -n "$outside" ]; then
        printf "%b\n" "$RED"
        echo "WARNING: the modes of these account(s) were not repaired - registered outside the account directories, with no path, or at a path that does not exist:${outside}"
        echo "  The sdsys user is in their groups; make their VOC and dictionaries writable by the account's group by hand (chmod g+rw, setgid on the directories)."
        printf "%b\n" "$NC"
    fi
    if [ "$n_fail" -gt 0 ]; then
        printf "%b\n" "$RED"
        echo "WARNING: ${n_fail} account(s) are not right yet: ${failed# }"
        echo "  Run this installer again, or for each:  modify.account <account> sdsys-on"
        printf "%b\n" "$NC"
        return 0
    fi
    sudo touch "$marker"
    sudo chown sdsys:sdusers "$marker"
    sudo chmod 644 "$marker"
    echo "  Recorded in $marker: the administrator's later modify.account <account> sdsys-off or sdsys-on stands."
}
# --------------------

# Modified by Composer AI - 2026/06/10.
# Auto-detect distribution from /etc/os-release when possible.
# 22 Sep 2026 - word-boundary match, not a colon-joined substring.  The old
#   "${ID_LIKE:-}:${ID}:" pattern needed a colon BEFORE the family name to
#   match, which is only there when something precedes it in the string.  A
#   derivative whose ID_LIKE IS the family, with nothing before it - Linux
#   Mint (ID_LIKE=ubuntu), Pop!_OS (ID_LIKE="ubuntu debian") - built a string
#   with the family name at position zero and so never matched *:ubuntu:*.
#   Real Ubuntu itself was unaffected (ID_LIKE=debian precedes ID=ubuntu), which
#   is why this went unnoticed.  Space-joined with a leading and trailing space
#   makes every field a bounded word regardless of position.
# 04 Oct 2026 - DEBIAN, UBUNTU AND FEDORA ONLY (owner, 4 Oct 2026: "lets drop arch
#   and opensuse and focus on debian, ubuntu and fedora server versions").  The
#   Arch and openSUSE branches are gone and those systems are refused by name.
#   And S.49 with it: RHEL and its clones (Rocky, Alma) list "fedora" in ID_LIKE
#   too, so "rhel" no longer matches and a "rhel" in the list turns a non-Fedora
#   ID away - Solo's detect_distro, owner's ruling of 30 Sep 2026.
# 02 Nov 2026 - S.105: DEBIAN AND UBUNTU ONLY (owner, 2 Nov 2026: "remove Fedora
#   support for this release", and of delete-or-dormant: "Take it out").  The
#   Fedora branch and the RHEL guard are gone; git keeps them.  And the test
#   REFUSES HERE, itself, and is called beside net_preflight - before the banner,
#   the questions, the first sudo and the first change to the machine.  Until
#   now it ran after sudo -v, shared_preflight's sudo reads and the removal of
#   an old download, so an unsupported machine was refused only after those.
#   Reading /etc/os-release needs no sudo.  A machine is accepted when ID or
#   ID_LIKE names debian or ubuntu as a whole word (Debian, Ubuntu, Mint,
#   Pop!_OS); Fedora, RHEL and its clones, Arch, openSUSE, anything else and a
#   machine with no /etc/os-release are refused, exit 1, nothing changed.
#   test-install-distro.sh runs this function on fake os-release files.
detect_distro() {
  local ids=""
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    ids=" ${ID:-} ${ID_LIKE:-} "
  fi
  case "$ids" in *" debian "*|*" ubuntu "*) return 0 ;; esac
  printf "%b\n" "$RED"
  if [ -f /etc/os-release ]; then
    echo "This distribution is not supported (read from /etc/os-release: ${ID:-unknown})."
  else
    echo "This distribution is not supported (there is no /etc/os-release to read)."
  fi
  echo "This installer supports Debian and Ubuntu (and their common derivatives) only."
  echo "Fedora, RHEL and RHEL's clones, Arch and openSUSE are not supported."
  echo "Nothing has been changed."
  printf "%b\n" "$NC"
  exit 1
}
# --------------------
 
if [[ $EUID -eq 0 ]]; then
    echo "This script must NOT be run as root" 1>&2
    # exit
    exit 1
fi
# 22 Nov 26  S.282: AN INSTALL OVER AN INSTALLED SD UPGRADES IT IN PLACE (owner, 21 Nov 2026: "the windows installers just install over and existing
#            installation updating what needs to be updated there is no delete required"; the Windows installers do, both products).  This used to stop
#            here with "Uninstall it before running this script".  It now notes it, and upgrade_over_existing (UPGRADE-OVER, after the source is fetched) runs the
#            package's own uninstaller with the answers that keep the accounts and the configuration, which is the keep cycle the installer already treats as an
#            upgrade (no question about what the site already chose).  test-install-upgradeover.sh runs it.
upgrade_over=0
if [ -f  "/usr/local/sdsys/bin/sd" ]; then
    upgrade_over=1
fi
#
tgroup=sdusers
tuser=$USER
cwd=$(pwd)
# 24 Oct 26 dm  WHERE THE INSTALLER LIVES, for the files that travel beside it in a release package (the changes document, CHANGES-DOC block below).
#            Empty when the script was not run from a file (curl | bash), so nothing is looked for in whatever directory the shell is in.
installer_dir=""
if [ -f "${BASH_SOURCE[0]:-}" ]; then installer_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) || installer_dir=""; fi
sdsysdir="/usr/local/sdsys"
# 02 Oct 26  THE API PORT IS 4247, FIXED (owner, 2 Oct 2026: "make ports 4247 and
#            4249 -- do not allow adjustable ports").  4243 is OpenQM's and
#            ScarletDME's, 4245 upstream SD's; SD Core's full products take 4247
#            and both Solos 4249, so all of them can run on one computer.
sd_api_port=4247

# Define color codes as variables
# note 90–97 Set bright foreground color aixterm (not in standard)
# 91 - bright RED
# 92 - bright GREEN
# 93 - bright YELLOW
# for now stick with standard
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
#
NC='\033[0m' # No Color (reset)
#
# RESTORE-WARN-BEGIN
# 22 Nov 26  S.292 (owner, 21 Nov 2026, Windows chat, relayed T0800: "if the admin says not to delete during a deletion then the system should be put
#            back exactly as it was before the uninstall.  If that is impossible then the admin needs to be warned during the install the exact steps they
#            must take to restore the system exactly as it was." and "If there are warnings they should not be buried in other text.  They need to be
#            explicit, stand out so that they can not be missed."): every restore that did not happen is collected and printed ONCE, as a boxed bold red
#            block with the exact command for each.  This block is the same text in installsdcore.sh and deletesdcore.sh (test-install-restorewarn.sh
#            holds the two equal).  A record is WHAT and COMMAND joined by a tab.  When $SD_RESTORE_WARN_FILE is set each record is also appended there,
#            which is how the install-over carries the uninstaller's records into its own closing block.
restore_warns=()
restore_warn() {   # restore_warn WHAT [COMMAND]: collect one record
    restore_warns+=("$1"$'\t'"${2:-}")
    if [ -n "${SD_RESTORE_WARN_FILE:-}" ]; then printf '%s\t%s\n' "$1" "${2:-}" >> "$SD_RESTORE_WARN_FILE" || true; fi
}
restore_warn_import() {   # restore_warn_import FILE: collect the records another script wrote there
    local line
    [ -f "$1" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        case "$line" in *$'\t'*) restore_warns+=("$line") ;; *) restore_warns+=("$line"$'\t') ;; esac
    done < "$1"
}
# 22 Nov 26  S.299 (owner: "use the same wording and format that windows is using"): the layout and words are SD Core for Windows' (its sd.iss
#            KeptMsg, the owner's approved layout).  WHAT is the item's heading in capitals and COMMAND is ONE line a person types at the colon
#            prompt, which that verb accepts from that person; the records of one heading are one item, its commands in the order collected.
restore_warn_block() {   # restore_warn_block HOW: print every item in bold red, HOW under its heading; print nothing when there are none
    local n=0 rec other title shown seen=$'\n'
    [ "${#restore_warns[@]}" -gt 0 ] || return 0
    printf '\n\033[1;31mWARNING: SOME SETTINGS NEED TO BE FIXED.\n\n'
    for rec in "${restore_warns[@]}"; do
        title="${rec%%$'\t'*}"
        case "$seen" in *$'\n'"$title"$'\n'*) continue ;; esac
        seen+="$title"$'\n'
        n=$((n + 1))
        printf '%s. %s\n%s\nAt the colon prompt type:\n' "$n" "$title" "$1"
        shown=$'\n'
        for other in "${restore_warns[@]}"; do
            [ "${other%%$'\t'*}" = "$title" ] || continue
            case "$shown" in *$'\n'"$other"$'\n'*) continue ;; esac   # collected twice (both scripts of an install-over): typed once
            shown+="$other"$'\n'
            printf '     %s\n' "${other#*$'\t'}"
        done
        printf '\n'
    done
    printf '\033[0m'
}
# RESTORE-WARN-END
# JOB-STEP-BEGIN
# 22 Nov 26  S.299: THE LINE TO TYPE FOR ONE SCHEDULED JOB.  sd-elevate job-set refuses every caller but sdsys, so the step is SD's own set.job, typed
#            as sdsys.  set.job change refuses a job that does not exist and set.job add one that does, so the caller says which.  Only words that
#            set.job accepts are printed from a saved file; otherwise <job> <schedule> is left to fill in, as SD Core for Windows does.  This
#            block is the same text in installsdcore.sh and deletesdcore.sh.
job_step() {   # job_step add|change NAME JOB SCHEDULE: one line to type at the colon prompt
    local LC_ALL=C
    local t='([01][0-9]|2[0-3]):[0-5][0-9]' name_re='^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$' sched_re
    sched_re="^(every (5|10|15|20|30) minutes|hourly|daily $t|weekly (mon|tue|wed|thu|fri|sat|sun) $t|monthly ([1-9]|1[0-9]|2[0-8]) $t)\$"
    if ! [[ "$2" =~ $name_re ]]; then
        printf '%s\n' "(a definition whose name is not plain: it was not used)"
    elif [[ "$3" = backup-all || "$3" = update-accounts ]] && [[ "$4" =~ $sched_re ]]; then
        printf 'set.job %s %s %s %s\n' "$1" "$2" "$3" "$4"
    else
        printf 'set.job %s %s <job> <schedule>\n' "$1" "$2"
    fi
}
# JOB-STEP-END
#
# 03 Nov 26 dm - S.144 (owner, 3 Nov 2026: "for this version the source code will be included in the installer zip so that it does not need to be
#            downloaded during install").  THE RELEASE PACKAGE CARRIES THE SOURCE.  When the folder this script is in holds source/sdb_ai/sd64, the
#            install builds from it: no GitHub check, no clone, and the AI line's documentation comes from source/docs.  The package is checked first,
#            before any question: every file under source/ must be listed in SHA256SUMS and match it, and source/SDCORE-RELEASE must name the commit
#            and branch it was made from.  A mismatch stops the install, because a damaged or changed source tree is not something to compile as root.
#            (The sums find damage; they cannot stop someone who rewrites both.)  Without source/ the install is what it always was: a clone of
#            REPO_BRANCH from REPO_URL.  The build packages still come from the distribution (apt-get), so the machine still needs its package mirror.
#            gplbld/mkrelease.sh makes the package; test-install-package.sh runs this block.
# PACKAGE-SOURCE-BEGIN
pkg_source=""
pkg_commit=""
pkg_branch=""
pkg_pre=""
if [ -n "$installer_dir" ] && [ -d "$installer_dir/source/sdb_ai/sd64" ] && [ ! -L "$installer_dir/source" ]; then
    pkg_bad=""
    if [ ! -f "$installer_dir/SHA256SUMS" ] || [ -L "$installer_dir/SHA256SUMS" ]; then
        pkg_bad="it has no SHA256SUMS"
    elif ! (cd "$installer_dir" && sha256sum --quiet --strict -c SHA256SUMS >/dev/null 2>&1); then
        pkg_bad="a file under source/ does not match SHA256SUMS"
    elif [ "$(cd "$installer_dir" && find source -type f | wc -l)" != "$(grep -c '' "$installer_dir/SHA256SUMS" || true)" ]; then
        pkg_bad="source/ holds files that SHA256SUMS does not list"
    elif [ -n "$(cd "$installer_dir" && find source ! -type f ! -type d | head -1)" ]; then
        pkg_bad="source/ holds something that is neither a file nor a directory"
    else
        pkg_commit=$(sed -n 's/^commit=\([0-9a-f]\{40\}\)$/\1/p' "$installer_dir/source/SDCORE-RELEASE" 2>/dev/null | head -1 || true)
        pkg_branch=$(sed -n 's/^branch=\([A-Za-z0-9._-]\{1,40\}\)$/\1/p' "$installer_dir/source/SDCORE-RELEASE" 2>/dev/null | head -1 || true)
        if [ -z "$pkg_commit" ] || [ -z "$pkg_branch" ]; then pkg_bad="source/SDCORE-RELEASE does not name a commit and a branch"; fi
    fi
    if [ -n "$pkg_bad" ]; then
        printf "%b\n" "$RED"
        echo "This release package cannot be installed: ${pkg_bad}."
        echo "Download the package again, unpack it into an empty folder and run the installer from there."
        printf "%b\n" "$NC"
        exit 1
    fi
    pkg_source="$installer_dir/source"
    # 3 Nov 26 (owner: "put it in the installer, not on the login banner"): a package made from a release-candidate tag (LC2.0-0-rc1) says so at the start and at the end of the install; the version
    #            stamp (LC2.0-0) is the same in a candidate and in the release, so the build that was tested is the build that ships.
    case "$pkg_branch" in *-rc[0-9]*) pkg_pre="$pkg_branch" ;; esac
fi
# PACKAGE-SOURCE-END

# Modified by Composer AI - 2026/06/10.
# sd -start and sd -stop return non-zero when already in the target state.
# Helpers prevent set -e from aborting reinstall/bootstrap mid-install.
# 20 Sep 26 dm - ASTERISKS, LIKE SD'S OWN PROMPTS (owner, 20 Sep, of his
#   install: "#2 does not display *").  "read -s" echoes NOTHING, so the LINUX
#   step looked dead while SD's two steps showed a * per character.  This
#   reads one character at a time and echoes the star itself, handles
#   backspace and DEL, and reads from the terminal rather than stdin - the
#   installer's own stdin may be a pipe.  The password never leaves this
#   shell: it goes into the named variable, and nothing is echoed but stars.
#   SD_PW_TTY exists so the loop can be exercised from a pipe (see its test
#   at the end of this comment block: printf 'abc\n' | SD_PW_TTY=/dev/stdin).
read_password() {
  local prompt=$1 __name=$2 tty=${SD_PW_TTY:-/dev/tty} ch pw=""
  printf '%s' "$prompt" > "$tty"
  while IFS= read -r -s -n1 ch < "$tty"; do
    case "$ch" in
      "") break ;;                                  # Return
      $'\177'|$'\b')
        if [ -n "$pw" ]; then
          pw=${pw%?}
          printf '\b \b' > "$tty"
        fi
        ;;
      *) pw="$pw$ch"; printf '*' > "$tty" ;;
    esac
  done
  printf '\n' > "$tty"
  printf -v "$__name" '%s' "$pw"
}

sd_install_stop() {
  sudo "${sdsysdir}/bin/sd" -stop >/dev/null 2>&1 || true
}

# 20 Sep 26 dm - QUIET ON THE HAPPY PATH (owner, 20 Sep, reading an install):
#   "SD (64 Bit) has been started" and its shutdown twin landed in the middle
#   of the password steps, between the explanation and the prompt.  Only the
#   SUCCESSFUL start is silenced; every failure path below still prints, and
#   the retry and the red failure are untouched - a start that did not happen
#   must say so.
sd_install_start() {
  if sudo "${sdsysdir}/bin/sd" -start >/dev/null; then
    return 0
  fi
  printf "%b\n" "$YELLOW"
  echo "sd -start failed; stopping any running instance and retrying."
  printf "%b\n" "$NC"
  sd_install_stop
  sleep 1
  if sudo "${sdsysdir}/bin/sd" -start; then
    return 0
  fi
  printf "%b\n" "$RED"
  echo "Could not start SD server."
  printf "%b\n" "$NC"
  return 1
}
# --------------------

#
# 04 Oct 26 - S.57: before the banner, the questions and the first sudo.
# 02 Nov 26 - S.105: the distribution as well, first (no network test for a
#            machine that would be refused anyway).
detect_distro
if [ -z "$pkg_source" ]; then net_preflight github.com 443; fi   # S.144: a release package carries the source, nothing is fetched from GitHub
clear
printf "%bSD installer%b\n" "$RED" "$NC"
echo -----------------------
echo
# 20 Sep 26 dm - THE WARNING BLOCK IS GONE (owner, 20 Sep).  It opened every
#   install with "modified by AI ... very experimental ... DO NOT USE IN A
#   PRODUCTION ENVIRONMENT", which contradicts the project's own stance that
#   this version ships for production (CLAUDE.md, owner 9 Sep 2026), and the
#   "do not install in parallel with a standard SD" line describes a situation
#   the installer refuses for itself (installsdcore.sh:152).
printf "%bFor this install script to work you must have sudo installed\n" "$GREEN"
printf "and be a member of the sudo group.  Also, systemd must be enabled.%b\n" "$NC"
echo
# 20 Sep 26 dm - THE "Installer tested on ..." LINE WAS GONE (owner, 20 Sep):
#   it named one distribution and one version, so it aged the moment either
#   moved, and it answered a question nobody installing here is asking.
# 22 Sep 2026 - BACK, ON THE OWNER'S DIRECT INSTRUCTION OF THAT DAY, updated to
#   the current release under test.  The 20 Sep reasoning was not wrong; the
#   owner is choosing to accept that cost again rather than leave the line out.
# 11 Nov 2026 - the owner (S.150): the line says "Tested on current versions of Debian and Ubuntu", so it no longer ages with a version number.
echo "Tested on current versions of Debian and Ubuntu."
echo
# --------------------
# 09 Sep 26  Was "from the selected branch", plus a paragraph offering the local
#            repository.  There is no selection any more: main, from GitHub.
# 10 Oct 26  Named "the main branch" whatever REPO_BRANCH was, so the copy a release
#            zip carries (pinned to a tag) said main while it installed the tag.
#            It now says what it will clone.
if [ -n "$pkg_source" ]; then
    if [ -n "$pkg_pre" ]; then echo "This package is the pre-release ${pkg_pre}, for testing."; fi
    echo "This script will compile the SD source code in this package (${pkg_branch}, commit ${pkg_commit:0:12})"
    echo "and install SD."
    echo
    echo "The build copy is temporary and is removed when the install finishes."
else
    echo "This script will download the SD source code (${REPO_BRANCH}) from"
    echo "${REPO_URL}, compile it and install SD."
    echo
    echo "The download is temporary and is removed when the install finishes."
fi
echo
# 30 Nov 26 dm  S.316: THE "Continue?" THAT WAS HERE MOVED AFTER THE QUESTIONS (CONFIRM block, below START-ASK), so it confirms a summary
#            of the answers, as SD Core Solo for Linux's does and as SD Core for Windows' Ready page does; still before anything is changed.
# --------------------
# Remote-access prompts (owner, 10 Sep 2026, approach B).  Asked up front so the
# rest of the install runs unattended.  Since 29 Nov 26 (S.315, below) they are two menus of three:
# ssh  none   -> openssh-server is not installed; every sshd step below skips.
#      local  -> openssh-server installed if absent (its package starts it and enables it at boot); no firewall rule for 22.
#      remote -> as local, and sshd enabled at boot + an allow rule for 22/tcp.
# API  none   -> sdclient.socket neither started nor enabled (as remote.api off leaves it).
#      local  -> the API listens on 127.0.0.1:$sd_api_port only.
#      remote -> the listener rebound to 0.0.0.0:$sd_api_port + an allow rule for $sd_api_port/tcp.
# 14 Nov 26  NOT ASKED ON AN UPGRADE (owner, 14 Nov 2026: "those questions should not be asked during an upgrade if the config file has been saved.  If
#            closed they stay closed, if open they stay open").  deletesdcore.sh moved the saved configuration to /home/sd/sd.conf; when it is there the
#            two questions are skipped (keep_access=y).  ssh is then left exactly as the machine has it (allow_ssh=n changes nothing, and the uninstaller
#            does not touch sshd or port 22).  The API is put back as it was in the API-KEEP block below, from the note the uninstaller left.
#            test-install-keepaccess.sh runs this block.
# 29 Nov 26  S.315: SIX OUTCOMES, ASKED AS TWO MENUS - SD Core for Windows' (owner, 29 Nov 2026: "Linux should never have deviated from that.  If the ssh
#            server is already installed it is not removed and the question to ask about installing the ssh server is not asked", then "You have three
#            options for ssh: 1. no ssh server 2. local ssh access only 3. local and remote ssh access - and then the same type of question for API - of
#            course if the ssh server is already installed there would be only two ssh options").  ssh_choice and api_choice are none, local or remote
#            (ssh_choice is kept on an upgrade, and API-KEEP turns api_choice back into what the API was); allow_ssh / allow_api stay y for remote only.
#            Enter is the tightest choice offered: no ssh server (local only when one is installed), and no API.  Anything else is asked again.
#            openssh-server is installed only for local or remote (SSH-PACKAGE, below), never removed; sshd_installed is asked before the packages go in.
sshd_installed() { command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; }
# ACCESS-ASK-BEGIN
allow_ssh=n
allow_api=n
keep_access=n
ssh_choice=none
api_choice=none
sshd_had=n
if sshd_installed; then sshd_had=y; fi
printf "%b\n" "$YELLOW"
# 22 Nov 26  S.282: an install over an installed SD keeps access as an upgrade does.  The keep-configuration uninstall that saves the API's note runs only
#            later (UPGRADE-OVER, after the source is fetched), so /home/sd/sd.conf is not there yet; without the upgrade_over test the first VM run of
#            the install-over asked both questions and the answer replaced what the administrator had.
if [ -f /home/sd/sd.conf ] || [ "${upgrade_over:-0}" -eq 1 ]; then   # ${...:-0}: test-install-keepaccess.sh runs this block alone
    keep_access=y
    ssh_choice=kept
    api_choice=local
    echo "Access from other computers (ssh and the API) is kept as it was: the configuration was saved."
else
    if [ "$sshd_had" = y ]; then
        echo "The ssh server is already installed; it is kept."
        echo "ssh access to this computer:"
        echo "  1) local ssh access only"
        echo "  2) local and remote ssh access"
        while :; do
            read -r -p "Choose 1 or 2 (Enter for 1): " ans_ssh || ans_ssh=""
            case $ans_ssh in
                ""|1 ) ssh_choice=local; break;;
                2 ) ssh_choice=remote; break;;
                * ) echo "Please answer 1 or 2.";;
            esac
        done
    else
        echo "ssh access to this computer:"
        echo "  1) no ssh server"
        echo "  2) local ssh access only"
        echo "  3) local and remote ssh access"
        while :; do
            read -r -p "Choose 1, 2 or 3 (Enter for 1): " ans_ssh || ans_ssh=""
            case $ans_ssh in
                ""|1 ) ssh_choice=none; break;;
                2 ) ssh_choice=local; break;;
                3 ) ssh_choice=remote; break;;
                * ) echo "Please answer 1, 2 or 3.";;
            esac
        done
    fi
    echo
    echo "SD API access (TCP port $sd_api_port):"
    echo "  1) no API"
    echo "  2) local API access only"
    echo "  3) local and remote API access"
    while :; do
        read -r -p "Choose 1, 2 or 3 (Enter for 1): " ans_api || ans_api=""
        case $ans_api in
            ""|1 ) api_choice=none; break;;
            2 ) api_choice=local; break;;
            3 ) api_choice=remote; break;;
            * ) echo "Please answer 1, 2 or 3.";;
        esac
    done
    if [ "$ssh_choice" = remote ]; then allow_ssh=y; fi
    if [ "$api_choice" = remote ]; then allow_api=y; fi
fi
# ACCESS-ASK-END
# 1 Nov 26   THE QUESTION ABOUT THE INSTALLING USER'S ACCESS GATES, BACK (owner, 1 Nov 2026: "we need to add that back", then "Every gate", confirmed after the
#            warning).  Asked here, up front with the others, so the rest of the install runs unattended.  The answer is NO unless y or yes is typed.  It is not
#            asked when the account already exists: an upgrade keeps what it has and nothing below touches an existing account.  open_installer_gates and
#            open_installer_sdsys (above) do the opening, after the account is made; test-install-opengates.sh runs this block.
# GATES-ASK-BEGIN
open_gates=n
tuser_lc=$(printf '%s' "$tuser" | LC_ALL=C tr 'A-Z' 'a-z')
if [ ! -d "/home/sd/user_accounts/${tuser_lc}" ]; then
    echo
    echo "A new SD account starts with every access gate closed: ssh, the API, the shell, OS.EXECUTE, SD.ACCOUNTS,"
    echo "changing the VOC, programs and dictionaries, the recovery copy, SDNet, the shared account's files, the files-only"
    echo "login (with its write and admin rights), the AI, pins, and the sdsys user in the account's group."
    echo "On a machine you are testing on, you can open all of them for ${tuser}'s account now."
    echo "SDSYS can close any of them again later with modify.account."
    # 30 Nov 26 dm  AN INVALID ANSWER IS ASKED AGAIN (owner, 30 Nov 2026, relayed by SD Core for Windows, a parity decision for both ports:
    #               "the installer menus should be checked for an invalid response to any of the install questions and ask again on an
    #               invalid entry", "invalid entry check during the install should be true for both Solo and Core").  y/yes, n/no or Enter
    #               (no) are taken; anything else is asked again; an input that ends is Enter.  test-install-opengates.sh.
    while :; do
        read -r -p "Open every access gate for ${tuser}'s SD account? (y/N) " yn_gates || { yn_gates=""; break; }
        case $yn_gates in
            [yY]|[yY][eE][sS] ) open_gates=y; break;;
            ""|[nN]|[nN][oO] ) break;;
            * ) echo "Please answer y or n.";;
        esac
    done
fi
# GATES-ASK-END
# 02 Nov 26  S.106: the question about the authenticator code for SDSYS over ssh (S.95) is gone with the code (owner: password only for this release).  SDSYS over ssh stays
#            shut as delivered.
# 14 Nov 26  S.155: NO QUESTION ABOUT SDSYS OVER SSH (owner, 13 Nov 2026, Windows chat: "should we always install remote ssh admin off and then the admin has to turn it
#            on, preventing the need to enter that password during install or even ask about remote ssh admin.  It's just an available feature that can be turned on";
#            then "i like the design better and would prefer it in both versions").  It is delivered shut and opened with  sudo sd-elevate sdsys-ssh on  or
#            remote.sdsys on.  The closing summary (SDSYS-SSH-SUMMARY) still reports the state and says how to open it from an ordinary login, which is what a server
#            with no screen needs (the reason for the 7 Nov question).  The installer opens it only to keep an upgrade as it was (SDSYS-SSH-STATE);
#            test-install-sdsysssh.sh holds both.
# 03 Nov 26 dm  WHERE A SESSION STARTS (owner, 3 Nov 2026: "Can that be a question asked during the install?", then "the home/prompt question").  The
#            home screen as delivered; the command prompt on p.  An upgrade that kept the accounts offers what the site had (deletesdcore.sh kept
#            start.default as /home/sd/start.default.saved), so it does not quietly go back to the home screen.  The answer is applied by the
#            START-SET block below with set.start.default; an account with a start word of its own (modify.account) keeps it.  test-install-start.sh.
# 14 Nov 26 dm  NOT ASKED ON AN UPGRADE (owner, 14 Nov 2026: "it is still asking the home screen or command prompt question, that should just take the
#            existing situation").  An upgrade - the accounts kept (/home/sd/user_accounts is there) or a saved start.default - keeps where sessions
#            started: the home screen only when the saved word is menu; anything else, NOTHING SAVED included, is the prompt (owner, 14 Nov 2026:
#            "an upgrade from 1.1-3 will always be prompt, so the installer should assume that if there is no setting" - L1.1-3's own deleter saves
#            nothing, and this release's deleter always saves menu or terminal).  Only a fresh install asks.
# START-ASK-BEGIN
start_choice=menu
start_saved=$(head -1 /home/sd/start.default.saved 2>/dev/null | tr -d '[:space:]' | tr 'A-Z' 'a-z' || true)
echo
if [ -n "$start_saved" ] || [ -d /home/sd/user_accounts ]; then
    if [ "$start_saved" != menu ]; then start_choice=terminal; fi
    if [ "$start_choice" = terminal ]; then
        echo "New sessions start where they did before: at the command prompt."
    else
        echo "New sessions start where they did before: at the home screen."
    fi
else
    # 30 Nov 26 dm  an invalid answer is asked again (owner, 30 Nov 2026, as at GATES-ASK): h/home, p/prompt or Enter (home).
    while :; do
        read -r -p "Start new sessions at the home screen or at the command prompt? (H/p) " yn_start || { yn_start=""; break; }
        case $yn_start in
            [pP]|[pP][rR][oO][mM][pP][tT] ) start_choice=terminal; break;;
            ""|[hH]|[hH][oO][mM][eE] ) break;;
            * ) echo "Please answer h or p.";;
        esac
    done
fi
# START-ASK-END
# 30 Nov 26 dm  S.316 - CONFIRM AFTER A SUMMARY, DEFAULT NO (owner, 30 Nov 2026, approving "have both Linux installers confirm after a summary of
#            your answers, default no ... It also matches Windows, whose Ready page lists the choices before Install": "your recommendations are
#            fine").  It was asked before the questions, so the answers were never shown back.  Enter, n, or anything but y / yes ends the install
#            here, and nothing has been changed yet (sudo -v, below, is the first privileged step).  test-install-confirm.sh runs this block.
# CONFIRM-BEGIN
echo
echo "Ready to install:"
case "$ssh_choice" in
    kept)   echo "  ssh access   : kept as it was (the configuration was saved)" ;;
    none)   echo "  ssh access   : no ssh server" ;;
    local)  echo "  ssh access   : local ssh access only" ;;
    remote) echo "  ssh access   : local and remote ssh access" ;;
esac
if [ "$keep_access" = y ]; then
    echo "  API access   : kept as it was (the configuration was saved)"
else
    case "$api_choice" in
        none)   echo "  API access   : no API" ;;
        local)  echo "  API access   : local API access only (port $sd_api_port)" ;;
        remote) echo "  API access   : local and remote API access (port $sd_api_port)" ;;
    esac
fi
if [ -d "/home/sd/user_accounts/${tuser_lc}" ]; then
    echo "  access gates : ${tuser}'s account exists and keeps its own"
elif [ "$open_gates" = y ]; then
    echo "  access gates : every gate open for ${tuser}'s account"
else
    echo "  access gates : closed for ${tuser}'s account"
fi
if [ "$start_choice" = terminal ]; then echo "  sessions     : start at the command prompt"; else echo "  sessions     : start at the home screen"; fi
# 30 Nov 26 dm  an invalid answer is asked again (owner, 30 Nov 2026, as at GATES-ASK): y/yes installs; n/no or Enter stops; an ended input stops.
while :; do
    read -r -p "Continue? (y/N) " yn || { yn=""; break; }
    case $yn in
        [yY]|[yY][eE][sS]|""|[nN]|[nN][oO] ) break ;;
        * ) echo "Please answer y or n." ;;
    esac
done
case $yn in
    [yY]|[yY][eE][sS] ) echo ;;
    * ) echo "Not installed: nothing was changed."; exit 0 ;;
esac
# CONFIRM-END
# 1 Nov 26  S.103: the question that was here (whether to keep the sdsys user in the group of the accounts an earlier release had put it in; the F6 ruling of 26 Oct) is
#            gone with the ruling: the sdsys user is in the group of every user account as delivered (sdsys_groups_default, below).
printf "%b\n" "$NC"
# --------------------
#
# 09 Sep 26  The local-repository probe is gone with the <L> menu option it fed.
#
printf "%b\n" "$GREEN"
echo "If requested, enter your account password:"
printf "%b\n" "$YELLOW"
#
# Modified by Composer AI - 2026/06/10.
# Refresh sudo credentials with sudo -v instead of sudo date.
# sudo date &>/dev/null
# 10 Sep 26  A CALLER WHO CANNOT SUDO IS REFUSED HERE, IN WORDS, BEFORE
#            ANYTHING IS CHANGED.  This was a bare "sudo -v": the credential
#            check was already the right test, but the failure was sudo's own
#            error and a set -e abort - true, and it names nothing the person
#            can act on.  Owner's ruling, 10 Sep 26.  Every privileged step in
#            this script shells to sudo, so without this the install fails
#            part-way through, after it has begun changing the machine.
if ! sudo -v; then
    printf "%b\n" "$RED"
    echo "This installer needs sudo, and ${USER} cannot use it."
    echo "sudo is not installed, or ${USER} is not in the sudo group."
    printf "%b\n" "$NC"
    exit 1
fi
# 18 Oct 26 - S.66: an account already named shared that is not SD's own stops the
#            install here, before the first package or change to the machine.
if ! shared_preflight; then
    exit 1
fi
# --------------------
clear
echo
# 09 Sep 26  The "Save downloaded source to a directory under your home folder?"
#            question is gone.  The download is working material, not something
#            the user is left holding: it is always removed when the install
#            finishes.  Somebody who wants the source clones the repository.
# Modified by Composer AI - 2026/06/10.
# Quote path variables when removing the temporary clone directory.
# rm -fr $cwd/$dflt_git_folder
# 09 Sep 26  sudo, and for the same reason as the cleanup at the end of the
#            script: a previous run that got as far as "sudo make" left
#            root-owned gplobj/ and terminfo/ behind, and an ordinary rm cannot
#            remove those.
sudo rm -fr "${dflt_git_folder}"
# --------------------
printf "%b\n" "$NC"
#
# 02 Nov 26 - S.105: detect_distro is no longer called here: it runs, and refuses,
#            before the banner (beside net_preflight).  Only Debian and Ubuntu reach
#            this point, so the packages below are apt-get's alone.
# 22 Sep 2026 - ARCH, FEDORA AND OPENSUSE RESTORED (owner, 22 Sep 2026).  They
#            were removed 09 Sep 26 "deliberately and temporarily" while the
#            Debian/Ubuntu branch was stabilised, on the understanding they
#            would return once it was; that day has come.  The manual a/d/f/s
#            distribution menu stays gone - detect_distro() decides, or the
#            refusal fires (since 02 Nov 26, S.105, inside detect_distro(),
#            which is called above, before the banner).
#
# NOTE the pre-09-Sep Arch branch also START-ed and ENABLE-d sshd, which no
# other branch did.  That asymmetry is deliberately NOT restored here: whether
# SD turns an ssh server on is a decision, not an install detail (PRE_RELEASE
# 13), and it is handled once, uniformly, for every distro, by the allow_ssh
# prompt near the end of this script (systemctl enable --now ssh || sshd).
#
# 14 Sep 26 dm - S.18: libbsd/libbsd-dev/libbsd-devel dropped from every
# branch, restored or not.  Its one use was getpeereid() in linuxio.c, for the
# retired APILOGIN=0 API login; the Makefile no longer links -lbsd.
#
# 15 Sep 26 dm - S.19: an OpenSSL development package added to every branch.
# Every API connection is TLS 1.3; sd and the client library link libssl
# (gplsrc/sd_tls.c, sd_tlssrv.c).  Arch does not split a -devel package for
# openssl the way Debian, Fedora and openSUSE do; installing "openssl" there
# carries the headers already.
#
# 02 Nov 26 - S.106: libpam0g-dev (added 1 Nov 26 for SD's own PAM module) is off the
# list again with the module: nothing in the tree builds against the PAM headers now.
#
# 04 Oct 26 - the Arch and openSUSE branches are removed (owner, 4 Oct 2026; see
# detect_distro).
# 02 Nov 26 - S.105: the Fedora (dnf) branch is removed too, and the refusal of an
# unknown distribution moved up into detect_distro, before the banner.  What is
# left is the apt-get install, unconditionally.
echo "Detected a Debian or Ubuntu based distribution from /etc/os-release."
# 04 Oct 26 - "openssl" (the command, sd-elevate tls-show runs it) is on the list
#   because a machine can lack it; the package stays for that reason.
# 03 Nov 26 - S.94: "gpm" (the console mouse daemon) is on the list (owner, 3 Nov 2026: "the decision was the the installer
#   installs gpm, not mentions it"), so the full-screen tools have a mouse on a bare Linux console out of the box: SD talks to
#   /dev/gpmctl itself (gplsrc/gpmmouse.c, no libgpm).  The installer neither enables nor starts gpm.service: the Debian and
#   Ubuntu package's own postinst enables it on a new installation and starts it (deb-systemd-helper enable, deb-systemd-invoke
#   start), and a machine where the administrator disabled it stays as he left it.  It does nothing in a desktop terminal or
#   over ssh (SD asks it only for the terminal type linux).  deletesdcore.sh leaves it installed, as it leaves git and lynx.
#   test-install-packages.sh runs this block.
# 07 Nov 26 - gpm has an apt-get call of its own after the required one, and its failure is a warning, not the end of the install
#   (owner, 7 Nov 2026: in a container "gpm couldn't be installed and the installation failed ... a gpm installation failure
#   doesn't kill the install").  SD runs without gpm: there is simply no mouse on a bare console.  A failed install is removed
#   again (best effort), so that a package dpkg left half-configured does not make every later apt-get on the machine fail.
# PACKAGES-BEGIN
if ! sudo apt-get -y install git build-essential micro lynx libsodium-dev libssl-dev openssl python3-dev; then
    printf "%b\n" "$RED"
    echo "Package installation using apt-get failed.  Exiting script."
    echo "Verify your internet connection and then try again."
    printf "%b\n" "$NC"
    exit 1
fi
# 17 Nov 26 - gpm is NOT ASKED FOR where there is no console mouse device (/dev/input/mice): a container (measured: an LXC host, 17 Nov,
#   "Could not open /dev/input/mice", the package's postinst fails, dpkg keeps it half-configured and every later apt-get on the machine
#   stops on it - the owner's remote install) or a machine with no console mouse, where gpm could do nothing anyway.  And where it is asked
#   for and fails, it is PURGED (dpkg --purge --force-remove-reinstreq when apt-get cannot, as a package whose own scripts fail is exactly
#   the case), and the install says the command to finish if dpkg still holds it.  SD_CONSOLE_MOUSE names another device, for the free check.
console_mouse=${SD_CONSOLE_MOUSE:-/dev/input/mice}
if [ ! -e "$console_mouse" ]; then
    echo "This machine has no console mouse device ($console_mouse): gpm is not installed (SD runs without it; there is no mouse on a bare console)."
elif ! sudo apt-get -y install gpm; then
    sudo apt-get -y purge gpm > /dev/null 2>&1 || sudo dpkg --purge --force-remove-reinstreq gpm > /dev/null 2>&1 || true
    printf "%b\n" "$RED"
    echo "WARNING: gpm could not be installed; the install goes on without a mouse on the Linux console.  To add it later:  sudo apt-get install gpm"
    if dpkg -s gpm > /dev/null 2>&1; then
        echo "WARNING: dpkg still holds gpm half-installed, and other apt-get commands will fail until it is gone:  sudo dpkg --purge --force-remove-reinstreq gpm"
    fi
    printf "%b\n" "$NC"
fi
# PACKAGES-END
# 29 Nov 26 - S.315: openssh-server is OFF the required list (owner, 29 Nov 2026: "If the ssh server is already installed it is not removed and the question
#   to ask about installing the ssh server is not asked").  It is installed here only for "local ssh access only" or "local and remote ssh access", and
#   only when no server is there; its failure stops the install as the required call's does.  sshd_present is measured AFTER, and every sshd step below
#   (the ssh boundary, enabling sshd, port 22, the summary) goes by it, so "no ssh server" - or an upgrade of a machine that has none - writes nothing for
#   sshd.  test-install-sshchoice.sh runs this block.
# SSH-PACKAGE-BEGIN
if [ "$ssh_choice" = local ] || [ "$ssh_choice" = remote ]; then
    if [ "$sshd_had" = y ]; then
        echo "The ssh server is already installed; it is kept."
    elif ! sudo apt-get -y install openssh-server; then
        printf "%b\n" "$RED"
        echo "Package installation using apt-get failed (openssh-server).  Exiting script."
        echo "Verify your internet connection and then try again."
        printf "%b\n" "$NC"
        exit 1
    fi
fi
sshd_present=n
if sshd_installed; then sshd_present=y; fi
# SSH-PACKAGE-END
# 03 Dec 26 - S.337 (agreed with SD Core for Windows, its 439): an ssh server THIS install added is recorded in /etc/sdcore/sshd-by-sd, whichever ssh
#   answer added it, so remote.ssh off can bind it to this computer again later (sd-elevate reads only that the file is there).  A server that was
#   already installed is not recorded and is never reconfigured.  The record is not removed by the uninstaller, which leaves the server installed.
#   test-install-sshchoice.sh runs this block.
# SSHD-BYSD-BEGIN
sshd_rec=/etc/sdcore/sshd-by-sd
if [ "$sshd_had" = n ] && [ "$sshd_present" = y ]; then
    if sudo mkdir -p "${sshd_rec%/*}" \
        && printf '%s\n' '# The ssh server on this computer was installed by SD Core (sd-elevate reads only that this file is here): remote.ssh off binds it to this computer.' \
            | sudo tee "$sshd_rec" > /dev/null \
        && sudo chmod 0644 "$sshd_rec"; then
        echo "Recorded that this install added the ssh server ($sshd_rec)."
    else
        echo "WARNING: could not record that this install added the ssh server ($sshd_rec); remote.ssh off will then move the firewall rule only."
    fi
fi
# SSHD-BYSD-END
# run this along as only required on Ubuntu 26.04 and
# don't want to abort if not found on earlier distributions
sudo apt-get -y --ignore-missing install libcrypt-dev || true
#
# 22 Sep 2026 - have_ufw computed once, here, rather than re-probed at each of
#   the two call sites and again in the closing summary.  ufw is Debian/
#   Ubuntu's usual firewall front-end, but a machine may have none.  Both call
#   sites already no-op safely without it (command -v guarded); what did not
#   follow was the closing summary, which claimed a rule was added
#   unconditionally - see below.
# 04 Oct 2026 - firewalld as well as ufw (owner, 4 Oct 2026: "yes - for both sd
#   core and sd solo").  The front end is chosen as sd-elevate's fw_kind
#   chooses it, so the installer and REMOTE.API/REMOTE.SSH touch the same rules:
#   an active one first, then an installed one (ufw before firewalld).  A stopped
#   firewalld gets the rule in its saved configuration (firewall-offline-cmd), as
#   an inactive ufw does, so starting it later does not shut SD out.
#   "Running" is asked of systemd, not of "firewall-cmd --state": polkit refuses
#   that to an ordinary user ("Authorization failed"), so a running firewalld
#   read as stopped and got no live rule.
# 02 Nov 26 - S.105: firewalld STAYS with Fedora gone.  Debian and Ubuntu package
#   it (apt install firewalld) and the choice above is by what is installed and
#   running, not by distribution; without it REMOTE.SSH / REMOTE.API would say
#   "no firewall" on a Debian machine that runs firewalld, and add no rule.
fwd_up() { systemctl is-active --quiet firewalld 2>/dev/null; }
# 22 Nov 26  S.294: or /usr/sbin/ufw - an ordinary user's PATH on Debian has no /usr/sbin, so `command -v ufw` found nothing, an ACTIVE ufw got no API rule and
#            the summary said "no ufw or firewalld found" (seen on the VM).  sudo finds ufw through its own secure_path.  Solo's fix of the same day is S.288.
have_ufw() { command -v ufw >/dev/null 2>&1 || [ -x /usr/sbin/ufw ]; }
fw_tool=none
if have_ufw && sudo ufw status 2>/dev/null | grep -q '^Status: active'; then fw_tool=ufw
elif command -v firewall-cmd >/dev/null 2>&1 && fwd_up; then fw_tool=firewalld
elif have_ufw; then fw_tool=ufw
elif command -v firewall-cmd >/dev/null 2>&1 || command -v firewall-offline-cmd >/dev/null 2>&1; then fw_tool=firewalld
fi
# 29 Nov 26 - S.315: whether that firewall is ON, for the closing summary of "local ssh access only": port 22 is kept from other computers only by an active one.
fw_active=n
if { [ "$fw_tool" = ufw ] && sudo ufw status 2>/dev/null | grep -q '^Status: active'; } || { [ "$fw_tool" = firewalld ] && fwd_up; }; then fw_active=y; fi
# 03 Dec 26 - S.333 (owner, 3 Dec 2026: "Every zone, as Windows"): with firewalld the rule goes into EVERY ACTIVE zone (firewall-cmd --get-active-zones),
#   runtime and saved, with no --reload, as sd-elevate's fwd_add_allow does; a zone that already admits the port gets nothing.  Each zone it is added to
#   is written in /etc/sdcore/fw-zones ("PORT/PROTO ZONE"), the record remote.ssh off / remote.api off and deletesdcore.sh remove by, so they never take
#   out a rule SD did not add.  With no active zone, or firewalld stopped, the default zone is used and said.  A second argument, a list of zones, is
#   an upgrade putting back the zones the API was open in before (deletesdcore.sh noted them): a zone the administrator closed by hand is not in it,
#   and stays closed.  test-install-fwzones.sh runs these functions.
# FW-ZONES-BEGIN
fwd_rec=/etc/sdcore/fw-zones
fwd_zone_ok() { case "$1" in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac; return 0; }
fwd_zones_now() {   # the zones a rule goes to, one per line; the fallback is said on stderr
    local z
    if fwd_up; then
        z=$(sudo firewall-cmd --get-active-zones 2>/dev/null | grep -v '^[[:space:]]' | awk '{ print $1 }' || true)
        if [ -n "$z" ]; then printf '%s\n' "$z"; return 0; fi
        echo "firewalld has no active zone, so the rule goes to its default zone." >&2
        sudo firewall-cmd --get-default-zone 2>/dev/null
    else
        echo "firewalld is not running, so the rule goes to its default zone's saved configuration." >&2
        sudo firewall-offline-cmd --get-default-zone 2>/dev/null
    fi
}
fwd_zone_allows() {   # fwd_zone_allows ZONE PORT/PROTO - the zone's saved configuration admits it (target ACCEPT, an entry or range, the ssh service for 22)
    # 03 Dec 26 S.342: the command is an ARRAY.  As a string ("sudo firewall-cmd --permanent --zone=...") it was never split under this
    #   script's IFS=$'\n\t', so it ran as one word that is no command: no zone ever "admitted" a port, and the installer added and RECORDED
    #   22/tcp in a zone that carries the ssh service (measured on a real install) - a record remote.ssh off and the uninstaller remove by.
    local -a saved
    if fwd_up; then saved=(sudo firewall-cmd --permanent --zone="$1"); else saved=(sudo firewall-offline-cmd --zone="$1"); fi
    [ "$("${saved[@]}" --get-target 2>/dev/null)" = ACCEPT ] && return 0
    "${saved[@]}" --query-port="$2" >/dev/null 2>&1 && return 0
    [ "$2" = 22/tcp ] && "${saved[@]}" --query-service=ssh >/dev/null 2>&1
}
fwd_record_add() {   # fwd_record_add PORT/PROTO ZONE
    sudo mkdir -p /etc/sdcore || return 1
    if ! sudo test -f "$fwd_rec"; then
        printf '%s\n' '# The firewalld zones SD Core added a rule to (sd-elevate, installsdcore.sh): "PORT/PROTO ZONE" a line.  Closing removes exactly these.' \
            | sudo tee "$fwd_rec" > /dev/null || return 1
        sudo chmod 0644 "$fwd_rec"
    fi
    sudo grep -qxF -- "$1 $2" "$fwd_rec" && return 0
    printf '%s %s\n' "$1" "$2" | sudo tee -a "$fwd_rec" > /dev/null
}
fwd_allow_zones() {   # fwd_allow_zones PORT/PROTO [ZONES] - every active zone, or only the listed ones
    local z zones bad=0
    # 03 Dec 26 S.342: a ZONES list comes from api-access.saved's "zones: public work" (spaces); this script's IFS splits on newlines and tabs
    #   only, so the list is put one zone a line.  As one word it failed fwd_zone_ok and NO zone was reopened at a reload, though it said so.
    if [ "$#" -ge 2 ]; then zones=$(printf '%s\n' "$2" | tr ' ' '\n'); else zones=$(fwd_zones_now); fi
    for z in $zones; do
        fwd_zone_ok "$z" || continue
        if fwd_zone_allows "$z" "$1"; then echo "firewalld zone $z already admits $1; nothing added there."; continue; fi
        if fwd_up; then
            sudo firewall-cmd -q --zone="$z" --add-port="$1" && sudo firewall-cmd -q --permanent --zone="$z" --add-port="$1" || { bad=1; continue; }
        else
            sudo firewall-offline-cmd --zone="$z" --add-port="$1" > /dev/null || { bad=1; continue; }
        fi
        fwd_record_add "$1" "$z" || bad=1
        echo "firewalld: $1 added to zone $z."
    done
    [ "$bad" -eq 0 ]
}
# FW-ZONES-END
fw_allow() {   # fw_allow PORT/PROTO [ZONES] - an allow rule in whichever firewall fw_tool names (ZONES: firewalld only, see above)
    case "$fw_tool" in
        ufw) sudo ufw allow "$1" ;;
        firewalld) fwd_allow_zones "$@" ;;
        *) return 0 ;;
    esac
}

# Modified by Composer AI - 2026/06/10.
# Confirm build tools are available after distribution packages are installed.
require_command git
require_command make
require_command python3
require_command python3-config
# --------------------

echo
# 09 Sep 26  The <M>ain / <D>evelopment / <L>ocal menu is gone.  There is one
#            source: the main branch at GitHub.  The development branch is not
#            something to hand an end user, and the local-repository option
#            installed whatever happened to be sitting in ./sdb_ai, which is not
#            a decision an installer should offer either.
# 03 Nov 26 dm - S.144: from a release package, the source is copied (the package itself is never written: the build makes root-owned files).
if [ -n "$pkg_source" ]; then
    echo "Installing ${pkg_branch} from the package: ${installer_dir}"
    mkdir -p "$dflt_git_folder"
    cp -a "$pkg_source/." "$dflt_git_folder/"
    REPO_BRANCH="$pkg_branch"
    REPO_URL="package:${installer_dir}"
else
    echo "Installing ${REPO_BRANCH} from: ${REPO_URL}"
    repo_available
    git clone --branch "$REPO_BRANCH" --depth 1 "$REPO_URL" "$dflt_git_folder"
fi

# 09 Sep 26 dm - PRE_RELEASE 8.  RECORD WHICH COMMIT THIS INSTALL IS, so that
# assert-current.py can answer exactly instead of guessing from timestamps.
# Without it the only available comparison is "is the install older than the
# commit", which is decisive in one direction and worthless in the other: a
# newer mtime says nothing about WHICH commit was built.
#
# Read here, from the clone, rather than later from anywhere else - this is the
# only moment the answer is known for certain, and --depth 1 means HEAD is the
# one commit there is.  Written to the installed tree further down, once
# $sdsysdir exists.
if [ -n "$pkg_source" ]; then
    sdcore_commit="$pkg_commit"                    # S.144: the package has no .git; SDCORE-RELEASE was checked against SHA256SUMS above
else
    sdcore_commit=$(git -C "$dflt_git_folder" rev-parse HEAD 2>/dev/null || echo unknown)
fi
echo "Installing commit ${sdcore_commit}"

# The source tree is one level down in this repository - see repo_src_subdir.
inst_folder="${dflt_git_folder}/${repo_src_subdir}"

if [ -d "${inst_folder}/sd64" ]; then
    echo "Installing from ${inst_folder}."
else
    printf "%b\n" "$RED"
    echo "The download did not contain ${repo_src_subdir}/sd64, aborting."
    echo "Looked in: ${inst_folder}"
    echo "This means the repository layout changed, not that your download failed."
    printf "%b\n" "$NC"
    exit 1
fi

# UPGRADE-OVER-BEGIN
# upgrade_over_existing DELETE_SCRIPT: the uninstaller of the SOURCE just fetched, run with its three answers - go on, keep the accounts, keep the
# configuration - so that what is installed is replaced and what the site chose is kept.  Any failure stops the install in words.
# 1 Dec 26  S.316 stage 2: the uninstaller's fourth question ("Restart computer now?") is gone (owner, 1 Dec: "Yes, drop it"); SD_UPGRADE_OVER=1
#           tells it not to print its own sign-out notice, since this installer prints its own at the end.
upgrade_over_existing() {
    local del="$1"
    if [ ! -f "$del" ]; then
        echo "SD Core is already installed, and the uninstaller is not in the source just fetched ($del), so it cannot be upgraded in place."
        echo "Run deletesdcore.sh, keeping your accounts and your configuration, and then this installer."
        return 1
    fi
    echo "SD Core is already installed: upgrading it in place, keeping your accounts and your configuration."
    if ! printf 'y\ny\ny\n' | SD_UPGRADE_OVER=1 bash "$del"; then
        echo "The uninstaller did not finish, so nothing was installed over it."
        return 1
    fi
}
# UPGRADE-OVER-END
if [ "$upgrade_over" -eq 1 ]; then
    # 22 Nov 26  S.292: the uninstaller it runs writes what it could not save to this file, and the install carries it into its own closing red block.
    restore_warn_file="$(mktemp)"
    export SD_RESTORE_WARN_FILE="$restore_warn_file"
    upgrade_over_existing "${dflt_git_folder}/deletesdcore.sh" || exit 1
    unset SD_RESTORE_WARN_FILE
    restore_warn_import "$restore_warn_file"
    rm -f "$restore_warn_file"
fi

#
# Modified by Composer AI - 2026/06/10.
# cd $cwd/$inst_folder
# 09 Sep 26  inst_folder is absolute now - see dflt_git_folder.
cd "${inst_folder}"
# --------------------
#
# rev 0.9.0 need python dev to build, did we get it?
# Modified by Composer AI - 2026/06/10.
# Write a stand-in Python header using standard include syntax.
# python3 --version
# if [ $? -eq 0 ]; then
#     PY_HDRS=$(python3-config --includes)
#     HDRS_STR="${PY_HDRS%% *}"
#     HDRS_STR="${HDRS_STR#-I}"
#     echo "path to include file: " $HDRS_STR
#     echo "#include <"$HDRS_STR"/Python.h>" > sd64/gplsrc/sdext_python_inc.h
# else
if python3 --version &>/dev/null; then
    if ! python3-config --includes &>/dev/null; then
      printf "%bPython development headers missing, Cannot build!%b\n" "$RED" "$NC"
      exit 1
    fi
    echo "Python development headers available."
    echo '#include <Python.h>' > sd64/gplsrc/sdext_python_inc.h
else
# --------------------
    printf "%bPython missing, Cannot build!%b\n" "$RED" "$NC"
    exit 1
fi

#
# Modified by Composer AI - 2026/06/10.
# cd $cwd/$inst_folder/sd64
cd "${inst_folder}/sd64"
# --------------------
#
# Modified by Composer AI - 2026/06/10.
# Force rebuild during install; local checkouts may otherwise report up to date.
# if sudo make; then
# 14 Sep 26  PRE_RELEASE 16.  AS THE CALLING USER, NOT ROOT.  Compiling needs no
#            privilege - the Makefile writes only inside this clone, which the
#            caller made - and only the copies into $sdsysdir below do.  Built
#            as root, gplobj/ and terminfo/ came out root-owned, which is what
#            made the cleanup at the end abort the 9 Sep install.  Both
#            "sudo rm -fr" cleanups stay: the first also clears a root-owned
#            clone left by a run from before this change.
if make -B; then
# --------------------
    echo "Successful Build."
else
    printf "%b\n" "$RED"
    echo "Could not build SD. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi
if [ ! -x bin/sd ]; then
    printf "%b\n" "$RED"
    echo "Build reported success but bin/sd is missing or not executable."
    echo "Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi

# 02 Nov 26  S.106: SD's own PAM module (S.95, built here as a step of its own) is gone with the authenticator code.
ssh_boundary_ok=0
#
# Create sd system user and group
# Modified by Composer AI - 2026/06/10.
# Create sdusers/sdsys only when absent so reinstall after deletesdcore.sh succeeds.
# echo "Creating group: sdusers."
# sudo groupadd --system sdusers
# sudo usermod -a -G sdusers root
# echo "Creating user: sdsys."
# sudo useradd --system sdsys -G sdusers
# echo "Setting user: sdsys default group to sdusers."
# sudo usermod -g sdusers sdsys
if ! getent group sdusers &>/dev/null; then
  echo "Creating group: sdusers."
  sudo groupadd --system sdusers
else
  echo "Group sdusers already exists."
fi
# 20 Sep 26 dm - S.29, THE TWO ROUTE GROUPS (owner's ruling of 18/19 Sep 2026,
#   relayed by the port: "every non-sdsys account has the potential to have ssh
#   and api access by default, but it is the admins choice if it should stay
#   on").  Membership IS the route - the Windows port's shape, and an ALLOW
#   group fails CLOSED: !is_grp_member is three-valued and a lookup that cannot
#   answer reaches its callers as "not a member", which with a DENY group would
#   silently GRANT remote access instead of withholding it.  They must exist
#   before any account is created, because CREATE.ACCOUNT joins them.
# 17 Oct 26 dm - S.65 slice 2c: sdfiles is a THIRD route group, the SDNet
#   files-only API route.  A user in sdusers and sdfiles but not in sdapi may
#   log in over the API and reach FILES AND NOTHING ELSE (apisrvr's
#   !apifilesok); a user in sdapi keeps the whole API.  It is EMPTY on a fresh
#   install: nobody joins it until the administrator says FILES-ON for an
#   account (or CREATE.ACCOUNT is given FILES-ON), exactly as sdapi is off by
#   default.
# 18 Oct 26 dm - S.65 write group: sdfileswrite is the FOURTH, the right to change
#   files over the sdfiles route (write, delete, lock, clear).  Empty on a fresh
#   install; an upgrade install that lacks it creates it empty here (the loop
#   makes any that is missing), and nobody is added by the installer.
# 21 Oct 26 dm - S.73 item 3: sdfilesadmin is the FIFTH, the right to administer files over
#   the sdfiles route (configure, index, create and delete a file, the file's counter).  Empty
#   on a fresh install; an upgrade install that lacks it creates it empty here, and nobody is
#   added by the installer: the "open every gate" answer leaves files-admin-on out (owner, 20 Oct).
# 23 Oct 26 dm - S.69 step 2 (owner: "an API gate for each user account"): sdaiusers is the SIXTH, the right to use the AI provider's API through
#   the in-SD helper (sd-ai).  Not a route into SD but a use of the machine's one model and key, so it is enforced where the call is made, by the helper
#   from the caller's uid.  Empty on a fresh install; an upgrade install that lacks it creates it empty here, and nobody is added by the installer
#   (the "open every gate" answer leaves ai-on out: it spends the administrator's money).
# 23 Nov 26 dm - S.310 (owner 22 Nov 2026, Windows row 393, relayed T1750: "Yes, reset them, and tell linux").  deletesdcore.sh keeps these groups,
#   members and all, whenever the accounts are kept; if that data is then removed by hand, the next install found the groups and kept their members, so
#   a name the new install never granted had ssh or the API.  An install that finds NO kept data (no /home/sd/user_accounts, no account register
#   /home/sd/accounts, not an upgrade over a running install) empties every route group that has members before anything is granted; sdsshnokey,
#   which only refuses, is left alone.  An install that finds the data touches no membership: what the administrator opened stays.
# ROUTE-GROUPS-BEGIN
route_reset=0
if [ ! -d /home/sd/user_accounts ] && [ ! -d /home/sd/accounts ] && [ "${upgrade_over:-0}" -eq 0 ]; then route_reset=1; fi
route_group_found() {   # route_group_found NAME: a group that exists is emptied when nothing was kept, else left as it is
  local g="$1" members=""
  [ "$route_reset" -eq 1 ] && members=$(getent group "$g" | cut -d: -f4)
  if [ -n "$members" ]; then
    sudo gpasswd -M "" "$g" > /dev/null
    echo "Group $g already exists; no SD data was kept, so its members from an earlier install were removed: $members"
  else
    echo "Group $g already exists."
  fi
}
for sd_route_group in sdssh sdapi sdfiles sdfileswrite sdfilesadmin sdaiusers; do
  if ! getent group "$sd_route_group" &>/dev/null; then
    echo "Creating group: $sd_route_group."
    sudo groupadd --system "$sd_route_group"
  else
    route_group_found "$sd_route_group"
  fi
done
# 17 Nov 26 dm - S.62 (LC3; the owner's decision of 17 Nov 2026: key sign-in over ssh is off as delivered for the accounts SD makes, and the administrator turns
#   it on per account with modify.account <name> ssh-key-on).  sdsshnokey is the group whose members sshd offers no key sign-in (ssh-forcecommand's key arm).
#   It is made EMPTY here, and THIS INSTALLER PUTS NOBODY IN IT, on a fresh install or an upgrade: create.account puts in each Linux user it makes from now on,
#   and nothing else does.  So an upgrade changes no existing account's key sign-in, and a second upgrade does not either - the group is kept with its members
#   on a keep-accounts cycle (deletesdcore.sh removes it only with the accounts), and nothing here walks the accounts to fill it.  The installing user is
#   attached, not made by SD, and is never in it.  A DENY group, unlike the route groups above: one that is missing matches nobody, which is why sd-elevate
#   never deletes it.
#   S.310: it is NOT emptied on a fresh install - a group that only refuses is left as it is (Windows' rule too, T1820).
if ! getent group sdsshnokey &>/dev/null; then
  echo "Creating group: sdsshnokey."
  sudo groupadd --system sdsshnokey
else
  echo "Group sdsshnokey already exists."
fi
# ROUTE-GROUPS-END
# 21 Oct 26 dm - AI integration slice 1 (S.69, the owner's D6): the OS user sdai, for the in-SD model call that a later slice builds.  It holds
#   nothing but, one day, the model key: a system user with its own group, no login shell, no home directory made, in no SD group, and nothing
#   runs as it yet.  An existing sdai is left as it is.  (The same sitting also made a group sdagent and an ssh arm for an MCP door; the owner
#   dropped the MCP door at the server the same day, "between the command line access through ssh for ai agents and the full screen access
#   through ssh for humans ... we have AI covered", and both were taken out again.)
if ! getent passwd sdai &>/dev/null; then
  echo "Creating user: sdai."
  sudo useradd --system --user-group --shell /usr/sbin/nologin --home-dir /var/lib/sd-ai --no-create-home sdai
else
  echo "User sdai already exists."
fi
# 3 Dec 26 dm - S.322 (account-work-spec P3, agreed with SD Core for Windows, whose sdrunin it is): the OS user sdrunin, the identity a GROUP
#   account's program runs as when the administrator runs it with run.in run or debug (sd-elevate runin-as gives it the account's group and
#   sdusers, nothing else).  A system user in sdusers, no login shell, no home: nobody signs in as it, and only the root helper starts a process
#   as it.  Kept with the accounts on an uninstall that keeps them (files a program made in a group account may be its), like sdsys.
if ! getent passwd sdrunin &>/dev/null; then
  echo "Creating user: sdrunin."
  sudo useradd --system -g sdusers -G sdusers --shell /usr/sbin/nologin --home-dir /nonexistent --no-create-home sdrunin
else
  echo "User sdrunin already exists."
fi
sudo usermod -a -G sdusers root
# Modified by Composer AI - 2026/06/10.
# Use sdusers as primary group (-g). Remove orphan sdsys group when no user
# exists; incomplete uninstalls leave group sdsys and useradd then fails.
# if ! id sdsys &>/dev/null; then
#   echo "Creating user: sdsys."
#   sudo useradd --system sdsys -G sdusers
# else
#   echo "User sdsys already exists."
# fi
# echo "Setting user: sdsys default group to sdusers."
# sudo usermod -g sdusers sdsys
# 20 Sep 26 dm - S.38, THE OWNER'S RULING: "the account needs to be created so
# that users can get to it through the login screen to match windows".  On
# Windows SDSYS is an ordinary administrator account and appears at the logon
# screen; here it must appear at the greeter, which is the same RESULT reached
# the Linux way (parity-means-same-result).
#
# ***THE ONE FLAG THAT DEFEATED THE RULING ALREADY IN PLACE.***  The 18 Sep
# block below gave sdsys a shell and a home precisely so it could be logged
# into - and "--system" survived from the pre-teardown era and allocated a uid
# under UID_MIN (999, measured 20 Sep), which is exactly what GDM and every
# common greeter use to decide an account is plumbing and hide it.  So the
# ruling was implemented and invisible: the owner, at his own machine, found
# "there is no linux sdsys account listed to switch to" while following SD's
# own refusal message.
#
# NOT --system, therefore.  Everything else about the account is unchanged: it
# is NOT in sudo or wheel, it reaches root only through the sd-elevate drop-in
# below, and sd-elevate refuses it as a TARGET by name (require_sd_user), not
# by uid - so raising the uid above UID_MIN opens no door that the uid test was
# holding shut.  That was checked before this line changed, because a uid guard
# that happened to cover sdsys is exactly the kind of thing that stops covering
# it silently.
if ! id sdsys &>/dev/null; then
  echo "Creating user: sdsys."
  if getent group sdsys &>/dev/null; then
    echo "Removing orphan sdsys group (no sdsys user)."
    sudo groupdel sdsys || true
  fi
  if ! sudo useradd -g sdusers -G sdusers -s /bin/sh --no-create-home sdsys; then
    printf "%b\n" "$RED"
    echo "Failed to create sdsys user. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
  fi
else
  echo "User sdsys already exists."
  # AN EXISTING sdsys KEEPS ITS UID, so a keep-accounts cycle over a tree
  # installed before today leaves it hidden.  Say so rather than letting the
  # administrator hunt for it at a greeter that will never list it: changing a
  # live uid would orphan every file under /usr/local/sdsys and /home/sdsys,
  # which is not something an installer should do behind anyone's back.
  sd_sdsys_uid=$(id -u sdsys 2>/dev/null)
  sd_uid_min=$(awk '/^[[:space:]]*UID_MIN[[:space:]]/ {print $2; exit}' /etc/login.defs 2>/dev/null)
  sd_uid_min=${sd_uid_min:-1000}
  if [ -n "$sd_sdsys_uid" ] && [ "$sd_sdsys_uid" -lt "$sd_uid_min" ]; then
    printf "%b\n" "$RED"
    echo "NOTE: the existing sdsys user has uid $sd_sdsys_uid, below UID_MIN $sd_uid_min,"
    echo "      so your login screen will not list it.  Reach it with a text console"
    echo "      (Ctrl+Alt+F3) instead, or run a delete/install that removes accounts"
    echo "      to have it made again as an ordinary account."
    printf "%b\n" "$NC"
  fi
fi
echo "Setting user: sdsys primary group to sdusers."
# 26 Oct 26 dm - -a: APPEND.  "-G sdusers" alone REPLACES the whole supplementary list, so every install that kept the accounts took the existing sdsys user out of the
#   group of every kept group account (sdg_shared held only root afterwards: measured on the VM) and out of every sdu_ group the question asked above had just been told to
#   keep; sdsys_groups_default, further down, is what decides the sdu_ groups, and a group account's group is left as it was.
sudo usermod -g sdusers -a -G sdusers sdsys
# 18 Sep 26 dm - S.26, THE OWNER'S NIGHT RULING: sdsys is ENTERED BY LOGIN.
# Its password is set at the end of this install (a hidden prompt, like the
# SD password below), and the account needs a working shell and a home to
# log into - at the keyboard, or over a desktop-sharing view of it.  The
# loginuid PAM sets at that login is the one credential SD's administrator
# gate accepts; sudo and su from another user are refused (CPROC 10195).
sudo usermod -s /bin/sh sdsys
sudo install -d -o sdsys -g sdusers -m 750 /home/sdsys
#
# CRONDENY-BEGIN
# 02 Nov 26 dm - S.102 (the owner, 2 Nov 2026, asked whether to deny the sdsys user cron and at now that scheduled jobs have their own route: "Yes, deny them").
#            A job in sdsys's OWN crontab runs as a LOGIN of sdsys (Debian's cron runs pam_loginuid), so SD granted it the administrator with no code
#            (S.101's recorded hole).  SD's scheduled jobs are root's systemd timers (sd-elevate job-set) and need neither.  So: sdsys in /etc/cron.deny,
#            root:crontab 0640, Debian's own mode; MEASURED ON DEBIAN 13 (probe-crondeny.py): the deny stops the crontab command - for sdsys, and for
#            root's crontab -u sdsys too - but the cron DAEMON goes on running a crontab sdsys already had, so an existing one is MOVED out of the spool
#            into a root-only copy (nothing is deleted).  The same for at, when at is installed: sdsys in /etc/at.deny (root:daemon 0640), sdsys's queued
#            jobs removed.  An allow file decides by itself: one that does not name sdsys refuses it already and is left alone; one that names it is the
#            administrator's own choice and is only warned about.  The administrator loosens it by taking the line out (Administrator 22).
#            test-install-crondeny.sh runs this block.
crondeny_cron_deny=/etc/cron.deny
crondeny_cron_allow=/etc/cron.allow
crondeny_spool=/var/spool/cron/crontabs/sdsys
crondeny_at_deny=/etc/at.deny
crondeny_at_allow=/etc/at.allow
crondeny_backup=/var/backups
crondeny_ok=1
crondeny_add() {   # DENYFILE ALLOWFILE GROUP WHAT - sdsys in DENYFILE unless ALLOWFILE decides; crondeny_ok=0 when sdsys is still let in
  if sudo test -e "$2"; then
    if sudo grep -qx 'sdsys' "$2" 2>/dev/null; then
      echo "WARNING: $2 names sdsys, so $4 still lets the sdsys user schedule its own jobs (that is the administrator's choice; take sdsys out of $2 to deny it)."
      crondeny_ok=0
    fi
    return 0
  fi
  if ! sudo grep -qx 'sdsys' "$1" 2>/dev/null; then
    if ! printf 'sdsys\n' | sudo tee -a "$1" > /dev/null; then
      echo "WARNING: could not add sdsys to $1; $4 still lets the sdsys user schedule its own jobs."
      crondeny_ok=0
      return 0
    fi
  fi
  if getent group "$3" > /dev/null 2>&1; then crondeny_grp=$3; else crondeny_grp=root; fi
  if ! { sudo chown "root:$crondeny_grp" "$1" && sudo chmod 0640 "$1"; }; then
    echo "WARNING: could not give $1 its owner and mode (root:$crondeny_grp 0640)."
    crondeny_ok=0
  fi
}
crondeny_add "$crondeny_cron_deny" "$crondeny_cron_allow" crontab cron
if sudo test -f "$crondeny_spool"; then
  crondeny_saved="$crondeny_backup/sdcore-sdsys-crontab.$(date +%Y%m%d%H%M%S)"
  if sudo install -d -o root -g root -m 0755 "$crondeny_backup" && sudo cp -p "$crondeny_spool" "$crondeny_saved" && sudo chown root:root "$crondeny_saved" \
     && sudo chmod 0600 "$crondeny_saved" && sudo rm -f "$crondeny_spool"; then
    echo "The sdsys user's crontab is no longer run: it was moved to $crondeny_saved (root only).  Schedule SD's work with sd-elevate job-set."
  else
    echo "WARNING: could not move the sdsys user's crontab $crondeny_spool out of the way; cron goes on running it."
    crondeny_ok=0
  fi
fi
if command -v at > /dev/null 2>&1 || sudo test -e "$crondeny_at_deny"; then
  crondeny_add "$crondeny_at_deny" "$crondeny_at_allow" daemon at
  if command -v atq > /dev/null 2>&1; then
    for crondeny_job in $(sudo atq 2>/dev/null | awk '$NF == "sdsys" {print $1}'); do
      sudo atrm "$crondeny_job" && echo "Removed the sdsys user's queued at job $crondeny_job."
    done
  fi
fi
if [ "$crondeny_ok" = 1 ]; then
  echo "The sdsys user may not use cron or at; SD's scheduled jobs are sd-elevate job-set timers."
fi
# CRONDENY-END
# --------------------
# PRE_RELEASE 14, the owner's ruling of 9 Sep 2026: SD ships a sudoers.d
# drop-in for a group SD owns.
#
# WHY.  SD's account verbs shell out to sudo (useradd, passwd, usermod,
# groupadd, groupdel, userdel, chmod g+s) from ten call sites in GPL.BP.  With
# no sudoers configuration those block on a PASSWORD PROMPT INSIDE an SD
# session, which is a hang rather than an error - measured 9 Sep 2026, when
# "sudo -n -v" on this machine answered "a password is required".
#
# The drop-in names ONE command, SD's own helper, which validates its
# arguments; see gplbld/sdcore.sudoers for why naming useradd/passwd/usermod
# directly would be root by another route.
#
# 18 Sep 26 dm - TEARDOWN (S.26).  The sudoers grant is the sdsys OS user's
#   now, not sdadmin's: one administrator, entered only from a local session.
#   The sdadmin and sdapi groups are gone and are no longer created.

# Root-owned, and deliberately NOT under /usr/local/sdsys: that tree is
# chown -R sdsys:sdusers'd further down, so a helper living there could be
# rewritten by anyone who reached the sdsys account - and the sudoers entry
# would then hand them root.
echo "Installing privileged helper: /usr/local/sbin/sd-elevate."
sudo mkdir -p /usr/local/sbin
sudo install -o root -g root -m 0755 gplbld/sd-elevate /usr/local/sbin/sd-elevate

# 01 Oct 26  S.50 - BACKUP.ACCOUNT / RESTORE.ACCOUNT's archive tool, beside the
#            helper and for its reason: sd-elevate runs it as root (backup-pack,
#            tree-count), so a copy sdsys could rewrite would be root by
#            another route.  The SDSYS session runs it unprivileged to unpack.
echo "Installing the account archive tool: /usr/local/sbin/sd-accarchive."
sudo install -o root -g root -m 0755 gplbld/sd-accarchive /usr/local/sbin/sd-accarchive

# 23 Oct 26  S.69 step 2 (the AI helper; owner's decisions of 23 Oct, plan .claude/plan-ai-step2.md).  Root-owned and NOT under /usr/local/sdsys, for the sd-elevate
#            reason: sd-ai runs as the user sdai and holds the provider keys, so a copy that sdsys (or any account) could rewrite would be those keys by another route;
#            the shipped provider table is root-owned for the same reason (whoever could change a URL there could send the key anywhere).  The settings and the keys are in
#            /var/lib/sd-ai, sdai's own, and are KEPT by an upgrade (the remover deletes them only with the accounts).  The two units are installed HERE and not with the
#            others further down: that copy runs only when sd.service is not yet installed, so an upgrade would never get them.  Nothing is selected, no model or key is set
#            and no account is in sdaiusers after this: the AI is off until the administrator has done all three (set.ai, modify.account ... ai-on).
# AI-BEGIN
echo "Installing the AI helper: /usr/local/lib/sd-ai."
sudo install -d -o root -g root -m 0755 /usr/local/lib/sd-ai
sudo install -o root -g root -m 0755 gplbld/sd-ai /usr/local/lib/sd-ai/sd-ai
sudo install -o root -g root -m 0755 gplbld/sd-ai-ctl /usr/local/lib/sd-ai/sd-ai-ctl
sudo install -o root -g root -m 0644 gplbld/ai-providers /usr/local/lib/sd-ai/ai-providers
sudo install -o root -g root -m 0644 gplbld/ai-context /usr/local/lib/sd-ai/ai-context      # S.160: the shipped standing text (the administrator's own is in /var/lib/sd-ai)
if getent passwd sdai &>/dev/null; then
  sudo install -d -o sdai -g sdai -m 0750 /var/lib/sd-ai
  sudo install -d -o sdai -g sdai -m 0700 /var/lib/sd-ai/keys /var/lib/sd-ai/state
else
  echo "WARNING: the user sdai does not exist, so the AI helper has nowhere to keep its settings and keys."
fi
if [ -d /usr/lib/systemd/system ]; then
  sudo install -o root -g root -m 0644 usr/lib/systemd/system/sd-ai.socket /usr/lib/systemd/system/sd-ai.socket
  sudo install -o root -g root -m 0644 'usr/lib/systemd/system/sd-ai@.service' '/usr/lib/systemd/system/sd-ai@.service'
  sudo systemctl daemon-reload || true
fi
# AI-END

# 10 Sep 26  PRE_RELEASE 13's ssh-boundary helper is installed alongside it, and
#            for the same root-owned reason.  The uninstaller calls it with
#            --remove, so it has to outlive the source tree - it cannot be run
#            from the clone, which is deleted at the end of this script.
echo "Installing ssh-boundary helper: /usr/local/sbin/ssh-forcecommand."
sudo install -o root -g root -m 0755 gplbld/ssh-forcecommand.sh /usr/local/sbin/ssh-forcecommand
# 18 Nov 26  S.267: the wrapper "ssh -t <user>@localhost sd-sdsys" runs (sudo -n sd-elevate sdsys-session); root-owned for the same reason.  It decides
#            nothing, and no list it reads is made here: /etc/sdcore/sdsys-local-ssh and -api stay absent (empty) until the administrator lists a user
#            with local.sdsys, and an upgrade that keeps /etc/sdcore keeps them.
sudo install -o root -g root -m 0755 gplbld/sd-sdsys /usr/local/bin/sd-sdsys
# 02 Nov 26  S.106: SD's PAM module (S.95) is no longer installed; the LEGACY-CLEAN block after the ssh boundary removes what an older install left.

# 12 Sep 26  PORT_ADOPTION 19.  The register reconciler, beside the other two
#            and for the same reasons: it must outlive the clone (sd.service
#            runs it at every start), and it removes account directories under
#            --sweep, so it is root-owned and not writable by sdsys or sdusers.
#            sd.service runs only its REPORT mode; --sweep is the
#            administrator's deliberate act.
echo "Installing register reconciler: /usr/local/sbin/sd-reconcile-accounts."
sudo install -o root -g root -m 0755 gplbld/reconcile-accounts.sh /usr/local/sbin/sd-reconcile-accounts

# Validate BEFORE installing.  A malformed sudoers file can lock sudo out of
# the machine, so this is checked rather than trusted.
echo "Validating sudoers drop-in."
if ! sudo visudo -cf gplbld/sdcore.sudoers; then
  printf "%b\n" "$RED"
  echo "gplbld/sdcore.sudoers failed validation. Install terminated!"
  printf "%b\n" "$NC"
  exit 1
fi

# The drop-in is inert unless /etc/sudoers includes the directory, and an
# ignored file looks exactly like one that grants nothing.  Checked rather
# than assumed.  sudo 1.9.1+ writes @includedir, older writes #includedir.
if ! sudo grep -Eq '^[[:space:]]*[@#]includedir[[:space:]]+/etc/sudoers\.d' /etc/sudoers; then
  printf "%b\n" "$RED"
  echo "/etc/sudoers has no includedir for /etc/sudoers.d, so the drop-in would"
  echo "be ignored. Add '#includedir /etc/sudoers.d' using visudo, then re-run."
  echo "Install terminated!"
  printf "%b\n" "$NC"
  exit 1
fi

# The filename must carry no '.' or '~' - sudo skips those silently.
sudo install -o root -g root -m 0440 gplbld/sdcore.sudoers /etc/sudoers.d/sdcore
echo "Installed: /etc/sudoers.d/sdcore (the sdsys user may run sd-elevate)."
# --------------------
#
sudo cp -R sdsys /usr/local
# Fool sd's vm into thinking gcat is populated.  06 Oct 26 (PAL-1 stage 3a): the name is lower
# case, because that is what config.c now looks for and what CATALOG writes.
sudo touch /usr/local/sdsys/gcat/\$cproc
# create errlog
sudo touch /usr/local/sdsys/errlog
#
# The TAPE and RESTORE subsystem was removed (plan I1, step 4 shrink). It was
# optional and copied in here at install time from tape/, which is gone; an
# install that declined the old prompt never had it and is unchanged.
#
# copy install template
sudo cp -R bin "$sdsysdir"
sudo cp -R gplsrc "$sdsysdir"
sudo cp -R gplobj "$sdsysdir"
# Modified by Composer AI - 2026/06/10.
# sudo mkdir $sdsysdir/gplbld
sudo mkdir -p "$sdsysdir/gplbld"
# --------------------
sudo cp -R gplbld/FILES_DICTS "$sdsysdir/gplbld/FILES_DICTS"
sudo cp -R terminfo "$sdsysdir"
#
# build program objects for bootstrap install
sudo python3 gplbld/bbcmp.py "$sdsysdir" gpl.bp/bbproc gpl.bp.out/bbproc
sudo python3 gplbld/bbcmp.py "$sdsysdir" gpl.bp/bcomp gpl.bp.out/bcomp
sudo python3 gplbld/bbcmp.py "$sdsysdir" gpl.bp/pathtkn gpl.bp.out/pathtkn
sudo python3 gplbld/pcode_bld.py

sudo cp Makefile "$sdsysdir"
sudo cp gpl.src "$sdsysdir"
sudo cp terminfo.src "$sdsysdir"

# 09 Sep 26 dm - PRE_RELEASE 12.  SHIP THE micro SYNTAX FILE.  It was generated
# and validated by entry 2 and then went nowhere, so the highlighting the owner
# asked to keep from the Windows port never reached a user.
#
# THIS ONLY PUTS IT IN THE INSTALLED TREE.  micro reads syntax files from a
# PER-USER directory (~/.config/micro/syntax) and stock micro has no
# system-wide path - measured, there is no /usr/share/micro - so an installer
# running as root cannot place it for everyone who will ever run SD.  GPL.BP's
# MICRO copies it into the caller's own config on first use; this is the master
# it copies FROM.  Before the chown below, so it lands sdsys:sdusers like the
# rest of the tree.
sudo cp -r gplbld/microcfg "$sdsysdir"
#
# 20 Oct 26 dm - S.69 rows 1 and 1b (owner, 20 Oct 2026: "ship the guide and the pack under /usr/local/sdsys/agent-pack/ via the
#            installer; the skill stays repo-only").  TEXT ONLY: the SD BASIC guide and the generated knowledge pack, for an
#            administrator to copy to the machine where an AI agent runs.  Nothing here is read by SD itself.  The skill, the
#            templates, the recipe and the generator are NOT installed (the agent-pack/ directory of the repository has them).
#            It lands sdsys:sdusers because it is before the chown below; the file mode block further down makes the files 644 once
#            "chmod -R 755" has run.  SKIPPED WITH A NOTE, NEVER AN ERROR: when the download holds no complete pack (an older tag),
#            or when its manifest is for another version than the one installed (a pack that describes version X on a machine
#            running Y is worse than none).  A missing revstamp.h or manifest must not stop the install under set -euo pipefail:
#            hence the "|| x=''" on each read.  test-install-agentpack.sh runs these two blocks.
# AGENTPACK-BEGIN
if [ -f agent-pack/guide/sd-basic-guide.md ] && [ -f agent-pack/pack/manifest.json ] && [ -f agent-pack/pack/core.md ]; then
    pack_stamp=$(sed -n '/"rev_stamp"/{s/^[^:]*: *"\([^"]*\)".*/\1/p;q}' agent-pack/pack/manifest.json) || pack_stamp=""
    tree_stamp=$(sudo sed -n '/^\$define SD\.REV\.STAMP/{s/^[^"]*"\([^"]*\)".*/\1/p;q}' "$sdsysdir/gpl.bp/revstamp.h" 2>/dev/null) || tree_stamp=""
    if [ -n "$pack_stamp" ] && [ "$pack_stamp" = "$tree_stamp" ]; then
        sudo mkdir -p "$sdsysdir/agent-pack"
        sudo cp -R agent-pack/guide agent-pack/pack "$sdsysdir/agent-pack/"
        echo "Installed the AI guide and knowledge pack (version ${pack_stamp}): $sdsysdir/agent-pack"
    else
        echo "Note: the AI knowledge pack in the download is for version '${pack_stamp:-?}' and this is '${tree_stamp:-?}', so it was not installed."
    fi
else
    echo "Note: the download holds no complete AI guide and knowledge pack (agent-pack/), so none was installed."
fi
# AGENTPACK-END
#
# 01 Nov 26 dm - S.100 (owner, 1 Nov 2026: "install the user/admin docs too ... with the caveat that the admin doc should only be available to the admin").  THE DOCUMENTATION THE
#            AI LINE DRAWS ON: the markdown of the User and Administrator documents, from the documentation repository, branch REPO_BRANCH, to docs/user and docs/admin under the system
#            directory.  gpl.bp/tk_aidocs picks a few sections of them for a request and the preview shows them before anything is sent.  The administrator's pages are kept from every
#            other session by the operating system (the modes block below: docs/admin is 700, its files 600, owner sdsys) and the reader asks the kernel for the administrator before it
#            looks.  SKIPPED WITH A NOTE, NEVER AN ERROR: no network to the documentation, no clone, a clone without the two directories, or no mktemp leaves the AI line working as it
#            did, without passages; an older install's docs are replaced only when the new ones are complete.  test-install-aidocs.sh runs these two blocks.
# DOCS-CORPUS-BEGIN
# 03 Nov 26 dm - S.144: a release package carries the two markdown folders in source/docs; only without a package are they cloned.
docs_tmp=$(mktemp -d 2>/dev/null) || docs_tmp=""
docs_from=""
if [ -n "$pkg_source" ] && [ -d "$pkg_source/docs/User/markdown" ] && [ -d "$pkg_source/docs/Administrator/markdown" ]; then
    docs_from="$pkg_source/docs"
elif [ -z "$pkg_source" ] && [ -n "$docs_tmp" ] && GIT_TERMINAL_PROMPT=0 git clone --quiet --branch "$REPO_BRANCH" --depth 1 "$DOCS_URL" "$docs_tmp/docs" >/dev/null 2>&1 \
   && [ -d "$docs_tmp/docs/User/markdown" ] && [ -d "$docs_tmp/docs/Administrator/markdown" ]; then
    docs_from="$docs_tmp/docs"
fi
if [ -n "$docs_from" ]; then
    sudo rm -rf "$sdsysdir/docs"
    sudo mkdir -p "$sdsysdir/docs/user" "$sdsysdir/docs/admin"
    sudo cp "$docs_from"/User/markdown/*.md "$sdsysdir/docs/user/"
    sudo cp "$docs_from"/Administrator/markdown/*.md "$sdsysdir/docs/admin/"
    echo "Installed the documentation the AI line draws on: $sdsysdir/docs"
elif [ -n "$pkg_source" ]; then
    echo "Note: the package holds no documentation for the AI line (source/docs), so it will answer without passages of it."
else
    echo "Note: the documentation could not be fetched from ${DOCS_URL}, so the AI line will answer without passages of it."
fi
if [ -n "$docs_tmp" ]; then rm -rf "$docs_tmp"; fi
# DOCS-CORPUS-END
#
sudo chown -R sdsys:sdusers "$sdsysdir"
sudo chown -R sdsys:sdusers "$sdsysdir/terminfo"
# 03 Nov 26 dm - W.11 F11, the install-time window (Opus's decision 3e, 30 Oct 26).  The line above makes bin the sdsys user's, and the ROOTBIN block far
#            below takes it back, so for the whole bootstrap the files root runs were sdsys's: a process of that user could change bin/sd before root ran it.
#            bin is root's from here on.  Every later write under bin is a root session (SECOND.COMPILE's bin/pcode and bin/pcode.old, through sudo), and
#            root writes into a root-owned directory; ROOTBIN still re-asserts owner and modes (pcode.old is made 664) and adds chattr +i.  An install
#            never meets a sealed bin here: it refuses to run over an install, so bin is the fresh copy made above.  test-install-rootbin.sh (E rows)
#            runs this block; test-rootbin-units.py (B8) holds its place.  NOT YET MEASURED on a VM delete and install.
# ROOTBIN-EARLY-BEGIN
sudo chown -R root:root "$sdsysdir/bin"
sudo chmod -R go-w "$sdsysdir/bin"
# ROOTBIN-EARLY-END
# 19 Nov 26 dm - S.262: THE CLIENT LIBRARY.  The source builds none any more: the one SD ships is the clean-room library (S.250), released as binaries
#            only, in the release package's clients folder beside this installer (clients/Linux64 for OpenSSL 3, clients/Linux64-openssl4 for OpenSSL 4).
#            The build that matches the OpenSSL bin/sd links is put in bin under the names it has there (sdclilib.so and libsdcli.so), root:root 755, as
#            Windows' installer puts its clients in usr\clients.  Here bin is root's already (ROOTBIN-EARLY) and the ROOTBIN block seals it later with
#            them inside.  A file that is a link, or a package without the folder (an install from a GitHub clone), installs none and says so; the
#            install goes on either way.  test-install-clients.sh runs this block.
# CLIENTS-BEGIN
clients_installed=0
if [ -n "$installer_dir" ] && [ -d "$installer_dir/clients" ]; then
    clients_ssl=$(ldd "$sdsysdir/bin/sd" 2>/dev/null | sed -n 's/.*libssl\.so\.\([0-9][0-9]*\).*/\1/p' | head -1 || true)
    if [ "$clients_ssl" = "4" ]; then clients_src="$installer_dir/clients/Linux64-openssl4"; else clients_src="$installer_dir/clients/Linux64"; fi
    for clients_f in sdclilib.so libsdcli.so; do
        [ -f "$clients_src/$clients_f" ] && [ ! -L "$clients_src/$clients_f" ] || continue
        if sudo install -o root -g root -m 755 "$clients_src/$clients_f" "$sdsysdir/bin/$clients_f"; then
            clients_installed=$((clients_installed+1))
        else
            printf "%b\n" "$RED"
            echo "WARNING: the client library ${clients_f} was not installed into $sdsysdir/bin."
            printf "%b\n" "$NC"
        fi
    done
    if [ "$clients_installed" -gt 0 ]; then
        echo "Installed the client library (${clients_installed} files, OpenSSL ${clients_ssl:-3}) into $sdsysdir/bin"
    else
        echo "No client library for this system's OpenSSL in ${clients_src}, so none was installed."
    fi
else
    echo "No client library was installed (not run from a release package)."
fi
# CLIENTS-END

sudo cp sd.conf /etc/sd.conf
sudo chmod 644 /etc/sd.conf
sudo chmod -R 755 "$sdsysdir"
# 24 Oct 26 dm - W.11 F4 (security-model evaluation): errlog is 664, not 775.  Every session appends to it, so the group keeps write; nothing runs it, so the
#            execute bits go.  (The audit trail is a different file: 0620 and append-only, see the AUDIT TRAIL block below.)
sudo chmod 664 "$sdsysdir/errlog"
sudo chmod -R 775 "$sdsysdir/prt"
# 20 Oct 26 dm - the AI guide and pack are text, not programs: 644 for the files (the chmod -R 755 above made them 755), directories stay
#            755.  Nobody in sdusers can write them, and that is the point: an agent is told to trust this text, so a file any SD
#            user could edit would be a way to plant instructions for every other user's agent.  AFTER the chmod -R above.
# AGENTPACK-MODE-BEGIN
if [ -d "$sdsysdir/agent-pack" ]; then
    sudo find "$sdsysdir/agent-pack" -type f -exec chmod 644 {} +
fi
# AGENTPACK-MODE-END
# 01 Nov 26 dm - S.100: the documentation for the AI line.  docs/user is readable by every session (755 / 644); docs/admin is the administrator's alone - the sdsys user, which is the only
#            operating-system user an administrator session runs as: 700 for the directory, 600 for its files.  AFTER the chmod -R above.
# DOCS-MODE-BEGIN
if [ -d "$sdsysdir/docs" ]; then
    sudo chown -R sdsys:sdusers "$sdsysdir/docs"
    sudo chmod 755 "$sdsysdir/docs"
    if [ -d "$sdsysdir/docs/user" ]; then
        sudo chmod 755 "$sdsysdir/docs/user"
        sudo find "$sdsysdir/docs/user" -type f -exec chmod 644 {} +
    fi
    if [ -d "$sdsysdir/docs/admin" ]; then
        sudo chmod 700 "$sdsysdir/docs/admin"
        sudo find "$sdsysdir/docs/admin" -type f -exec chmod 600 {} +
    fi
fi
# DOCS-MODE-END

# 09 Sep 26 dm - PRE_RELEASE 8.  THE INSTALL STAMP, read from the clone above.
# assert-current.py compares "commit" against the working tree's HEAD, which is
# the only exact way to ask whether a measurement is being taken against the
# source that produced it.  Without it the best available comparison is "is the
# install older than the commit" - decisive in one direction and worthless in
# the other, because a newer mtime says nothing about WHICH commit was built.
#
# ***WRITTEN HERE AND NOT EARLIER, DELIBERATELY.***  Both "chown -R
# sdsys:sdusers" and "chmod -R 755" run above; a stamp written before them
# would be swept into sdsys ownership and mode, and it must not be, because
# anything that can rewrite this file can lie about what is installed.
sudo tee "$sdsysdir/.sdcore-install" >/dev/null <<SDSTAMP
# Written by installsdcore.sh.  Read by gplbld/assert-current.py.
commit=${sdcore_commit}
branch=${REPO_BRANCH}
origin=${REPO_URL}
installed=$(date '+%Y-%m-%d %H:%M:%S')
SDSTAMP
sudo chown root:root "$sdsysdir/.sdcore-install"
sudo chmod 644 "$sdsysdir/.sdcore-install"
#
#   Add $tuser to sdusers group
sudo usermod -aG sdusers "$tuser"
#
 # directories for sd accounts
ACCT_PATH=/home/sd
# 10 Sep 26  PRE_RELEASE 27 - ENSURE BOTH SUBDIRECTORIES WHATEVER /home/sd IS.
#            This was an "if [ ! -d "$ACCT_PATH" ]" around both mkdirs, so
#            they were created only when /home/sd was ABSENT.  PRE_RELEASE 26
#            makes deletesdcore.sh recreate /home/sd to hold the saved sd.conf
#            on the DELETE path, so /home/sd now EXISTS but empty; the guard
#            skipped the mkdirs, the chown of /home/sd/group_accounts below
#            died with "No such file or directory", and set -e aborted the
#            install after the tree had been copied and stamped - measured
#            10 Sep 26, on the first real run of 26.  mkdir -p is idempotent:
#            absent, empty and populated /home/sd all end with both
#            directories present.  A /home/sd that is a FILE is the pre-26
#            wreck and is refused by name rather than failing below with
#            "Not a directory".
if [ -e "$ACCT_PATH" ] && [ ! -d "$ACCT_PATH" ]; then
   printf "%b\n" "$RED"
   echo "/home/sd exists but is not a directory. Remove it and re-run."
   printf "%b\n" "$NC"
   exit 1
fi
# ACCTROOT-BEGIN
sudo mkdir -p "$ACCT_PATH"/user_accounts "$ACCT_PATH"/group_accounts
#
# Modified by Composer AI - 2026/06/10.
# Reference deletesdcore.sh by its actual script name.
# rev 0.9.3 always set ownership (these could get messed up if sdsys and sdusers group gets deleted during deletesd.sh script
# rev 0.9.3 always set ownership (these could get messed up if sdsys and sdusers group gets deleted during deletesdcore.sh script
# --------------------
# 24 Oct 26 dm - W.11 F3 (security-model evaluation): 755, not 775.  With the group allowed to write here, any SD user (every one is in sdusers)
#            could rename another account's directory and put one of their own under the same name, and the account's owner would then sign on to a
#            VOC the other person wrote.  Nothing needs the group's write: the account directories are made by SD's own sdsys session (owner
#            sdsys), and sd-elevate (root) does the rest; useradd -m makes the Linux home under /home, not here.  This runs on an upgrade too, so
#            an existing install is tightened by installing again.  test-install-acctroot.sh holds this block to it.
sudo chown sdsys:sdusers "$ACCT_PATH"
sudo chmod 755 "$ACCT_PATH"
sudo chown sdsys:sdusers "$ACCT_PATH"/group_accounts
sudo chmod 755 "$ACCT_PATH"/group_accounts
sudo chown sdsys:sdusers "$ACCT_PATH"/user_accounts
sudo chmod 755 "$ACCT_PATH"/user_accounts
# ACCTROOT-END
#
# Modified by Composer AI - 2026/06/10.
# sudo ln -s $sdsysdir/bin/sd /usr/local/bin/sd
sudo ln -sf "$sdsysdir/bin/sd" /usr/local/bin/sd
# 02 Oct 26 - THE COMMAND NAMES (owner, 1 Oct 2026, relayed by the Windows agent,
# mail 2026-10-02T2400): "sd" is THIS product and its only name; "sd-solo" is SD Core
# for Linux Solo.  There is no "sd-full" (the 2 Oct first cut made one; dropped).
# --------------------
#
# Install sd service for systemd
SYSTEMDPATH=/usr/lib/systemd/system
#
if [ -d  "$SYSTEMDPATH" ]; then
    if [ -f "$SYSTEMDPATH/sd.service" ]; then
        echo "SD systemd service is already installed."
    else
        echo "Installing sd.service for systemd."
        sudo cp usr/lib/systemd/system/* "$SYSTEMDPATH"
        sudo chown root:root "$SYSTEMDPATH/sd.service"
        sudo chown root:root "$SYSTEMDPATH/sdclient.socket"
        sudo chown root:root "$SYSTEMDPATH/sdclient@.service"
        sudo chown root:root "$SYSTEMDPATH/sd-lnxd.service"
        sudo chmod 644 "$SYSTEMDPATH/sd.service"
        sudo chmod 644 "$SYSTEMDPATH/sdclient.socket"
        sudo chmod 644 "$SYSTEMDPATH/sdclient@.service"
        sudo chmod 644 "$SYSTEMDPATH/sd-lnxd.service"
    fi
fi
#
# LNXDUNIT-BEGIN
# 25 Oct 26 dm - the audit daemon is its own unit, sd-lnxd.service, which systemd restarts if it dies (option A of the daemon's restart).  The copy above happens only
#            when there is no sd.service yet, so a sd.service left from an earlier install would go on running "sd -start" (which forks the daemon, with nothing to
#            watch it) and have no sd-lnxd.service.  When the installed sd.service does not mention sd-lnxd.service, this release's two files are put in place.  An
#            install that has the new unit already (the copy above, or a second run) is left alone.  test-install-lnxdunit.sh runs this block.
if [ -f "$SYSTEMDPATH/sd.service" ] && ! grep -q 'sd-lnxd\.service' "$SYSTEMDPATH/sd.service"; then
    echo "Installing the audit daemon's service unit (sd-lnxd.service) and the sd.service that wants it."
    sudo install -o root -g root -m 0644 usr/lib/systemd/system/sd.service "$SYSTEMDPATH/sd.service"
    sudo install -o root -g root -m 0644 usr/lib/systemd/system/sd-lnxd.service "$SYSTEMDPATH/sd-lnxd.service"
    sudo systemctl daemon-reload || true
fi
# LNXDUNIT-END
#
# UNITREFRESH-BEGIN
# 03 Nov 26 dm - the first-install copy above runs only when there is no sd.service, so an upgrade kept every unit it had, and a unit this release changed
#            never reached it (sdclient@.service's sandbox settings of W.11 F5, ProtectKernelTunables= and the rest, 30 Oct 26, are the case: an
#            upgraded machine ran the per-connection server without them).  The three units SD owns whole - sd.service, sd-lnxd.service and sdclient@.service - are put in place whenever the installed copy
#            differs from this release's, root:root 0644, and systemd is reloaded once.  sdclient.socket is NOT among them: the installer edits it in
#            place (SOCKETMODE below, the API listener), so it keeps its own blocks.  A local change belongs in a drop-in under /etc/systemd/system
#            (systemctl edit), which this does not touch.  test-install-unitrefresh.sh runs this block.
if [ -f "$SYSTEMDPATH/sd.service" ]; then
    units_refreshed=0
    for unit_name in sd.service sd-lnxd.service sdclient@.service; do
        if ! cmp -s "usr/lib/systemd/system/$unit_name" "$SYSTEMDPATH/$unit_name"; then
            echo "Refreshing the systemd unit $unit_name to this release's copy."
            sudo install -o root -g root -m 0644 "usr/lib/systemd/system/$unit_name" "$SYSTEMDPATH/$unit_name"
            units_refreshed=1
        fi
    done
    if [ "$units_refreshed" = 1 ]; then
        sudo systemctl daemon-reload || true
    fi
fi
# UNITREFRESH-END
#
# SOCKETMODE-BEGIN
# 24 Oct 26 dm - W.11 F5 (security-model evaluation).  The units above are copied only on a first install, so an install made before this release keeps a
#            sdclient.socket with SocketGroup=sdusers and NO SocketMode=; systemd then makes the Unix socket 0666 and the group restricts nothing.  The
#            first stage of an API connection runs as root, so anybody on the machine could reach it.  Add SocketMode=0660 when the unit has no
#            SocketMode= line; a value that is already there (an administrator's choice, or this release's own unit) is left alone.
#            test-install-socketmode.sh runs this block.
if [ -f "$SYSTEMDPATH/sdclient.socket" ] && ! grep -q '^SocketMode=' "$SYSTEMDPATH/sdclient.socket"; then
    echo "Restricting the API Unix socket to the group sdusers (SocketMode=0660)."
    if grep -q '^SocketGroup=' "$SYSTEMDPATH/sdclient.socket"; then
        sudo sed -i 's#^SocketGroup=\(.*\)$#SocketGroup=\1\nSocketMode=0660#' "$SYSTEMDPATH/sdclient.socket"
    else
        sudo sed -i 's#^\[Socket\]$#[Socket]\nSocketMode=0660#' "$SYSTEMDPATH/sdclient.socket"
    fi
fi
# SOCKETMODE-END
#
# Remote-access prompts (owner, 10 Sep 2026, approach B) - API listener bind.
# The shipped sdclient.socket listens on the Unix socket plus 127.0.0.1:4247
# (local only).  If API access was requested, rebind the TCP listener to all
# interfaces and open the firewall; otherwise leave it local and add no rule.
# daemon-reload so the started socket below picks up the deployed/edited unit.
# 14 Nov 26  AN UPGRADE KEEPS THE API AS IT WAS (see ACCESS-ASK): deletesdcore.sh, keeping the configuration, left /home/sd/api-access.saved saying open when
#            the API listened for other computers.  A root-owned plain file saying open turns allow_api on, which re-opens the listener and the firewall rule
#            the uninstaller took out; anything else leaves it local.  The note is removed whatever it said.  test-install-keepaccess.sh runs this block.
# 29 Nov 26  S.315: the note may also say off (deletesdcore.sh writes it when the API socket was neither running nor enabled - remote.api off, or an
#            install that chose "no API"), and the API is then kept off.  No note at all is the API local only, as before.
# API-KEEP-BEGIN
api_note=""
if [ "$keep_access" = y ] && sudo test -f /home/sd/api-access.saved && ! sudo test -L /home/sd/api-access.saved \
   && [ "$(sudo stat -c %u /home/sd/api-access.saved 2>/dev/null || true)" = 0 ]; then
    api_note=$(sudo head -1 /home/sd/api-access.saved 2>/dev/null | tr -d '[:space:]' || true)
    # 03 Dec 26  S.333: a second line "zones: Z1 Z2" names the firewalld zones the API's rule was in when it was taken out; the rule goes back to
    #            those alone, so a zone the administrator closed by hand stays closed.  No such line (ufw, no firewall, an older note): every active zone.
    #            Likewise "ufw: narrowed": ufw had no rule for every address (the administrator narrowed it by address), so none is added back.
    api_zones_line=$(sudo sed -n '2,${/^zones:/p}' /home/sd/api-access.saved 2>/dev/null | head -1 || true)
    if [ -n "$api_zones_line" ]; then api_zones_kept=y; api_zones=${api_zones_line#zones:}; fi
    if sudo sed -n '2,$p' /home/sd/api-access.saved 2>/dev/null | grep -qx 'ufw: narrowed'; then api_ufw_narrowed=y; fi
fi
if [ "$api_note" = open ]; then
    allow_api=y
    api_choice=remote
    echo "API access from other computers was open before the upgrade, and is kept open."
    if [ "${api_zones_kept:-n}" = y ] && [ "$fw_tool" = firewalld ]; then echo "  It is opened again in the firewalld zones it was open in:${api_zones:- none (each was closed by hand)}."; fi
    if [ "${api_ufw_narrowed:-n}" = y ] && [ "$fw_tool" = ufw ]; then echo "  ufw had no rule for every address (narrowed by the administrator); none is added back, and the narrower rules stay."; fi
elif [ "$api_note" = off ]; then
    api_choice=none
    echo "The API was off before the upgrade, and is kept off."
elif sudo test -e /home/sd/api-access.saved || sudo test -L /home/sd/api-access.saved; then
    # 22 Nov 26  S.292: a note the install does not trust (not a plain file, not root's, not saying open) used to be dropped without a word.
    restore_warn "THE API IS LOCAL ONLY." "remote.api on"
fi
sudo rm -f /home/sd/api-access.saved
# 23 Nov 26  S.312: REMOTE.API's drop-in from an earlier install overrides the unit this install writes (an LC2.0-0 uninstall kept it when the
#            configuration was kept), so a reinstall that said "local only" listened for other computers.  The answer above is the only one; the drop-in goes.
if sudo test -e /etc/systemd/system/sdclient.socket.d/sd-remote-api.conf || sudo test -L /etc/systemd/system/sdclient.socket.d/sd-remote-api.conf; then
    sudo rm -f /etc/systemd/system/sdclient.socket.d/sd-remote-api.conf
    sudo rmdir /etc/systemd/system/sdclient.socket.d 2>/dev/null || true
    echo "Removed an earlier API listener setting (/etc/systemd/system/sdclient.socket.d/sd-remote-api.conf); the API is as this install sets it."
fi

# 22 Nov 26  S.284: THE SCHEDULED JOBS ACROSS A KEPT CONFIGURATION (owner, 21 Nov 2026: "settings do not get changes after delete and install if the
#            user chooses keep data").  deletesdcore.sh left the definitions in /home/sd/jobs.saved; each is scheduled again through the helper's own
#            job-set, which checks the name, the job and the schedule as it does for the administrator.  job-set refuses a caller sudo names as anyone but
#            sdsys and lets root itself through, so it is run as root with SUDO_USER taken out of its environment.  A definition job-set refuses is named;
#            the saved copy is removed either way.  test-install-jobskeep.sh runs this block.
# JOBS-RESTORE-BEGIN
restore_saved_jobs() {   # restore_saved_jobs DIR HELPER [DEFS_DIR]: prints one line for each job and a count; a job NOT scheduled again is also collected for the closing red block (S.292)
    local dir="$1" helper="$2" defs="${3:-/etc/sdcore/jobs.d}" f name job sched ok=0 bad=0 out reason action
    local -a words
    for f in $(sudo find "$dir" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' 2>/dev/null | LC_ALL=C sort); do
        name="$f"
        out=""
        job=$(sudo sed -n 's/^job=//p' "$dir/$f" | head -1)
        sched=$(sudo sed -n 's/^schedule=//p' "$dir/$f" | head -1)
        IFS=' ' read -r -a words <<< "$sched"
        if [ -n "$job" ] && [ "${#words[@]}" -gt 0 ] && out=$(sudo env -u SUDO_USER "$helper" job-set "$name" "$job" "${words[@]}" 2>&1); then
            ok=$((ok+1))
            echo "  scheduled again: $name ($job, $sched)"
        else
            bad=$((bad+1))
            reason="$(printf '%s' "$out" | tail -1)"
            echo "  NOT scheduled again: $name - $reason"
            # S.299: the step a person can type.  job-set writes the definition before the timer, so a job that failed at its timer exists
            # (set.job change) and one that was refused before that does not (set.job add); each of those two refuses the other's case.
            action=add
            if sudo test -f "$defs/$name"; then action=change; fi
            restore_warn "SCHEDULED JOBS COULD NOT BE SCHEDULED AGAIN." "$(job_step "$action" "$name" "$job" "$sched")"
        fi
    done
    echo "Scheduled jobs: $ok scheduled again, $bad NOT."
}
# JOBS-RESTORE-END
if sudo test -d /home/sd/jobs.saved && ! sudo test -L /home/sd/jobs.saved; then
    restore_saved_jobs /home/sd/jobs.saved /usr/local/sbin/sd-elevate
fi
sudo rm -rf /home/sd/jobs.saved
# API-KEEP-END
if [ -f "$SYSTEMDPATH/sdclient.socket" ]; then
    if [ "$allow_api" = "y" ]; then
        echo "Allowing API access from other computers (TCP $sd_api_port)."
        sudo sed -i "s#^ListenStream=127\\.0\\.0\\.1:$sd_api_port#ListenStream=0.0.0.0:$sd_api_port#" "$SYSTEMDPATH/sdclient.socket"
        # 22 Nov 26  S.292: a rule that could not be added used to be swallowed here and the closing summary still said it was added.
        api_fw_added=n
        if [ "$fw_tool" = none ]; then
            :
        elif [ "${api_ufw_narrowed:-n}" = y ] && [ "$fw_tool" = ufw ]; then
            api_fw_narrowed=y   # S.333: the administrator's narrower ufw rules are the answer; the summary says so
        elif [ "${api_zones_kept:-n}" = y ] && [ "$fw_tool" = firewalld ] && fw_allow "$sd_api_port/tcp" "$api_zones"; then
            api_fw_added=y
        elif { [ "${api_zones_kept:-n}" != y ] || [ "$fw_tool" != firewalld ]; } && fw_allow "$sd_api_port/tcp"; then
            api_fw_added=y
        else
            api_fw_failed=y   # S.299: said in red under the box, in SD Core for Windows' words (remote.api on adds the rule, as root, through the helper)
        fi
    elif [ "$api_choice" = none ]; then
        # 29 Nov 26  S.315: "no API" - the unit stays local as shipped; ENABLE-SERVICES below leaves it stopped and disabled, as remote.api off does.
        echo "No API: the API listener is not started and not enabled."
    else
        echo "API access is local-only (listener bound to 127.0.0.1:$sd_api_port)."
    fi
    sudo systemctl daemon-reload
fi
#
# Copy saved directories if they exist
if [ -d /home/sd/accounts ]; then
    sudo rm -fr "$sdsysdir/accounts"
    sudo mv /home/sd/accounts "$sdsysdir"
    echo Restored accounts directory
else
    echo No accounts backup directory exists
fi
#
# 14 Sep 26 dm - W.4 SCRAM phase 2, the Windows port's credential register.
# $cred holds each account's SCRAM StoredKey and ServerKey - no password.  A
# holder of StoredKey can impersonate the SERVER, so it is root:root 0700 and
# nobody else reads it; MODIFY.PASSWORD writes it with euid 0 (CPROC
# privileged_commands) and the API server reads it while still root.  A keep
# cycle restores the saved register (deletesdcore.sh keeps it with the audit
# trail); otherwise it starts empty.  AFTER the chmod -R 755 above, which would
# otherwise open it.  The mode is printed, not assumed.
if [ -d "/home/sd/\$cred" ]; then
    sudo rm -fr "$sdsysdir/\$cred"
    sudo mv "/home/sd/\$cred" "$sdsysdir/"
    echo "Restored the credential register (\$cred)"
else
    sudo mkdir -p "$sdsysdir/\$cred"
    echo "Created an empty credential register (\$cred)"
fi
sudo chown -R root:root "$sdsysdir/\$cred"
# 18 Sep 26 dm - TEARDOWN (S.26).  $cred belongs to the administrator now: the
#            sdsys OS user reads and writes it (MODIFY.PASSWORD runs in a local
#            sdsys session, which is never root), and the API server reads it as
#            root, which reads anything regardless of ownership.
# 18 Sep 26 dm - THE GROUP IS sdusers, NOT sdsys.  The first fresh cycle after
#            the teardown was pushed died on this line, before anything else
#            could: "chown: invalid group: 'sdsys:sdsys'" - THERE IS NO sdsys
#            GROUP.  The sdsys USER's primary group is sdusers (gid 979) and
#            nothing in this tree ever created a group of that name.  Every
#            other sdsys-owned path in this script is sdsys:sdusers, and the
#            mode two lines down is 700, so the group confers nothing either
#            way: what the wall rests on is the OWNER (the sdsys user, which
#            MODIFY.PASSWORD runs as) plus CPROC's administrator flag.
sudo chown -R sdsys:sdusers "$sdsysdir/\$cred"
sudo chmod 700 "$sdsysdir/\$cred"
echo "credential register: $(sudo stat -c '%U:%G %a' "$sdsysdir/\$cred")"
#
# 20 Sep 26 dm - S.40, PARITY WITH THE WINDOWS PORT (owner's ruling, 20 Sep
# 2026: a behavior prevented on one port must be prevented on both, the
# mechanism free to vary with the OS).  Windows built batch.jobs 22 Aug 2026
# (its PROJECT_STATUS.md 7 step 9) because sd.exe refused every unelevated
# command-line invocation outright, which broke a legitimate scheduled job
# along with everything else; batch.jobs is the controlled exception, one
# record per account, one command name per field.  Linux's CPROC ran ANY
# single-command invocation unconditionally since it was written - the
# group-membership test at LOGTO/login proves WHO is running it, never WHAT
# it may run unattended - so this is a genuine gap being closed, not a
# documented divergence like S.27's.
#
# STARTS EMPTY, SO NOTHING IS RUNNABLE FROM THE COMMAND LINE UNTIL AN
# ADMINISTRATOR LISTS IT (security ships tight, the Project stance's rule):
# an account with no entry here is refused 11000, exactly as one with an
# entry that does not match.  A keep cycle restores the saved list
# (deletesdcore.sh keeps it with the accounts and the credential register);
# otherwise a fresh, empty directory.
if [ -d "/home/sd/batch.jobs" ]; then
    sudo rm -fr "$sdsysdir/batch.jobs"
    sudo mv "/home/sd/batch.jobs" "$sdsysdir/"
    echo "Restored the batch-job allowlist (batch.jobs)"
else
    sudo mkdir -p "$sdsysdir/batch.jobs"
    echo "Created an empty batch-job allowlist (batch.jobs)"
fi
# READ-ONLY TO sdusers, WHICH IS THE WHOLE OF THE CONTROL (the port's own
# words for the same rule): sdusers must be able to READ their own account's
# entry from their own unprivileged sd session, but must never be able to
# WRITE one - a user who could add their own name grants themselves whatever
# is on somebody else's list, or their own without an administrator's say.
# 0750: sdsys may add, change or remove records; sdusers may traverse and
# read; nobody else reaches it at all.  The administrator maintains it
# directly - there is no verb to edit it with, matching the port, which has
# not built one either (its own step 10, still open there).
sudo chown -R sdsys:sdusers "$sdsysdir/batch.jobs"
sudo chmod 750 "$sdsysdir/batch.jobs"
echo "batch-job allowlist: $(sudo stat -c '%U:%G %a' "$sdsysdir/batch.jobs")"
#
# 16 Oct 26 dm - QM4 gap 501 (NEWVOC.MODS): restore the site-local VOC
# modifications file before Bootstrap Pass 1 so bbproc applies it to SDSYS's
# VOC and UPDATE.ACCOUNTS ALL applies it to kept accounts.  Optional: when
# absent, nothing is created so CREATE.FILE NEWVOC.MODS remains free to make it
# either a directory or dynamic file.
if [ -d "/home/sd/newvoc.mods" ]; then
    sudo rm -fr "$sdsysdir/newvoc.mods"
    sudo mv "/home/sd/newvoc.mods" "$sdsysdir/"
    sudo chown -R sdsys:sdusers "$sdsysdir/newvoc.mods"
    sudo chmod -R 755 "$sdsysdir/newvoc.mods"
    echo "Restored the local VOC modifications file (newvoc.mods)"
fi
#
# 27 Oct 26 dm - S.87 (the VOC deletion list): put back the copies of the VOC records earlier updates removed (deletesdcore.sh saved them), so RESTORE.VOC still
# reaches them after an upgrade.  The shipped directory is replaced; it holds only a README until an update has saved something.
if [ -d "/home/sd/voc_removed.saved" ]; then
    sudo rm -fr "$sdsysdir/voc_removed.saved"
    sudo mv "/home/sd/voc_removed.saved" "$sdsysdir/"
    sudo chown -R sdsys:sdusers "$sdsysdir/voc_removed.saved"
    sudo chmod -R 755 "$sdsysdir/voc_removed.saved"
    echo "Restored the copies of removed VOC records (voc_removed.saved)"
fi
#
# 13 Sep 26  PRE_RELEASE 30.  THE SDSYS REGISTER RECORD'S MODE IS SET HERE, AFTER
#            BOTH THINGS THAT USED TO UNDO IT: the recursive "chmod -R 755" on
#            sdsys (the old "chmod 654" sat four lines before it, and the record
#            was measured 755 on install 58365cc), and the restore just above,
#            which on a keep cycle replaces the whole register with the saved
#            copy.  644, not 654: it is a data record, execute on it grants
#            nothing, and 644 is what every other register record is
#            (accounts/don, written by SD as root).  Printed, not assumed.
#            The record is accounts/sdsys: account names are lower case (13 Sep).
# 18 Sep 26 dm - TEARDOWN (S.26).  THE REGISTER BELONGS TO THE ADMINISTRATOR.
#            sdsys:sdusers 644, like every other record after the teardown
#            chown below: a local sdsys session writes records without root,
#            everyone else only reads.  (MODIFYA refuses to touch SDSYS's
#            record regardless - 2202.)
sudo chown sdsys:sdusers "$sdsysdir/accounts/sdsys"
sudo chmod 644 "$sdsysdir/accounts/sdsys"
echo "sdsys register record: $(sudo stat -c '%U:%G %a' "$sdsysdir/accounts/sdsys")"
#
# Copy saved sd.conf file if it exists
if [ -f /home/sd/sd.conf ]; then
    sudo rm /etc/sd.conf
    sudo mv /home/sd/sd.conf /etc
    echo Restored sd.conf file
else
    echo No sd.conf backup file exists
fi
# RETIRED-CONF-BEGIN
#
# 27 Oct 26 dm - S.87.  PARAMETERS SD NO LONGER HAS ARE TAKEN OUT OF A RESTORED sd.conf.  config.c refuses an
# unrecognised parameter and SD then does not start, so a keep-configuration cycle that puts back a file written
# while a parameter existed must remove its line.  Only a line that BEGINS with the exact name and an equals sign is
# removed (a comment, or another name that merely starts the same way, is left alone).  The list is the parameters
# config.c no longer reads; gplbld/test-install-retiredconf.sh holds it to config.c.
# 30 Oct 26 (S.89): THE NAMES ARE THE LITERAL WORDS OF THE for.  This script runs under IFS=$'\n\t' (the IFS line near the top), so a list kept in a variable
# ("for k in $list") is ONE word here and matched nothing: an upgrade that kept an sd.conf still naming APILOGIN could not start SD.
for retired_key in INVCASE CODEPAGE EXCLREM RINGWAIT TXCHAR APILOGIN CREATUSR JNLDIR JNLMODE GDI FIXUSERS PORTMAP FILERULE; do
    if grep -q "^${retired_key}=" /etc/sd.conf; then
        sudo sed -i "/^${retired_key}=/d" /etc/sd.conf
        echo "Removed the retired parameter ${retired_key} from /etc/sd.conf."
    fi
done
# RETIRED-CONF-END
#
# 14 Sep 26 dm - PORT_ADOPTION 25 (the Windows port's PRE_RELEASE 28).  PROCESS
# DUMPS IN THEIR OWN DIRECTORY.  A dump holds a session's variables and used to
# land in $sdsysdir, readable by every SD user.  dumps/ is 1730 sdsys:sdusers:
# an SD user's session (which runs as that user) can create a dump but cannot
# list the directory, and pdump.c creates each file 0600, so nobody but its
# owner and root reads it.  Sticky, so nobody removes another user's dump.
# FOUR PARTS, AND ANY ONE MISSING SILENTLY PUTS DUMPS BACK IN $sdsysdir: this
# directory, DUMPDIR in sd.conf (pdump.c falls back to the system directory
# without it), pdump.c's 0600 create, and the line below for a restored
# sd.conf - a keep-configuration cycle puts back a file written before
# DUMPDIR existed, and replacing the setting there is the installer's job.
# AFTER the chmod -R above and the sd.conf restore.
sudo mkdir -p "$sdsysdir/dumps"
sudo chown sdsys:sdusers "$sdsysdir/dumps"
sudo chmod 1730 "$sdsysdir/dumps"
if ! grep -q '^DUMPDIR=' /etc/sd.conf; then
    echo "DUMPDIR=$sdsysdir/dumps" | sudo tee -a /etc/sd.conf >/dev/null
    echo "Added DUMPDIR to /etc/sd.conf (the restored file did not have it)."
fi
echo "Process dumps: $(sudo stat -c '%U:%G %a' "$sdsysdir/dumps") $sdsysdir/dumps, $(grep '^DUMPDIR=' /etc/sd.conf)"
# SCREENTHEME-BEGIN
#
# 22 Nov 26 dm - S.293 (owner, 21 Nov 2026, relayed T0830, asked whether S.172's one-time change stands as an exception to "put back exactly as it was":
#            "Each user can change their theme, I would think they would get their existing theme back.").  NOTHING HERE TOUCHES A RESTORED /etc/sd.conf's
#            SCREENTHEME ANY MORE.  Until 22 Nov this block (8 Nov 26, S.172, owner: "Change the default theme to more monochrome so that the text is always
#            readable") gave a restored file with no line SCREENTHEME=paper and changed a restored SCREENTHEME=blue to paper once, leaving a marker comment
#            in the file; both are gone.  An install, an upgrade, a reload and a keep-configuration install leave the line exactly as the file had it, and a
#            file with no line stays on the screen library's own default (mono).  The delivered paper is the SHIPPED sd.conf's SCREENTHEME=paper, so it reaches a
#            NEW install only.  A file an older install already converted keeps paper and its marker comment, which nothing reads.
#            gplbld/test-install-screentheme.sh holds that this block runs no command and that no other line of the installer mentions SCREENTHEME.
# SCREENTHEME-END
#
# 11 Sep 26 dm - PORT_ADOPTION 13.  THE AUDIT TRAIL, $sdsysdir/audit.
# Every SD user must be able to ADD a record, and must not be able to read,
# truncate, rewrite, rename or delete one - sessions run as the user, since sd
# is not setuid.  So group sdusers got write and no read (0620), and the
# append-only attribute is what turns "write" into "append": the kernel then
# refuses every open that does not append, and every truncate, rename and
# unlink, to everyone until root lifts it.  Without the attribute a writable
# file can be emptied by anyone who can write it - the Windows port measured
# that and rejected it.  A trail deletesdcore.sh saved is put back first, so a
# keep-accounts reinstall keeps its history.  AFTER the chown -R and chmod -R
# above, which would otherwise reset the mode.
# 24 Oct 26 dm - W.11 F4, option C1: 0600, NOT 0620.  A session no longer appends to the file itself: it hands the record to the root daemon (sdlnxd) over a
#            Unix socket and the daemon appends it with the user and pid the kernel reports, so no member of sdusers can add a line that claims another
#            user.  The group has no access at all.  If the daemon is not running a session falls back to appending itself, which now works only for the
#            file's owner (sdsys) and root; for everyone else that record is in the journal only (option B).  sdsys reads the file as its owner; others use sudo.
#            test-install-acctroot.sh holds this line to 600.
for f in /home/sd/audit /home/sd/audit.*; do
    if [ -f "$f" ]; then
        sudo mv "$f" "$sdsysdir/"
        echo "Restored audit trail $(basename "$f")"
    fi
done
sudo touch "$sdsysdir/audit"
for f in "$sdsysdir"/audit "$sdsysdir"/audit.*; do
    [ -f "$f" ] || continue
    sudo chown sdsys:sdusers "$f"
    sudo chmod 600 "$f"
    if sudo chattr +a "$f" 2>/dev/null && sudo lsattr "$f" | cut -d' ' -f1 | grep -q a; then
        echo "Audit trail $(basename "$f") is append-only."
    else
        echo "WARNING: could not make $f append-only (chattr +a); it is mode 600, so only sdsys and root can write it, but they could also empty it."
    fi
done
#
#   Start SD server
# Modified by Composer AI - 2026/06/10.
# Stop any running instance before bootstrap; sd -start fails if already up.
# echo "Starting SD server."
# sudo "$sdsysdir/bin/sd" -start
echo "Starting SD server."
sudo systemctl stop sd.service sdclient.socket 2>/dev/null || true
sd_install_stop
sleep 1
if ! sd_install_start; then
    echo "Install terminated!"
    exit 1
fi
# --------------------
echo
# Modified by Composer AI - 2026/06/10.
# Fix bootstrap spelling in user-facing messages.
# echo "Bootstap pass 1."
echo "Bootstrap pass 1."
# --------------------
# Modified by Composer AI - 2026/06/10.
# Abort install when bootstrap pass 1 fails (e.g. LOGIN compile error).
# sudo "$sdsysdir/bin/sd" -i
if ! sudo "$sdsysdir/bin/sd" -i; then
    printf "%b\n" "$RED"
    echo "Bootstrap pass 1 failed. Install terminated!"
    echo "Review compile errors above before re-running the installer."
    printf "%b\n" "$NC"
    exit 1
fi
# --------------------
#
# files added in pass1 need perm and owner setup
# Modified by Composer AI - 2026/06/10.
# Skip chmod/chown when bootstrap did not create expected directories.
# sudo chmod -R 755 "$sdsysdir/\$HOLD.DIC"
# 13 Sep 26  Plan M3 D1/D3: the names BBPROC creates, all lower case.  A name that
#            no longer matches used to be skipped in silence, leaving that file
#            owned by root - so a missing one is now said out loud.
for bootstrap_dir in '$hold.dic' '$ipc' '$map' '$map.dic' voc accounts.dic batch.jobs.dic dict.dic dir_dict voc.dic; do
    if [ -d "${sdsysdir}/${bootstrap_dir}" ]; then
        if [ "${bootstrap_dir}" = '$ipc' ]; then
            # IPCMODE-BEGIN
            # 30 Oct 26 dm - W.11 (Opus's decision of 30 Oct, the owner deferred to him): $ipc holds what a phantom is told to run, the DATA queues and the user messages of
            # every SD user's process.  It was 775, so every operating-system user on the machine, an SD user or not, could read them.  Nothing outside the group sdusers needs
            # it: directories owner and group only, and setgid so that a subfile an SD user's process makes belongs to sdusers (their primary group is another); files owner and group.
            sudo chmod -R u=rwX,g=rwX,o= "${sdsysdir}/${bootstrap_dir}"
            sudo find "${sdsysdir}/${bootstrap_dir}" -type d -exec chmod g+s {} +
            # IPCMODE-END
        else
            sudo chmod -R 755 "${sdsysdir}/${bootstrap_dir}"
        fi
        sudo chown -R sdsys:sdusers "${sdsysdir}/${bootstrap_dir}"
    else
        printf "%bWARNING: bootstrap did not create %s - its owner and mode were not set.%b\n" "$YELLOW" "${sdsysdir}/${bootstrap_dir}" "$NC"
    fi
done
# --------------------
#
# echo "Bootstap pass 2."
echo "Bootstrap pass 2."
# Modified by Composer AI - 2026/06/10.
# sudo "$sdsysdir/bin/sd" -internal SECOND.COMPILE
if ! sudo "$sdsysdir/bin/sd" -internal SECOND.COMPILE; then
    printf "%b\n" "$RED"
    echo "Bootstrap pass 2 failed. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi
# --------------------
#
# echo "Bootstap pass 3."
# 29 Sep 26 dm - JUDGED ON WHAT THE PROGRAM SAID, NOT ON sd'S EXIT CODE (SD Core
#   Solo's SOLO 12, adopted; S.48).  sd exits 0 when the command it was given
#   never ran - measured 29 Sep: a refused command line printed "Connection
#   terminated" and exited 0 - so the old "if ! sd ..." passed an install with
#   no dictionaries.  write_install_dicts ends with its own line COMPLETE and
#   says ERROR OPENING / PROCESS ABORTED / READLIST EMPTY / ... when it stops;
#   require the first and refuse on any of the others, or on a RUN that never
#   started (10918, 1123, 1002/1134) or a refused session (5024, which only
#   LOGIN's and CPROC's refusal paths display).
# 29 Sep 26 dm - ***ITS FIRST TWO REAL RUNS STOPPED GOOD INSTALLS, SILENTLY.***
#   Not the rules: the p3_bad assignment below failed under set -euo pipefail
#   whenever grep found nothing (the clean case) - fixed with "|| true" and
#   guarded by the free check gplbld/test-install-pass3.sh, which runs this
#   block under this script's own options.  Two real outputs have since been
#   read (/var/tmp/sdcore-install-pass3.log: COMPLETE, rc 0) and the rules
#   pass them, so the check is STRICT again (owner, 29 Sep 2026).  Every
#   run's raw output is still kept in that log, so a refusal can be read.
echo "Bootstrap pass 3."
p3_rc=0
p3_out=$(sudo "$sdsysdir/bin/sd" RUN gpl.bp write_install_dicts NO.PAGE 2>&1) || p3_rc=$?
printf '%s\n' "$p3_out"
printf '%s\n' "$p3_out" | sudo tee /var/tmp/sdcore-install-pass3.log >/dev/null
echo "sd exit code: $p3_rc" | sudo tee -a /var/tmp/sdcore-install-pass3.log >/dev/null
if [ "$p3_rc" -ne 0 ]; then
    printf "%b\n" "$RED"
    echo "Bootstrap pass 3 failed. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi
p3_plain=$(printf '%s\n' "$p3_out" | sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r//g')
# "|| true": under this script's set -euo pipefail, grep finding NOTHING -
# the normal, clean case - fails the pipeline, and a failing assignment ends
# the script with no message.  That, not the rules, is what stopped both
# 29 Sep installs right after a clean pass 3 (measured: the rules pass the
# real output in /var/tmp/sdcore-install-pass3.log).
p3_bad=$(printf '%s\n' "$p3_plain" | grep -E 'ERROR OPENING|PROCESS ABORTED|READLIST EMPTY|NO DIRECTORY RECORDS FOUND|CANNOT READ TRANSFER_FILE|ERROR CANNOT OPEN|requires administrator privileges|Runfile pathname is longer than|Invalid runfile|Runfile .* not found|Unable to load .* object code|Connection terminated' | head -1 || true)
if [ -n "$p3_bad" ] || ! printf '%s\n' "$p3_plain" | grep -qx '[[:space:]]*COMPLETE[[:space:]]*'; then
    printf "%b\n" "$RED"
    echo "Bootstrap pass 3 failed: the install dictionaries were not written. Install terminated!"
    if [ -n "$p3_bad" ]; then
        echo "  write_install_dicts said: $p3_bad"
    else
        echo "  write_install_dicts did not print a COMPLETE line."
    fi
    echo "  Its full output is in /var/tmp/sdcore-install-pass3.log."
    printf "%b\n" "$NC"
    exit 1
fi
#
echo "Compiling C and I type dictionaries."
if ! sudo "$sdsysdir/bin/sd" THIRD.COMPILE; then
    printf "%b\n" "$RED"
    echo "THIRD.COMPILE failed. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi
#
# 18 Sep 26 dm - TEARDOWN (S.26).  CPROC is recompiled without IS_INSTALL
# AFTER the seeding below: the seed steps run on the install build, whose
# entry block grants the administrator bootstrap and has no root refusal.
# The production CPROC refuses root outright, so once it is in place there is
# no more root sd session on this machine.
sudo chmod -R 755 "$sdsysdir/gcat"
#
#  create a user account for the current user
echo
echo
# 10 Sep 26  THE INSTALLING USER IS REGISTERED AS A PLAIN SD ACCOUNT (S.26).
#            This was "create-account USER $tuser no.query" first, then
#            ADMINISTRATOR - the tier model.  With the tiers gone the account
#            is a plain one: the installing user administers by LOGGING IN as
#            sdsys (its own password, at the keyboard or a desktop-sharing
#            view of it), and needs no register rank to be who they are.
#
#            AN EXISTING ACCOUNT IS NOT TOUCHED.  The directory test above
#            means an upgrade that saved its accounts keeps what it has,
#            so this seeds a fresh install rather than changing anybody.
# 11 Sep 26  ADOPT, AND THE MARKER THAT MAKES IT INSTALL-ONLY (PORT_ADOPTION 15).
#            CREATE.ACCOUNT now REFUSES a pre-existing Linux user (10038) - the
#            owner's rule is that SD accounts create their own Linux user, and
#            the installer's own user is the single exception.  ADOPT is that
#            exception and it needs BOTH -internal and this one-shot marker,
#            which CREATEA deletes as it accepts the keyword.
#
#            ***THE MARKER IS WRITTEN HERE AND NEVER SHIPPED.***  One in the
#            source tree would be copied into every install and leave the door
#            open permanently, which is the state this replaces.  It is removed
#            again below whatever happens, so a failed create cannot leave it.
#
#            THIS RUNS ON THE IS_INSTALL CPROC, whose entry block grants the
#            administrator bootstrap and does not refuse root (18 Sep, S.26).
# 11 Sep 26  PORT_ADOPTION 16 (port PRE_RELEASE_FIXES 70).  Captured BEFORE the
#            seeding block, because that block creates the very directory this
#            asks about.  "The accounts were kept" is what makes this install an
#            UPGRADE rather than a first one, and the walk below is for upgrades:
#            on a first install every account is built from the current NEWVOC
#            already, so there is nothing to bring forward.
# 19 Sep 26  ADOPT IS NOW ATTACH, and the line matches SD Core for Windows'
#            (agreed by mail, 19 Sep 00:10): marker $attach.<name>, no
#            NO.QUERY - the ATTACH arm never prompts.  AND THE ACCOUNT NAME IS
#            FOLDED (the port's RELEASE_1.1 67): CREATEA now names the account,
#            its directory and its sdu_ group in lower case even when the Linux
#            user is not, so every test here uses the folded name.  The fold is
#            ASCII-only (LC_ALL=C), as SD's own lc_chars[] is.
tuser_lc=$(printf '%s' "$tuser" | LC_ALL=C tr 'A-Z' 'a-z')
if [ -d "/home/sd/user_accounts/${tuser_lc}" ]; then
    accounts_kept=yes
else
    accounts_kept=no
fi

if [ ! -d "/home/sd/user_accounts/${tuser_lc}" ]; then
    echo "Creating a user account for ${tuser}."
    attach_marker="${sdsysdir}/\$attach.${tuser_lc}"
    sudo touch "$attach_marker"
    # 30 Oct 26: create.account, not create-account.  S.87 batch 6 (27 Oct) removed the hyphen form of the verbs, so this line said "create-account is not in your VOC" and a fresh install
    #   stopped here (exit 2) with no first account.  Found by the first FRESH install since: the installs of 28-30 Oct kept their accounts, so this branch never ran.
    sudo bin/sd -internal create.account USER "$tuser" ATTACH
    sudo rm -f "$attach_marker"

    # The instrument rule: say what the register ACTUALLY holds, not what the
    # command was asked for.  A record now holds three fields: path, description
    # and the sdu_ group - no tier.  13 Sep 26: account names are lower case,
    # the register key is the name downcased, as CREATE.ACCOUNT stores it.
    acct_reg="${sdsysdir}/accounts/${tuser_lc}"
    seeded_group=$(sudo sed -n '3p' "$acct_reg" 2>/dev/null)
    if [ "$seeded_group" = "sdu_${tuser_lc}" ]; then
      echo "Registered ${tuser} as a plain SD account (group: ${seeded_group})."
      # 1 Nov 26: the person said y to the question asked up front (GATES-ASK, back since 1 Nov; it was gone from 26 Oct to 1 Nov): open every access gate, then say
      # what the register and the Linux groups really hold (sdsys-on comes after sdsys_groups_default, below).  Anything else leaves the account closed, as below.
      if [ "$open_gates" = y ]; then
        open_installer_gates "$tuser" "$tuser_lc" "$acct_reg"
      else
        # 13 Oct 26 (S.63, owner, second sitting): every new account starts with ssh, the API, sh and
        # OS.EXECUTE off, the installing user's too.  Said here because this is the first account anyone
        # signs in to and it would otherwise be a surprise that sh and the editors refuse.
        echo "  ${tuser} starts with no ssh, no API, no shell and no OS.EXECUTE, like every account SD makes."
        # 17 Oct 26 (S.64): and, the same way, no right to save changes to a VOC, a program file or a dictionary.
        echo "  It also starts without the right to change the VOC, a program file (or compile and catalog) or a dictionary."
        echo "  Signed in as sdsys, give it what it needs (several words may be given in one command, for example modify.account ${tuser_lc} sh-on os-on):"
        echo "      modify.account ${tuser_lc} both        (ssh and the API; or ssh, or api)"
        echo "      modify.account ${tuser_lc} sh-on"
        echo "      modify.account ${tuser_lc} os-on"
        echo "      modify.account ${tuser_lc} voc-on"
        echo "      modify.account ${tuser_lc} bp-on"
        echo "      modify.account ${tuser_lc} dict-on"
      fi
    else
      printf "%b\n" "$RED"
      echo "WARNING: ${tuser} was registered with group '${seeded_group:-<none>}',"
      echo "not sdu_${tuser_lc}. Inspect the register record before using SD:"
      echo "    cat ${acct_reg}"
      printf "%b\n" "$NC"
    fi
fi

# 18 Oct 26 dm - S.66: THE SHARED ACCOUNT.  A group account named shared, whose files every
#            account can open by file name (SD's own accounts have shared.read on unless
#            SDSYS withdraws it, and shared.write off).  It is made HERE, after the
#            installing user's account and BEFORE the kept accounts are brought forward
#            below, so UPDATE.ACCOUNTS ALL gives its VOC the current verbs on an upgrade.
#
#            THE MARKER IS WRITTEN HERE AND NEVER SHIPPED (the $attach marker's rule):
#            CREATE.ACCOUNT refuses the name shared to everybody, and accepts it only
#            for a GROUP account, from -internal, while this one-shot file exists.  It
#            is removed again whatever happens, so a failed create cannot leave the
#            door open - that is why the create is not allowed to end the script.
#
#            IT IS JUDGED ON WHAT THE SYSTEM NOW HOLDS, NOT ON sd'S EXIT CODE (sd exits 0
#            when a command was refused).  The success line is printed only when the
#            register, the directory and the group all say what they should: the
#            register says group sdg_shared, the directory is sdusers with mode 2775 (so
#            every SD user's own process can read the DH files through the kernel) and
#            sdg_shared has no members but root and sdsys (the only accounts that may
#            LOGTO shared).  Anything else prints a WARNING and no success line.
#            test-install-shared.sh runs this block between its marker lines.
# SHARED-CREATE-BEGIN
shared_reg="${sdsysdir}/accounts/shared"
shared_dir="/home/sd/group_accounts/shared"
if sudo test -f "$shared_reg"; then
    echo "The shared account is already registered and is kept."
elif sudo test -d "$shared_dir"; then
    printf "%b\n" "$RED"
    echo "WARNING: ${shared_dir} exists but the shared account is not registered."
    echo "  It has been left exactly as it is, and the shared account was NOT made."
    echo "  Move or remove that directory, then uninstall and install SD again."
    printf "%b\n" "$NC"
else
    echo
    echo "Creating the shared account."
    shared_marker="${sdsysdir}/\$shared.make"
    shared_rc=0
    sudo touch "$shared_marker"
    sudo bin/sd -internal create.account GROUP shared || shared_rc=$?
    sudo rm -f "$shared_marker"

    # The instrument rule: say what the system ACTUALLY holds.
    shared_ok=yes
    shared_line1=$(sudo sed -n '1p' "$shared_reg" 2>/dev/null || true)
    shared_line3=$(sudo sed -n '3p' "$shared_reg" 2>/dev/null || true)
    shared_stat=$(sudo stat -c '%G %a' "$shared_dir" 2>/dev/null || true)
    shared_members=$(getent group sdg_shared 2>/dev/null | cut -d: -f4 || true)
    shared_extra=$(printf '%s\n' "$shared_members" | tr ',' '\n' | awk 'NF && $0 != "root" && $0 != "sdsys"' | paste -sd, - || true)
    echo "  register ${shared_reg}: line 1 '${shared_line1:-<none>}', line 3 '${shared_line3:-<none>}'"
    echo "  directory ${shared_dir}: group and mode '${shared_stat:-<none>}'"
    echo "  members of sdg_shared: '${shared_members:-<none>}'"
    if [ -z "$shared_line1" ]; then
        shared_ok=no
        printf "%b\n" "$RED"
        echo "WARNING: the shared account was not registered (create-account exit code ${shared_rc})."
        echo "  The install goes on without it.  Uninstall keeping the accounts and install"
        echo "  again to retry; the output above says why it was refused."
        printf "%b\n" "$NC"
    else
        if [ "$shared_line3" != "sdg_shared" ]; then
            shared_ok=no
            printf "%b\n" "$RED"
            echo "WARNING: shared was registered with group '${shared_line3:-<none>}', not sdg_shared."
            echo "  Inspect the register record before using SD:  cat ${shared_reg}"
            printf "%b\n" "$NC"
        fi
        if [ "$shared_line1" != "$shared_dir" ]; then
            shared_ok=no
            printf "%b\n" "$RED"
            echo "WARNING: shared was registered at '${shared_line1}', not ${shared_dir}."
            printf "%b\n" "$NC"
        fi
        if [ "$shared_stat" != "sdusers 2775" ]; then
            shared_ok=no
            printf "%b\n" "$RED"
            echo "WARNING: the shared directory is group and mode '${shared_stat:-<none>}', not 'sdusers 2775'."
            echo "  Until that is right, the files in it may not be readable by every SD user."
            printf "%b\n" "$NC"
        fi
        if [ -z "$shared_members" ]; then
            shared_ok=no
            printf "%b\n" "$RED"
            echo "WARNING: the group sdg_shared does not exist or has no members (root and sdsys expected)."
            printf "%b\n" "$NC"
        elif [ -n "$shared_extra" ]; then
            shared_ok=no
            printf "%b\n" "$RED"
            echo "WARNING: sdg_shared has members besides root and sdsys: ${shared_extra}"
            echo "  They can sign on to the shared account and change its files.  Probably left by"
            echo "  an earlier install; remove them with:  sudo gpasswd -d <name> sdg_shared"
            printf "%b\n" "$NC"
        fi
    fi
    if [ "$shared_ok" = yes ]; then
      echo "Registered shared as a group account (group: sdg_shared)."
      echo "  Every account can open the shared account's files by file name, with no LOGTO, unless"
      echo "  SDSYS withdraws it:  modify.account <name> shared-read-off"
      echo "  No account can write them unless SDSYS gives it:  modify.account <name> shared-write-on"
    fi
fi
# SHARED-CREATE-END

# 23 Oct 26 dm - S.75: THE SHARED ACCOUNT'S DOCUMENTATION.  The context help the [?] buttons show (the file context.help of the shared account,
#            loaded from /usr/local/sdsys/helptext by load.help: idempotent, so an upgrade refreshes it and keeps what the administrator added) and the
#            directory of the documentation PDFs (pdf in the shared directory: owner sdsys, group sdusers, mode 755, so no SD user can add a document;
#            the PDFs themselves are put there by docs.install, they are generated and not part of the source, and are files a person copies to read).
#            None of this stops the install: a failure prints a WARNING and says what to run.  test-install-docs.sh runs this block.
# 9 Nov 26 dm   S.187 (owner, 9 Nov 2026, told the pdf verb only works at the machine's own display: "remove"): the pdf verb, set.viewer and the reader
#            questions are gone.  The list of readers it could start (viewers in the system directory) is removed on an upgrade: nothing reads it now.
# SHARED-CONTENT-BEGIN
if sudo test -f "$shared_reg" && sudo test -d "$shared_dir"; then
    sudo mkdir -p "${shared_dir}/pdf"
    sudo chown sdsys:sdusers "${shared_dir}/pdf"
    sudo chmod 755 "${shared_dir}/pdf"
    echo
    echo "Loading the context help into the shared account."
    sudo bin/sd -internal load.help < /dev/null || true
    if sudo test -e "${shared_dir}/context.help"; then
        echo "Context help is loaded (the file context.help in the shared account)."
    else
        printf "%b\n" "$RED"
        echo "WARNING: the file context.help was not made in the shared account, so the [?] buttons have no text."
        echo "  Signed in as sdsys, run:  load.help"
        printf "%b\n" "$NC"
    fi
else
    echo "The shared account is not there, so its help text and documentation directory were not set up."
fi
sudo rm -f "${sdsysdir}/viewers"
# SHARED-CONTENT-END

# 19 Nov 26 dm - THE EXAMPLE PROGRAMS ARE NOT PUT INTO ANY ACCOUNT HERE (owner, 19 Nov 2026: "wouldnt it be easier to just have the user load the
#            examples rather than do it for every account.  most accounts will not need the examples"; of bp.edit, "respect the gate").  They are
#            installed under /usr/local/sdsys/examples with the system, and a person types load.examples in their own account (or uses the home
#            screen's Example programs tile) when the account has bp.edit; the administrator may name accounts.  An upgrade leaves the examples.bp
#            an account already has as it is.  test-examples-units.py holds that there is no such block.

# 24 Oct 26 dm  THE CHANGES DOCUMENT TRAVELS WITH THE INSTALLER AND IS COPIED INTO THE SHARED ACCOUNT (owner, 24 Oct 2026: "included with the installer as an
#            additional document and upon installation also copied into the 'shared' directory").  A release package holds, beside this script, the
#            document in three forms named sd-core-for-linux-<version>-changes.pdf / .html / .md (lower case, the names docs.install takes).  Each
#            regular file of that name is put in the shared account's pdf directory, owner sdsys, group sdusers, mode 644: no SD user can add or change
#            one, every account can read it.  A file that is a link, or whose name is not plain lower case, is left.
#            Nothing is needed for the install to go on: no files (a clone from GitHub has none), no shared account, a failed copy each print a note.
#            test-install-changesdoc.sh runs this block.
# CHANGES-DOC-BEGIN
changes_copied=0
changes_seen=0
if [ -n "$installer_dir" ] && sudo test -f "$shared_reg" && sudo test -d "${shared_dir}/pdf"; then
    for changes_f in "$installer_dir"/sd-core-for-linux-*-changes.pdf "$installer_dir"/sd-core-for-linux-*-changes.html "$installer_dir"/sd-core-for-linux-*-changes.md; do
        [ -f "$changes_f" ] && [ ! -L "$changes_f" ] || continue
        changes_b=$(basename "$changes_f")
        # docs.install takes only a name of a-z 0-9 dot dash underscore, not starting with a dot, up to 80 characters
        if ! [[ "$changes_b" =~ ^[a-z0-9][a-z0-9._-]{0,79}$ ]]; then
            echo "Note: ${changes_b} was not copied: the name must be lower case letters, digits and . _ - (rename it and run:  docs.install <directory>)."
            continue
        fi
        changes_seen=$((changes_seen+1))
        if sudo install -o sdsys -g sdusers -m 644 "$changes_f" "${shared_dir}/pdf/${changes_b}"; then
            changes_copied=$((changes_copied+1))
        else
            printf "%b\n" "$RED"
            echo "WARNING: ${changes_b} was not copied into the shared account's pdf directory."
            printf "%b\n" "$NC"
        fi
    done
    if [ "$changes_copied" -gt 0 ]; then
        echo "Copied the changes document (${changes_copied} files) into the shared account:  ${shared_dir}/pdf"
    elif [ "$changes_seen" -gt 0 ]; then
        echo "The changes document could not be copied into the shared account (see the warnings above)."
    else
        echo "No changes document beside the installer, so none was copied into the shared account."
    fi
else
    echo "No changes document was copied (not run from a release package, or no shared account)."
fi
# CHANGES-DOC-END
#
# 03 Nov 26 dm - S.143 (owner, 3 Nov 2026: "Yes, installer copies them"): THE DOCUMENTATION PDFS TRAVEL WITH THE INSTALLER TOO.  A release package holds,
#            beside this script, a folder pdf/ with the per-chapter PDFs of the User, Administrator and Getting Started documents (the names the help
#            pages' Documentation buttons open) and, since 19 Nov 26, the TUIGuide's (tuiguide-NN-...).  They are put in the shared account by SD's own docs.install, which judges every file (a lower case
#            plain name, contents beginning %PDF-, a regular file) and writes the audit line; run as root, it leaves the copies root's, so they are
#            given to sdsys:sdusers like the rest of the folder.  The result is judged file by file on the shared folder, not on sd's exit code.
#            Nothing here stops the install: no folder (a clone from GitHub has none), no shared account or a refusal each print a note or a
#            WARNING that says what to run.  test-install-manuals.sh runs this block.
# MANUALS-PDF-BEGIN
manuals_n=0
manuals_ok=0
if [ -n "$installer_dir" ] && [ -d "$installer_dir/pdf" ] && [ ! -L "$installer_dir/pdf" ]; then
    for manuals_f in "$installer_dir"/pdf/*.pdf; do
        if [ -f "$manuals_f" ] && [ ! -L "$manuals_f" ]; then manuals_n=$((manuals_n+1)); fi
    done
fi
if [ "$manuals_n" -eq 0 ]; then
    echo "No documentation PDFs beside the installer (the pdf folder of a release package), so none were installed."
    echo "  Signed in as sdsys:  docs.install <directory of PDFs>"
elif sudo test -f "$shared_reg" && sudo test -d "${shared_dir}/pdf"; then
    sudo bin/sd -internal docs.install "$installer_dir/pdf" < /dev/null || true
    sudo find "${shared_dir}/pdf" -maxdepth 1 -type f -name '*.pdf' -user root -exec chown sdsys:sdusers {} + || true
    for manuals_f in "$installer_dir"/pdf/*.pdf; do
        [ -f "$manuals_f" ] && [ ! -L "$manuals_f" ] || continue
        if sudo cmp -s "$manuals_f" "${shared_dir}/pdf/$(basename "$manuals_f")"; then
            manuals_ok=$((manuals_ok+1))
        fi
    done
    if [ "$manuals_ok" -eq "$manuals_n" ]; then
        echo "Installed the documentation PDFs (${manuals_ok}) into the shared account:  ${shared_dir}/pdf"
    else
        printf "%b\n" "$RED"
        echo "WARNING: ${manuals_ok} of ${manuals_n} documentation PDFs were installed (docs.install says why above)."
        echo "  Signed in as sdsys:  docs.install ${installer_dir}/pdf"
        printf "%b\n" "$NC"
    fi
else
    echo "The documentation PDFs were not installed: there is no shared account or no pdf directory in it."
fi
# MANUALS-PDF-END
#
# 03 Nov 26 dm - the answer to the START-ASK question, applied with SD's own verb and judged on the file it writes, not on sd's exit code.
# START-SET-BEGIN
if [ "$start_choice" = terminal ]; then
    sudo bin/sd -internal set.start.default terminal < /dev/null > /dev/null 2>&1 || true
    if sudo grep -qsx 'terminal' "$sdsysdir/start.default"; then
        echo "New sessions start at the command prompt (set.start.default terminal)."
    else
        printf "%b\n" "$RED"
        echo "WARNING: the start setting was not written.  Signed in as sdsys, run:  set.start.default terminal"
        printf "%b\n" "$NC"
    fi
else
    echo "New sessions start at the home screen."
fi
sudo rm -f /home/sd/start.default.saved
# START-SET-END

# 11 Sep 26  AN UPGRADE BRINGS EVERY ACCOUNT'S VOC FORWARD (PORT_ADOPTION 16,
#            port PRE_RELEASE_FIXES 70).  Replacing NEWVOC and VOC_TEMPLATE on
#            disk does not touch a live account's VOC, so verbs added since an
#            account was created are simply not typeable in it - the port found
#            this when four verbs it had just added were missing from every
#            upgraded account.
#
#            ALL is the unattended form: it does the walk without asking the
#            "update all accounts?" question, which is the point of running it
#            from a script.  It must run from SDSYS as an administrator; the
#            IS_INSTALL build's entry block grants the administrator bootstrap
#            to this root session (18 Sep, S.26).
#
#            ***IT MAY STILL ASK ABOUT A RECORD TYPE CHANGE***, one account at a
#            time, when NEWVOC's type for an id differs from the account's.
#            Stdin is deliberately left attached so a person can answer; the
#            alternative is a script that cannot be answered and hangs.
if [ "$accounts_kept" = yes ]; then
    echo
    echo "Bringing every registered account's VOC up to this release."
    echo "(If it asks about a record type change, answer for each account.)"
    sudo bin/sd UPDATE.ACCOUNTS ALL
    # 27 Oct 26 dm - S.87: the walk runs as root, and the copies it saved of the VOC records it removed (voc_removed.saved) are root's; the sdsys user, who runs
    # RESTORE.VOC and the next update, owns them.
    sudo chown -R sdsys:sdusers "$sdsysdir/voc_removed.saved"

# 07 Oct 26 dm - PAL-1 D2 (the Windows port's RELEASE_1.1 5 D2, its RefreshNocase).
#            THE KEPT ACCOUNTS' FILES ARE MADE CASE INSENSITIVE.  The kernel now
#            makes every NEW file so, but an upgrade keeps the old ones, built
#            case sensitive, and so keeps their twins' risk.  upgrade_nocase
#            reads every file first and rebuilds only those proven to hold no
#            two ids that differ only by case; a file that holds a pair is left
#            exactly as it was and named.  It also makes each account's private
#            catalogue names lower case (cat/ZZSUB -> cat/zzsub), which stage 3a
#            needs on ext4 and the port does not.
#
#            IT RUNS HERE AND ONLY HERE: it acts as each account's owner
#            (euid_set), which a root session may do and nobody else, and the
#            production CPROC compiled below refuses root.  It runs AFTER the VOC
#            update, as the port does, so the register it walks is the finished
#            one.  A WARNING about a pair of ids is NOT a failure and is not
#            fatal; a run that did not reach COMPLETE is reported and the
#            install goes on, because an unconverted file keeps working as it did.
#            The report is kept in /var/tmp/sdcore-install-nocase.log.
    echo
    echo "Making every kept account's files case insensitive."
    nc_rc=0
    nc_out=$(sudo "$sdsysdir/bin/sd" -internal RUN gpl.bp upgrade_nocase 2>&1) || nc_rc=$?
    printf '%s\n' "$nc_out"
    printf '%s\n' "$nc_out" | sudo tee /var/tmp/sdcore-install-nocase.log >/dev/null
    echo "sd exit code: $nc_rc" | sudo tee -a /var/tmp/sdcore-install-nocase.log >/dev/null
    nc_plain=$(printf '%s\n' "$nc_out" | sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r//g')
    if [ "$nc_rc" -ne 0 ] || ! printf '%s\n' "$nc_plain" | grep -qx '[[:space:]]*COMPLETE[[:space:]]*'; then
        printf "%b\n" "$RED"
        echo "WARNING: the case-insensitive conversion of the kept accounts did not finish."
        echo "  Nothing was lost: a file that was not converted works as it did."
        echo "  Its output is in /var/tmp/sdcore-install-nocase.log."
        echo "  Run this installer again to retry; it can only run during an install."
        printf "%b\n" "$NC"
    fi

# 13 Oct 26 dm - S.63 (owner, 13 Oct 2026).  THE OS-ACCESS GATES RETURN OFF BY DEFAULT, AND THE KEPT
#            ACCOUNTS KEEP WHAT THEY HAVE.  Since the teardown every account has been able to use SH, "!",
#            micro, OS.EXECUTE and Python; with the gates back a blank in the register reads as
#            denied, so without this step every kept account would lose all of it at once.  upgrade_gates
#            switches SH and OS.EXECUTE on for each USER account in the register, ONCE (it leaves
#            sdsys/$gates.done, so a later install does not undo an administrator's SH-OFF), and leaves
#            ssh and the API alone.  Accounts made afterwards start off.  Same rules as the walk above:
#            it must run here, as the root session of the install; a run that did not print COMPLETE is
#            reported and the install goes on, because it is repeated by running this installer again.
    echo
    echo "Keeping the shell and OS.EXECUTE access that the existing accounts have."
    og_rc=0
    og_out=$(sudo "$sdsysdir/bin/sd" -internal RUN gpl.bp upgrade_gates 2>&1) || og_rc=$?
    printf '%s\n' "$og_out"
    og_plain=$(printf '%s\n' "$og_out" | sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r//g')
    if [ "$og_rc" -ne 0 ] || ! printf '%s\n' "$og_plain" | grep -qx '[[:space:]]*COMPLETE[[:space:]]*'; then
        printf "%b\n" "$RED"
        echo "WARNING: the existing accounts' shell and OS.EXECUTE access was not all set."
        echo "  Until it is, an account without it cannot use sh, micro or OS.EXECUTE."
        echo "  Run this installer again to retry, or give an account the access with"
        echo "      modify.account <account> sh-on"
        echo "      modify.account <account> os-on"
        printf "%b\n" "$NC"
    fi

# 17 Oct 26 dm - S.64 (owner, 17 Oct 2026).  THE EDIT GATES ARRIVE OFF BY DEFAULT, AND THE KEPT ACCOUNTS KEEP WHAT THEY HAVE, as the
#            two above did.  upgrade_editgates switches voc.edit, bp.edit and dict.edit on for each USER account in the register whose
#            field is blank, ONCE (it leaves sdsys/$editgates.done), so that no kept account suddenly cannot edit its programs, compile,
#            catalogue or change a dictionary.  Accounts made afterwards start off.  Same rules as the walks above: it must run here, as
#            the root session of the install; a run that did not print COMPLETE is reported and the install goes on, because it is
#            repeated by running this installer again.
    echo
    echo "Keeping the right to change the VOC, programs and dictionaries that the existing accounts have."
    oe_rc=0
    oe_out=$(sudo "$sdsysdir/bin/sd" -internal RUN gpl.bp upgrade_editgates 2>&1) || oe_rc=$?
    printf '%s\n' "$oe_out"
    oe_plain=$(printf '%s\n' "$oe_out" | sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g' -e 's/\r//g')
    if [ "$oe_rc" -ne 0 ] || ! printf '%s\n' "$oe_plain" | grep -qx '[[:space:]]*COMPLETE[[:space:]]*'; then
        printf "%b\n" "$RED"
        echo "WARNING: the existing accounts' right to change the VOC, programs and dictionaries was not all set."
        echo "  Until it is, an account without it cannot edit them, compile or catalog."
        echo "  Run this installer again to retry, or give an account the right with"
        echo "      modify.account <account> voc-on"
        echo "      modify.account <account> bp-on"
        echo "      modify.account <account> dict-on"
        printf "%b\n" "$NC"
    fi

# 19 Oct 26 dm - the record files of the kept GROUP accounts go back into their own group (see repair_group_account_files above).
#            It needs only sudo and the helper installed earlier in this run, not the sd session, so it comes last in this block.
    echo
    echo "Checking the record files of the kept group accounts."
    repair_group_account_files "$ACCT_PATH"
fi

# 1 Nov 26 dm - S.103 (the owner's ruling, reversing the F6 ruling of 26 Oct): THE sdsys USER IS IN THE GROUP OF EVERY USER ACCOUNT AS DELIVERED.  sdsys_groups_default (above)
#            puts it in the group of the accounts that are already there, once, and records that in the marker /home/sd/$sdsys.access; a new account gets it from create.account.
#            It says what it did, and warns without stopping the install.  (Until 2 Nov 26 it ran before the master files were filled; S.96 M6 retired them.)
echo
echo "Putting the sdsys user in the groups of the user accounts."
sdsys_groups_default "$ACCT_PATH/\$sdsys.access"
# 1 Nov 26: the last gate of a y to GATES-ASK, sdsys-on, is a repair now that the default is on; it is still given here, after the default, so that it reads the group back.
#   open_gates is y only for an account made in this run.
if [ "${open_gates:-n}" = y ] && [ -d "/home/sd/user_accounts/${tuser_lc}" ]; then
    open_installer_sdsys "$tuser" "$tuser_lc"
fi

# 2 Nov 26 dm - S.96 M6 (owner, 2 Nov 2026: "retire").  THE MASTER-FILE COPIES OF S.67 ARE RETIRED: tool.entries edits every account's own records in place, and nothing
#            makes or fills voc_master, dict_master, master_state or $master.journal any more.  An upgrade (deletesdcore.sh, then this installer) already starts from an
#            empty SDSYS directory, so the files are normally gone; this block removes whatever of them is still there under the exact names, never following a link
#            (rm -rf of a link removes the link), and says so.  Nothing else is touched.  test-install-retiredmasters.sh holds it to that.
# RETIREDMASTERS-BEGIN
retired_masters_dir="$sdsysdir"
retired_masters_gone=0
for retired_masters_name in voc_master voc_master.dic dict_master dict_master.dic master_state master_state.dic '$master.journal'; do
    if sudo test -e "$retired_masters_dir/$retired_masters_name" || sudo test -L "$retired_masters_dir/$retired_masters_name"; then
        if sudo rm -rf -- "$retired_masters_dir/$retired_masters_name"; then
            retired_masters_gone=$((retired_masters_gone + 1))
        else
            echo "WARNING: could not remove $retired_masters_dir/$retired_masters_name (the retired master files); remove it by hand."
        fi
    fi
done
if [ "$retired_masters_gone" -gt 0 ]; then
    echo "Removed $retired_masters_gone file(s) of the retired master-file copies from $retired_masters_dir."
fi
# RETIREDMASTERS-END

# 18 Sep 26 dm - TEARDOWN (S.26).  THE REGISTER BELONGS TO THE ADMINISTRATOR.
#            Records are sdsys:sdusers 644: a local sdsys session writes them
#            without root (CREATE.ACCOUNT, MODIFY.ACCOUNT, DELETE.ACCOUNT all
#            run as sdsys now), everyone else only reads.  A keep-accounts
#            install carries records written by root sessions under the old
#            model, so the chown runs every install and repairs those too.
sudo chown -R sdsys:sdusers "$sdsysdir/accounts"
sudo chmod 755 "$sdsysdir/accounts"
sudo find "$sdsysdir/accounts" -maxdepth 1 -type f -exec chmod 644 {} +
echo "account register: $(sudo stat -c '%U:%G %a' "$sdsysdir/accounts")"

# 18 Sep 26 dm - TEARDOWN (S.26).  CPROC IS RECOMPILED WITHOUT IS_INSTALL HERE,
#            LAST: the seeding above ran on the install build (no root
#            refusal, administrator bootstrap), and from this point the
#            production CPROC refuses a root session outright - the one way
#            into administration is a real LOGIN as sdsys (night ruling, 18
#            Sep: sudo and su from another user are refused with it, 10195).
# 24 Oct 26 dm  W.11 F2 (security-model evaluation).  THE GLOBAL CATALOGUE IS TRUSTED BY WHERE IT LIVES, so no file in it may be writable by
#            anyone but SDSYS.  The "chmod -R 755" sweep of gcat runs long before this compile, and the compile writes gcat/$cproc afresh: a
#            fresh install left it 0664 group sdusers, and every SD user is in that group.  fix_gcat_modes runs straight after the compile (the
#            very next sd run loads it, and the kernel now refuses a global object that others or the group sdusers can write) and again after
#            the last start and stop of SD.  test-gcatmode-units.py runs the function and reads the order.
# GCAT-MODE-BEGIN
fix_gcat_modes() {
    sudo find "$sdsysdir/gcat" -type f -perm /022 -exec chmod go-w {} +
    sudo chown -R sdsys:sdusers "$sdsysdir/gcat"
}
# GCAT-MODE-END
# 16 Nov 26 dm - S.240: THE COMPILED PROGRAMS ARE SDSYS'S, LIKE THE REST OF THE TREE.  Bootstrap pass 2 (sd -internal SECOND.COMPILE) and the
#            final CPROC recompile run as root after the chown/chmod sweep, so every object in gpl.bp.out was root:root 0664 (sd's umask
#            002).  No SD user could write them (the group was root), so it was never an exposure, but it was not what the sweep leaves
#            everywhere else.  Run once, after the last compile.  Measured on Debian 13 before it went in: sessions as sdsys and as a user, and
#            the S.256 API witness, all unchanged with the objects sdsys:sdusers 0644.
# GPLBPOUT-MODE-BEGIN
fix_gplbpout_modes() {
    sudo chown -R sdsys:sdusers "$sdsysdir/gpl.bp.out"
    sudo find "$sdsysdir/gpl.bp.out" -type f -exec chmod 644 {} +
    sudo find "$sdsysdir/gpl.bp.out" -type d -exec chmod 755 {} +
}
# GPLBPOUT-MODE-END
# 10 Nov 26 dm - S.198 (owner: "the gpl.bp and c source should never be installed just distributed with the installer"; "it applies to linux, as long is
#            the source is available in the install zip package").  After this compile root can no longer run SD, so the VOC records that name the source
#            go in the SAME session: the cproc in that session's memory is the installing one.  The records leave voc_template too, or the SDSYS account's
#            VOC update at a login would bring them back.  An upgrade copies the source in for its build, so this also clears what an older install left.
# SOURCE-GONE-BEGIN
echo "Compiling CPROC without IS_INSTALL defined."
sudo bash -c 'echo "*comment out * $define IS_INSTALL" > "$1"' define-install "$sdsysdir/gpl.bp/define_install.h"
final_rc=0
final_out=$(printf '\nTERM 200,9999\nBASIC gpl.bp cproc\nDELETE VOC gpl.bp first.compile second.compile\nOFF\n' | sudo bin/sd -internal 2>&1) || final_rc=$?
printf '%s\n' "$final_out"
if [ "$final_rc" -ne 0 ] || ! printf '%s\n' "$final_out" | grep -qF 'Compiled 1 program(s) with no errors' \
   || ! printf '%s\n' "$final_out" | grep -qF '3 record(s) deleted'; then
    printf "%b\n" "$RED"
    echo "CPROC recompile failed. Install terminated!"
    printf "%b\n" "$NC"
    exit 1
fi
for source_item in gpl.bp gplsrc gplobj gplbld gpl.src Makefile voc_template/gpl.bp voc_template/first.compile voc_template/second.compile; do
    sudo rm -rf -- "$sdsysdir/$source_item"
    if sudo test -e "$sdsysdir/$source_item"; then
        printf "%b\n" "$RED"
        echo "$sdsysdir/$source_item could not be removed. Install terminated!"
        printf "%b\n" "$NC"
        exit 1
    fi
done
# SOURCE-GONE-END
fix_gcat_modes
fix_gplbpout_modes
#
echo
echo Stopping sd
# Modified by Composer AI - 2026/06/10.
# Use sd_install_stop/start so already-stopped/started does not abort install.
# sudo "$sdsysdir/bin/sd" -stop
sd_install_stop
# --------------------
sleep 1
#
echo
echo Enabling services
# 29 Nov 26  S.315: "no API" leaves sdclient.socket as remote.api off (sd-elevate remote-api off) leaves it: stopped and disabled.  A firewall rule for the
#            API port is never added on that path, and an earlier one went with the uninstall.  test-install-sshchoice.sh runs this block.
# ENABLE-SERVICES-BEGIN
sudo systemctl start sd.service
sudo systemctl enable sd.service
if [ "$api_choice" = none ]; then
    sudo systemctl disable --now sdclient.socket 2>/dev/null || true
else
    sudo systemctl start sdclient.socket
    sudo systemctl enable sdclient.socket
fi
# ENABLE-SERVICES-END
# 23 Oct 26 dm - S.69 step 2: the AI helper's socket.  A listening socket costs nothing (a process is started only for a connection, and only sdusers can connect), and the
#   administrator's settings page needs it; restart, not start, so that an upgrade's changed unit is the one that listens.
if [ -f /usr/lib/systemd/system/sd-ai.socket ]; then
    sudo systemctl enable sd-ai.socket || true
    sudo systemctl restart sd-ai.socket || true
fi
#
sleep 1
sd_install_stop
sleep 1
sd_install_start || true
sleep 1
sd_install_stop
fix_gcat_modes
#
echo
echo Compiling terminfo database
sudo "${inst_folder}/sd64/bin/sdtic" -v "${inst_folder}/sd64/terminfo.src"
echo Terminfo compilation complete
sudo cp "${inst_folder}/sd64/terminfo.src" "$sdsysdir"
echo
# 07 Nov 26 dm - S.158: ROOT LEAVES sdusers ONCE THE INSTALL NO LONGER NEEDS IT (owner, 7 Nov 2026: "Yes, remove at the end").  Root joins sdusers far above
#            (usermod -a -G sdusers root) because every "sudo bin/sd ..." step runs a session that $LOGIN refuses (5009) unless @logname, root, is a member.  Those
#            steps end with the final CPROC compile: the shipped CPROC refuses a root session (10190) before $LOGIN asks about the group, and every SD command the
#            installer runs after it runs as sdsys.  sd -start and sd -stop open no session, and the API server's group tests are on the client's name.  So root's
#            membership is used by nothing after this point; it is taken out so that a finished install leaves root in no SD route (S.157 found the ssh rules
#            catching it).  A failure is a warning: SD works either way.  An upgrade puts root back for its own steps and takes it out here again.
#            test-install-rootgroup.sh runs this block.
# ROOT-SDUSERS-BEGIN
if getent group sdusers | awk -F: '{print $4}' | tr ',' '\n' | grep -qx root; then
    if sudo gpasswd -d root sdusers > /dev/null; then
        echo "root is no longer in sdusers (it was needed only while installing)."
    else
        printf "%b\n" "$YELLOW"
        echo "WARNING: root could not be taken out of sdusers.  It does no harm; to do it by hand:  sudo gpasswd -d root sdusers"
        printf "%b\n" "$NC"
    fi
fi
# ROOT-SDUSERS-END

# 26 Oct 26 dm - W.11 F11 (security-model evaluation).  THE FILES ROOT RUNS ARE ROOT'S, NOT THE sdsys USER'S.  sd.service runs bin/sd (-start and -stop) as root,
#            sd-lnxd.service runs bin/sdlnxd as root, sdclient@.service runs bin/sd -n -q with no User=, sd-elevate's akpath-set runs bin/sdidx as root, and every session
#            (the root first stage of an API connection too) reads bin/pcode.  The "chown -R sdsys:sdusers" far above made all of them the sdsys user's, so whoever held
#            that login could replace one and have root run it at the next start - the reason sd-elevate itself lives outside this tree.  Here the whole of bin becomes
#            root:root with no group or other write, and bin itself is made IMMUTABLE (chattr +i): the sdsys user owns $sdsysdir, and the owner of a directory may rename any
#            entry in it whoever owns the entry, so without the attribute it could move bin away and make a bin of its own.  WHERE IT IS: after the last thing that writes
#            under bin (SECOND.COMPILE rewrites bin/pcode and makes bin/pcode.old as a root session, mode 664, and an immutable directory takes no new entry) and before
#            the passwords, which a person can abandon.  Nothing is written under bin after it; deletesdcore.sh lifts the attribute first.  A bin that holds anything but
#            plain files (a link, say) is NOT sealed and the block says so; a file system that will not keep the attribute is said so, and the files are still root's.
#            Since 3 Nov 26 the ROOTBIN-EARLY block (right after that chown) has made bin root's already; the chown and chmod here stay, for what the bootstrap
#            wrote since (pcode.old, 664) and as a check that costs nothing.
#            test-install-rootbin.sh runs this block; test-rootbin-units.py holds rootbin_files to what the units, the helper and the kernel really run.
# ROOTBIN-BEGIN
rootbin="$sdsysdir/bin"
rootbin_files=(sd sdlnxd sdidx pcode)
rootbin_imm=no
rootbin_sealed=0
rootbin_bad=""
rootbin_miss=""
if [ -L "$rootbin" ] || [ ! -d "$rootbin" ]; then
    rootbin_odd="$rootbin is not a plain directory"
else
    rootbin_odd=$(sudo find "$rootbin" -mindepth 1 \! -type f 2>/dev/null | head -5 || true)
fi
if [ -n "$rootbin_odd" ]; then
    printf "%b\n" "$RED"
    echo "WARNING: the root-run files were NOT sealed.  This was found, and everything was left exactly as it is:"
    printf '  %s\n' "$rootbin_odd"
    echo "  Look at it, take out what does not belong there, then run:"
    echo "      sudo chown -R root:root $rootbin; sudo chmod -R go-w $rootbin; sudo chattr +i $rootbin"
    printf "%b\n" "$NC"
else
    sudo chattr -i "$rootbin" 2>/dev/null || true
    sudo chown -R root:root "$rootbin"
    sudo chmod -R go-w "$rootbin"
    if sudo chattr +i "$rootbin" 2>/dev/null; then
        rootbin_flags=$(sudo lsattr -d "$rootbin" 2>/dev/null | cut -d' ' -f1 || true)
        case "$rootbin_flags" in *i*) rootbin_imm=yes ;; esac
    fi
    for f in "${rootbin_files[@]}"; do
        [ -f "$rootbin/$f" ] || rootbin_miss="${rootbin_miss} ${f}"
    done
    rootbin_bad=$(sudo stat -c '%U:%G %A %n' "$rootbin" "$rootbin"/* 2>/dev/null | awk '$1 != "root:root" || substr($2, 6, 1) == "w" || substr($2, 9, 1) == "w"' | head -5 || true)
    echo "root-run files: bin $(sudo stat -c '%U:%G %a' "$rootbin" 2>/dev/null || echo missing)"
    for f in "${rootbin_files[@]}"; do
        echo "  bin/${f} $(sudo stat -c '%U:%G %a' "$rootbin/$f" 2>/dev/null || echo missing)"
    done
    if [ -z "$rootbin_bad" ] && [ -z "$rootbin_miss" ] && [ "$rootbin_imm" = yes ]; then
        echo "Root-run files are root's: $rootbin and every file in it belong to root, nothing there is writable by sdsys or the group sdusers, and the directory is immutable."
        rootbin_sealed=1
    else
        printf "%b\n" "$RED"
        echo "WARNING: the root-run files were NOT all sealed."
        if [ -n "$rootbin_miss" ]; then
            echo "  Missing from $rootbin:$rootbin_miss"
        fi
        if [ -n "$rootbin_bad" ]; then
            echo "  Not root's, or still writable by the group or others:"
            printf '  %s\n' "$rootbin_bad"
        fi
        if [ "$rootbin_imm" != yes ]; then
            echo "  $rootbin could not be made immutable (chattr +i); this file system may not keep the attribute.  Without it the sdsys user, who owns"
            echo "  $sdsysdir, can rename bin away and put a bin of its own in its place, and root would then run what is in that one."
        fi
        printf "%b\n" "$NC"
    fi
fi
# ROOTBIN-END
echo

# 09 Sep 26  The download is always removed.  There is no longer a saved-copy
#            branch, and no local-repository case to exempt.
# 09 Sep 26  ***sudo, AND THIS IS THE BUG THAT MADE THE FIRST GITHUB INSTALL
#            "FAIL" AFTER IT HAD ACTUALLY SUCCEEDED.***  installsdcore.sh:359 runs
#            "sudo make -B", so gplobj/ and terminfo/ inside the download are
#            owned by root.  A plain "rm -fr" as the calling user cannot unlink
#            files inside a root-owned directory: it deletes everything else,
#            prints "Permission denied", and RETURNS 1 - which under
#            "set -euo pipefail" at line 28 aborts the script.  SD was already
#            installed and working by then; the run just ended on an error with
#            no message, leaving a stripped .sdb64tmp holding only those two
#            directories.  It was invisible before only because the <L>ocal
#            option left no download for this block to find.
if [ -d "${dflt_git_folder}" ]; then
    echo "Remove ${dflt_git_folder}"
    sudo rm -fr "${dflt_git_folder}"
fi
cd "$cwd"
#
# 10 Sep 26  PRE_RELEASE 13 - hold the SD boundary at the edge of the machine.
#            Without this an SD account just ssh's in and gets a shell, never
#            entering SD.  The helper appends a fenced block to sshd_config,
#            validates it with sshd -t before the live file changes, and reloads
#            sshd.  18 Sep 26, the teardown (S.28): every sdusers member is
#            forced into sd over ssh, and the sdsys OS account is denied network
#            login outright - SDSYS is entered only from a local session.
#
#            NON-FATAL ON PURPOSE.  By here SD is installed and working; a
#            refusal (the administrator has customised sshd_config) or a failure
#            must WARN, not discard the install.  The boundary can then be
#            applied by hand, which the message says how to do.  The absolute
#            installed path is used so this does not depend on the clone, which
#            was just deleted.
#
# 29 Nov 26  S.315: WITH NO SSH SERVER THERE IS NO sshd_config, and --install refuses ("install and start it first"), which read as the warning below.
#            Nothing is written for sshd then; the closing summary says how to add a server and the boundary later.  test-install-sshchoice.sh.
echo
# SSH-BOUNDARY-BEGIN
if [ "$sshd_present" = y ]; then echo "Applying the ssh boundary (PRE_RELEASE 13)."; fi
if [ "$sshd_present" != y ]; then
    ssh_boundary_ok=0
    echo "No ssh server is installed, so there is no ssh boundary to apply."
elif sudo /usr/local/sbin/ssh-forcecommand --install; then
    ssh_boundary_ok=1
else
    ssh_boundary_ok=0
    printf "%b\n" "$YELLOW"
    echo "WARNING: the ssh boundary was NOT applied (see the message above)."
    echo "SD is installed and working, but until this is in place an SD"
    echo "account can reach a shell over ssh without entering SD.  To apply it"
    echo "by hand once any conflicting sshd_config setting is resolved, run:"
    echo
    echo "      sudo /usr/local/sbin/ssh-forcecommand --install"
    printf "%b\n" "$NC"
fi
# SSH-BOUNDARY-END
# 29 Nov 26  S.315: with no ssh server the block below still runs and is harmless: --clean-legacy finds no sshd_config (the sdsys arm reads "absent", never
#            "legacy") and no /etc/pam.d/sshd, and takes out only fences an older install left in the console services' PAM files, which exist either way.
# 02 Nov 26  S.106: WHAT AN OLDER DEV INSTALL LEFT OF THE AUTHENTICATOR CODE (S.95, S.101) goes.  The helper takes the PAM lines out of sshd's file and the console services'
#            files first (it refuses while sshd's sdsys arm is still the code's: --install above has written it closed unless it failed), and only when the lines are known to be
#            out are the module, the secret and recovery codes, the public status file and the login markers removed: a PAM line naming a missing module would fail a login.
#            A fresh machine has none of this and nothing here changes it.  test-install-legacyclean.sh runs this block.
# LEGACY-CLEAN-BEGIN
if sudo /usr/local/sbin/ssh-forcecommand --clean-legacy; then
    sudo rm -rf /etc/sdcore/totp
    sudo rm -f /etc/sdcore/totp.public /usr/local/lib/sd/pam_sdtotp.so
    sudo rm -rf /run/sdcore/marks
    sudo rmdir /usr/local/lib/sd /run/sdcore 2>/dev/null || true
else
    printf "%b\n" "$YELLOW"
    echo "WARNING: the authenticator code lines an earlier install put in the PAM files could not be taken out (see the message above),"
    echo "so its module is left where it is.  Run  sudo /usr/local/sbin/ssh-forcecommand --clean-legacy  once the cause is resolved."
    printf "%b\n" "$NC"
fi
# LEGACY-CLEAN-END
#
# Remote-access prompts (owner, 10 Sep 2026, approach B) - enable ssh if asked.
# The SD boundary above is applied to sshd_config regardless; this only turns
# the ssh SERVICE on (at boot) and opens port 22, when the operator asked for it.
# 29 Nov 26  S.315: by the menu's three answers.  "local ssh access only" is today's "no" on a machine with a server: sshd as its package or the box left
#            it (a server this install added is started and enabled at boot by its own package), no rule for 22.  "no ssh server" touches nothing.
# 30 Nov 26  S.315 (owner's decision, 30 Nov 2026; comment corrected 3 Dec 26 - Linux BINDS sshd, it does not rely on a firewall rule): a server THIS
#            install added (sshd_had=n) is made to listen on 127.0.0.1 and ::1 only, by ssh-forcecommand --local-only (SD's own sshd_config.d drop-in,
#            checked with sshd -T, the listener restarted, what listens read back), so "local only" no longer depends on a firewall being on.  A server
#            that was already there is never reconfigured ("SD does not reconfigure an ssh server it did not install").  remote.ssh on takes it out; off puts it back (S.337).
ssh_local_only=n
# SSH-ENABLE-BEGIN
if [ "$sshd_present" != y ]; then
    echo "No ssh server: nothing is enabled and port 22 is not opened."
elif [ "$allow_ssh" = "y" ]; then
    echo "Enabling ssh access from other computers (sshd at boot, port 22)."
    sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd 2>/dev/null || true
    # 03 Dec 26 S.334 (audit D3): a reinstall after an uninstall finds SD's own loopback drop-in still there (the uninstaller keeps it with the server), so
    #           sshd stayed on 127.0.0.1 and ::1 while the summary said ENABLED.  The drop-in is SD's file, so taking it out reconfigures nothing of the
    #           administrator's; --not-local-only reads sshd -T back and fails when sshd would still listen on loopback alone.
    # 03 Dec 26 S.334 (Windows' 453): asked whether or not SD's file is there - with none it changes nothing and only reads sshd -T back, so a
    #           server held on loopback by its own ListenAddress is said NOT ENABLED too, not ENABLED.
    if sudo /usr/local/sbin/ssh-forcecommand --not-local-only; then ssh_unbound=y; else ssh_unbound=failed; fi
    # 03 Dec 26 S.334 (audit D6): a rule that could not be added was swallowed and the summary still said it was added (the API's twin was S.292).
    ssh_fw_added=n
    if [ "$fw_tool" != none ]; then
        if fw_allow 22/tcp; then ssh_fw_added=y; else ssh_fw_failed=y; fi
    fi
elif [ "$keep_access" = y ]; then
    # 14 Nov 26: an upgrade did not ask, so "was not enabled" read as a change; the summary says "kept as it was" too.
    echo "ssh access kept as it was before the upgrade (sshd left as the box had it)."
elif [ "$sshd_had" = y ]; then
    echo "Local ssh access only: the ssh server that was already installed is left as the box had it, and port 22 is not opened."
elif sudo /usr/local/sbin/ssh-forcecommand --local-only; then
    ssh_local_only=y
    echo "Local ssh access only: the ssh server this install added listens on this computer only, and port 22 is not opened."
else
    ssh_local_only=failed
    printf "%b\n" "$YELLOW"
    echo "WARNING: the ssh server this install added could not be made to listen on this computer only (see the message above)."
    echo "Port 22 is not opened; to try again:  sudo /usr/local/sbin/ssh-forcecommand --local-only"
    printf "%b\n" "$NC"
fi
# SSH-ENABLE-END
#
# 15 Sep 26  W.4 PHASE 6: THE INSTALL SETS THE INSTALLING USER'S SD PASSWORD -
#            THE WINDOWS PORT'S FINISHING STEP (finish-install.ps1:375).  An API
#            login is SCRAM against the account's credential in $cred, which only
#            MODIFY.PASSWORD writes, so an install ended with no account able to
#            use the API at all and nothing on screen said so.
#
#            THAT ONE ACCOUNT, NOT SDSYS - the owner's ruling of 15 Sep 2026, and
#            the one departure from the port.  Windows sets SDSYS's as well
#            because an ELEVATED Windows session lands in SDSYS and LOGIN's
#            require.credential asks there (port PRE_RELEASE_FIXES 138,
#            finish-install.ps1:379-407).  NEITHER HALF OF THAT HOLDS HERE: this
#            LOGIN has no require.credential anywhere, and sdsys could not use
#            the API even with a password - after the teardown the API refuses
#            SDSYS unless the connection is from this machine (10174), and SDSYS
#            is entered locally anyway.  An SDSYS password here would unlock
#            nothing.
#
#            THE THREE FAULTS THAT KILLED THE PORT'S FIRST PASSWORD STEP
#            (adopt-account.ps1:46-61).  A change that brings back any one of
#            them fails the same silent way:
#            * A SESSION NEEDS A RUNNING SERVER - sysseg.c:133, "SD has not been
#              started."  SD is stopped a few lines above, so this starts it and
#              stops it again, leaving the machine as this step found it.
#            * IT NEEDS AN ADMINISTRATOR (18 Sep 26, S.26).  $cred is
#              sdsys:sdusers 0700 and MODIFY.PASSWORD refuses before prompting
#              unless the administrator flag is set - so this runs as the
#              sdsys OS user, the one administrator, on a local session:
#              CPROC grants it, exactly as an operator would after install.
#            * THE OUTPUT HAS TO SURVIVE.  It runs in this terminal with the rest
#              of the install, not in a window that closes on the error.
#
#            SKIPPED WHEN A KEEP CYCLE ALREADY HAS A CREDENTIAL ($cred is restored
#            at :786), as the port skips a reinstall.  ***THE PORT'S REASON FOR
#            SKIPPING DOES NOT ARISE HERE***: it would be asked for the OLD
#            password, whereas this is an administrator setting another account -
#            the session is sdsys - and SET_ACC_PASSWORD asks for the current one
#            only for your own.  The reason here is simply that the person
#            already set one and a reinstall must not quietly replace it.
#
#            NON-FATAL EVERY WAY IT CAN GO: declining, a failure, or no terminal
#            leaves the install complete and says how to set one later.  ***AND
#            NO INSTRUMENT CAN WITNESS IT***: "input ... hidden" needs a tty and
#            every automated route in this project pipes stdin (the port's
#            structural note, finish-install.ps1:121-127).  The first install at
#            a keyboard is the witness; the $cred test below is what makes a
#            prompt that never appeared visible instead of silent.
# 18 Sep 26 dm - S.26, THE OWNER'S NIGHT RULING: administration is by LOGGING
# IN as sdsys, so the account needs a password of its own - set here, at a
# hidden prompt, by whoever is installing.  There is no other way in: SD
# refuses a session that arrived by sudo or su from another user (CPROC
# 10195), and sshd denies sdsys the network.  A desktop-sharing view of the
# console (VNC, TeamViewer) is a local login and works.
# 20 Sep 26 dm - SAY WHAT IS COMING, AND WHOSE IT IS (owner, 20 Sep 2026, after
#   an install: "It is not clear what users are being asked for and confusing
#   that it goes sdsys, os, sdsys.  There should be a message stating that the
#   user will be entering 3 passwords ... the prompts should make it very clear
#   which password is being entered").  The order he asked for is the order
#   these already ran in - his own Linux password at the start (sudo), then
#   sdsys's Linux one, then sdsys's SD one; what he did not recognise was the
#   THIRD prompt, his own account's SD password, which he required on 19 Sep.
#   So: a list before the first of them, and every heading and prompt below
#   names the account AND which of its two passwords it is.
echo
echo ---------------------------------------------------------------
echo "PASSWORDS."
echo
# 20 Sep 26 dm - THE COLUMN IS COMPUTED, NOT TYPED (owner, 20 Sep: "don is my
#   name and the account name for another installer might be much longer").
#   The names were padded with literal spaces, so an installing user called
#   something longer than "don" pushed its dash past the other two.  The width
#   is the longest of the three labels, so they line up whatever the name is.
pw_label1="$tuser_lc's SD password"
pw_label2="sdsys's LINUX password"
pw_label3="sdsys's SD password"
pw_w=${#pw_label1}
[ ${#pw_label2} -gt "$pw_w" ] && pw_w=${#pw_label2}
[ ${#pw_label3} -gt "$pw_w" ] && pw_w=${#pw_label3}
printf "  1. %-${pw_w}s - remote access using the API\n"  "$pw_label1"
echo
printf "  2. %-${pw_w}s - local console administration\n" "$pw_label2"
echo
printf "  3. %-${pw_w}s - local API administration\n"     "$pw_label3"
echo
echo "All passwords must contain at least 8 characters, with a lower-case"
echo "letter, an upper-case letter, a digit and a symbol."
echo
echo "A password that already exists is not asked for again."
echo
echo ---------------------------------------------------------------
# 20 Sep 26 dm - THE INSTALLING USER'S OWN PASSWORD COMES FIRST (owner, 20 Sep
#   2026: the three ran "sdsys, installer, sdsys", and he asked for the
#   installer's own first, then sdsys's two).  This block was below the sdsys
#   Linux one; moving it up is safe because it needs no password of sdsys's -
#   it reaches MODIFY.PASSWORD through the root loginuid bridge, not a login.
# 18 Sep 26 dm - (REVERSED 19 Sep, below.)  The step was removed on the
#            owner's ruling that a Linux login already reaches the account.
# 19 Sep 26 dm - THE INSTALL-TIME SD PASSWORD IS BACK, AND REQUIRED (owner, on
#            the Windows side, 19 Sep 2026; the port's RELEASE_1.1 70, relayed
#            by mail 01:40 and binding here).  His words: ask for it during
#            install, "saying that it only has to be used for remote access",
#            and on whether it may be skipped: "required".  The 18 Sep reason
#            was true only AT THE KEYBOARD: every account but sdsys has remote
#            routes, and the installing user's account is the ONE account per
#            machine made without a credential - an ordinary CREATE.ACCOUNT
#            writes one through set_passwd, ATTACH deliberately does not.
#
#            ON LINUX "REMOTE" MEANS THE API.  ssh signs in with the Linux
#            password; the SD password is the API's SCRAM credential ($cred),
#            and the wording below says so rather than repeat the port's.
#
#            THE PASSWORD IS NEVER AN ARGUMENT: MODIFY.PASSWORD asks for it
#            itself, hidden, twice, so nothing here holds the plaintext and it
#            cannot reach a command line, a log or the command stack.
#
#            "REQUIRED" IS SAID HONESTLY - ASKED AGAIN, NOT ENFORCED.  Nothing
#            can stop somebody leaving the prompt.  So: ask, VERIFY that
#            $cred/<name> appeared (the prompt that never showed must not read
#            as success - the port's regression of 24 Aug 2026), ask again, up
#            to three times, then print the one command that puts it right.
#
#            A KEEP CYCLE'S CREDENTIAL IS LEFT ALONE: a reinstall over kept
#            accounts must not replace a password somebody has been using.
#
#            THE ROUTE: MODIFY.PASSWORD for ANOTHER account needs the
#            administrator, and only a sdsys login administers (S.26) - so the
#            install, as root, gives this one process tree sdsys's loginuid
#            (the witnesses' bridge, granted by M8d on the 19 Sep cycle).  It
#            grants nothing to anyone not already root; if the write fails the
#            session is refused (10195) and the $cred check says "not set".
# 07 Nov 26 dm - S.161: THE BRIDGE NEEDS A LOGIN ID IT MAY CHANGE.  The kernel lets a process set its
#   loginuid freely only while it is UNSET; once a login has set it (ssh does), changing it needs
#   CAP_AUDIT_CONTROL, which root in an unprivileged container does not have.  So on the test VPS (an
#   LXC container, installed over ssh) the write failed, every attempt was refused 10195, and no SD
#   password was set at all.  A process systemd starts has an unset loginuid, and root may set it
#   there even in a container (measured on the VPS: 4294967295, then 1003).  So: try the write
#   where we are; if it is refused, run the same step in a transient unit with the terminal passed
#   through (--pty), where it is allowed.  Nothing new is granted - only root reaches either route,
#   and the session is still exactly the one sdsys process tree that sets one password.
#   MODIFY.PASSWORD still asks for the password itself, hidden, in both routes.
sd_pw_session() {
    local acct=$1
    if sudo sh -c 'printf "%s\n" "$(id -u sdsys)" > /proc/self/loginuid' 2>/dev/null; then
        ( cd "$sdsysdir" && sudo sh -c 'printf "%s\n" "$(id -u sdsys)" > /proc/self/loginuid 2>/dev/null; exec sudo -u sdsys "$1" -QUIET MODIFY.PASSWORD "$2"' sd-pw "$sdsysdir/bin/sd" "$acct" </dev/tty ) || true
    else
        sudo systemd-run --quiet --pty --wait --collect --working-directory="$sdsysdir" --setenv=TERM="${TERM:-xterm}" \
            sh -c 'printf "%s\n" "$(id -u sdsys)" > /proc/self/loginuid 2>/dev/null; exec sudo -u sdsys "$1" -QUIET MODIFY.PASSWORD "$2"' sd-pw "$sdsysdir/bin/sd" "$acct" </dev/tty || true
    fi
}
sd_pw_state="not set"
# 20 Sep 26 dm - THE RULED BLOCK ANNOUNCES THE STEP (owner, 20 Sep: "The blocks
#   ... should announce each password block not be at the end").  It used to be
#   a bare heading line, and the only ruled block in view was SD's own notice,
#   which arrived after the explanation and read as its result.
echo
echo ---------------------------------------------------------------
echo "1 of 3: Password for the SD $tuser_lc account"
echo ---------------------------------------------------------------
if sudo test -f "$sdsysdir/\$cred/$tuser_lc"; then
    sd_pw_state="kept from the previous install"
    echo
    echo "  Password exists - not changed"
elif ! sudo test -f "$sdsysdir/accounts/$tuser_lc"; then
    sd_pw_state="not set - $tuser_lc is not in the SD register"
    echo
    echo "  Cannot ask: $tuser_lc has no record in the SD account register."
elif ! ( : </dev/tty ) 2>/dev/null; then
    sd_pw_state="not set - there was no terminal to ask at"
    echo
    echo "  Cannot ask: this install has no terminal."
elif ! sd_install_start; then
    sd_pw_state="not set - SD would not start for this step"
else
    # 20 Sep 26 dm - NOTHING BETWEEN THE BLOCK AND THE PROMPT (owner, 20 Sep:
    #   "The text between the section header and the password entry is
    #   unnecessary.  The header explains everything").  What was said here -
    #   which password this is, what it is for, that ssh still uses the Linux
    #   one, the rule (message 10920, which -QUIET stops SD from saying) and
    #   that SD asks twice - is now IN the block above, said once.
    pw_try=1
    while [ "$pw_try" -le 3 ]; do
        echo
        sd_pw_session "$tuser_lc"
        if sudo test -f "$sdsysdir/\$cred/$tuser_lc"; then
            sd_pw_state="set"
            break
        fi
        echo "  No password was recorded for $tuser_lc (attempt $pw_try of 3)."
        pw_try=$((pw_try + 1))
    done
    sd_install_stop
fi
#
sdsys_pw_state="not set"
echo
echo ---------------------------------------------------------------
echo "2 of 3: Password for the LINUX sdsys account"
echo ---------------------------------------------------------------
# 20 Sep 26 dm - AND IT IS NOT REPLACED IN SILENCE (owner, same note: "What
#   happens if you give a different password at 3 than the one you currently
#   have? ... Doesn't seem like you should have to enter it again if it already
#   exists").  It was asked for unconditionally and chpasswd'd, so a keep-
#   accounts reinstall - which leaves the sdsys USER in place, deletesdcore only
#   removes it on a DELETE (deletesdcore.sh:332-343) - silently replaced a
#   password the administrator was already using, with no way to enter the
#   existing one.  The two SD prompts below already kept what they found;
#   this one now does the same, and says how to change it deliberately.
#   "passwd -S <user>" prints P (usable), L (locked) or NP (none) as field 2.
if [ "$(sudo passwd -S sdsys 2>/dev/null | awk '{print $2}')" = "P" ]; then
    sdsys_pw_state="kept from the previous install"
    echo
    echo "  Password exists - not changed"
elif ! ( : </dev/tty ) 2>/dev/null; then
    sdsys_pw_state="not set - there was no terminal to ask at"
    echo
    echo "  Skipped: this install has no terminal to ask at."
    echo "  Set one before administering:  sudo passwd sdsys"
else
    # 20 Sep 26 dm - said in the block above, once (owner, 20 Sep).
    # 19 Sep 26 dm - SD'S RULE, NOT ONLY THE MACHINE'S (owner, 19 Sep 2026: SD
    #   requires a complex password whatever the OS allows, SDSYS included).
    #   "sudo passwd sdsys" applied PAM's rule only, and SD never saw the entry,
    #   so the installer asks itself: hidden, twice, three attempts; the rule
    #   is judged by the INSTALLED helper's own pw_complex (one implementation,
    #   absolute path, no root needed for --dry-run), and the password reaches
    #   chpasswd on its stdin - printf is a builtin, so it is never an argv.
    #   The text below is message 10920's.
    echo
    pw_try=0
    while [ "$pw_try" -lt 3 ]; do
        pw_try=$((pw_try + 1))
        read_password "  New LINUX sdsys password: " sdsys_p1
        if [ -z "$sdsys_p1" ]; then
            echo "  Nothing entered - the sdsys password is not set."
            break
        fi
        if ! printf '%s\n' "$sdsys_p1" | /usr/local/sbin/sd-elevate --dry-run pw-check >/dev/null 2>&1; then
            sdsys_p1=""
            echo "  That does not meet the rule above (attempt $pw_try of 3)."
            continue
        fi
        read_password "  Enter password again: " sdsys_p2
        if [ "$sdsys_p1" != "$sdsys_p2" ]; then
            sdsys_p1=""; sdsys_p2=""
            echo "  The two entries did not match (attempt $pw_try of 3)."
            continue
        fi
        if printf 'sdsys:%s\n' "$sdsys_p1" | sudo chpasswd; then
            sdsys_pw_state="set"
            echo
            echo "  Password accepted"
        else
            echo "  The machine's own password rules refused it; set one later"
            echo "  (see the end of the install)."
        fi
        sdsys_p1=""; sdsys_p2=""
        break
    done
    sdsys_p1=""; sdsys_p2=""
fi
#
# 14 Nov 26  S.155: the installer asks nothing about SDSYS over ssh (see the note after GATES-ASK).  AN UPGRADE KEEPS IT AS IT WAS (owner, 13 Nov 2026, Windows
#            chat: "I don't believe an upgrade should shut something that is already open"): deletesdcore.sh takes SD's ssh block out every time, so when it found
#            the door open with the configuration kept it left /home/sd/sdsys-ssh.saved, and here, after --install wrote the block closed, the door is opened
#            again.  The note counts only if root owns it, it is a plain file and it says open; it is removed whatever it said.  A failure warns: SD is installed
#            and working, and the door stays shut.  Then the state is read back for the closing summary.  test-install-sdsysssh.sh runs this block.
# SDSYS-SSH-STATE-BEGIN
sdsys_ssh_saved=""
sdsys_ssh_note_seen=0
if sudo test -e /home/sd/sdsys-ssh.saved || sudo test -L /home/sd/sdsys-ssh.saved; then sdsys_ssh_note_seen=1; fi   # S.292: a note that is there but not trusted is said, not dropped
if sudo test -f /home/sd/sdsys-ssh.saved && ! sudo test -L /home/sd/sdsys-ssh.saved \
   && [ "$(sudo stat -c %u /home/sd/sdsys-ssh.saved 2>/dev/null || true)" = 0 ]; then
    sdsys_ssh_saved=$(sudo head -1 /home/sd/sdsys-ssh.saved 2>/dev/null | tr -d '[:space:]' || true)
fi
sudo rm -f /home/sd/sdsys-ssh.saved
if [ "$sdsys_ssh_saved" = open ]; then
    if [ "$ssh_boundary_ok" = 1 ] && sudo /usr/local/sbin/ssh-forcecommand --open-sdsys; then
        echo "sdsys over ssh was open before the upgrade, and is open again."
    else
        restore_warn "REMOTE ADMINISTRATION IS OFF." "remote.sdsys on"
        printf "%b\n" "$RED"
        echo "WARNING: sdsys over ssh was open before the upgrade and could not be opened again.  Once the cause is resolved:  sudo /usr/local/sbin/sd-elevate sdsys-ssh on"
        printf "%b\n" "$NC"
    fi
elif [ "$sdsys_ssh_note_seen" = 1 ]; then
    restore_warn "REMOTE ADMINISTRATION IS OFF." "remote.sdsys on"
fi
sdsys_ssh_state=$(sudo /usr/local/sbin/ssh-forcecommand --sdsys-state 2>/dev/null || true)
# SDSYS-SSH-STATE-END
#
# 19 Sep 26 dm - AND SDSYS'S SD PASSWORD, WHICH THIS INSTALLER USED TO WITHHOLD.
#            REVERSES THE 15 Sep RULING ABOVE, on the owner's decision of 19 Sep
#            2026: "I have no problem with the user having to enter two
#            passwords, one for the os level sdsys and a second for sd itself.
#            The ability to use the API outweighs the slight inconvenience."
#
#            WHY IT WAS WITHHELD, AND WHY THAT REASONING WAS WRONG.  The note
#            above says sdsys "could not use the API even with a password,
#            because the API refuses SDSYS unless the connection is from this
#            machine".  10174 refuses sdsys only when the peer is REMOTE - a
#            LOCAL connection was always admitted, so the capability was real
#            and the missing password was the only thing shutting it.  That is
#            a door held closed by an omission, which is the kind that opens
#            when somebody later supplies what was missing.
#
#            WHAT MAKES IT SAFE TO ISSUE NOW: APISRVR no longer trusts the
#            ADDRESS for this one account.  SDSYS over the API is Unix-socket
#            only and the kernel must say the socket was opened by the sdsys OS
#            user itself (system(43), SO_PEERCRED - an ssh -L tunnel reports its
#            own owner, and sdsys can never own one because sshd denies it).
#            So the password unlocks a local sdsys process and nothing else.
#
#            TWO PASSWORDS, AND THE TEXT SAYS SO: this is not the Linux password
#            asked for earlier - that one signs sdsys in at the machine.
sdsys_sd_pw_state="not set"
echo
echo ---------------------------------------------------------------
echo "3 of 3: Password for the SD sdsys account"
echo ---------------------------------------------------------------
if sudo test -f "$sdsysdir/\$cred/sdsys"; then
    sdsys_sd_pw_state="kept from the previous install"
    echo
    echo "  Password exists - not changed"
elif ! ( : </dev/tty ) 2>/dev/null; then
    sdsys_sd_pw_state="not set - there was no terminal to ask at"
    echo
    echo "  Cannot ask: this install has no terminal."
elif ! sd_install_start; then
    sdsys_sd_pw_state="not set - SD would not start for this step"
else
    # 20 Sep 26 dm - said in the block above, once (owner, 20 Sep).
    pw_try=1
    while [ "$pw_try" -le 3 ]; do
        echo
        sd_pw_session sdsys
        if sudo test -f "$sdsysdir/\$cred/sdsys"; then
            sdsys_sd_pw_state="set"
            break
        fi
        echo "  No SD password was recorded for sdsys (attempt $pw_try of 3)."
        pw_try=$((pw_try + 1))
    done
    sd_install_stop
fi
#
# 07 Oct 26 dm - THE LAST STEP LEAVES SD RUNNING (owner, 7 Oct: "make the installer restart sd
#   as its last step"; S.58 (2), open since 4 Oct).  The password steps above start SD and put
#   it down again with a bare "sd -stop", which systemd does not see: sd.service is
#   Type=oneshot with RemainAfterExit=yes, so it stayed "active (exited)" with no daemon behind
#   it, "systemctl start sd" was a no-op, and every "sd" and every witness answered "SD has not
#   been started" until a reboot (measured 7 Oct, the owner's third reinstall of the day: the
#   journal shows the install's own -stop at 11:21:25 and nothing after it).  A restart through
#   systemd runs the unit's stop and start, so the unit and the daemon agree again.  It is the
#   last thing the installer does to SD, after the last password step (test-install-restart.sh
#   holds that order), and it cannot fail the install: a failure is said, with the command that
#   tries it again.
sd_running_state="not started"
echo
echo "Starting SD"
if sudo systemctl restart sd.service; then
    sd_running_state="running"
else
    printf "%b" "$RED"
    echo "  SD did not start.  Start it with:  sudo systemctl restart sd.service"
    printf "%b" "$NC"
fi
#
# display end of script message
echo
echo ---------------------------------------------------------------
# Modified by Composer AI - 2026/06/10.
# Reset terminal colors correctly in completion banner.
# printf "%bThe SD server is installed.%b\n" "$RED" "$YELLOW"
printf "%bThe SD server is installed.%b\n" "$RED" "$NC"
if [ -n "$pkg_pre" ]; then echo "Pre-release ${pkg_pre}, commit ${sdcore_commit:0:12}.  What is installed is recorded in ${sdsysdir}/.sdcore-install"; fi
# 22 Nov 26  S.292, S.299: what the install could not put back, in bold red right under the banner, each with the line to type (nothing prints when there is none).
restore_warn_block "To correct, sign into Linux as sdsys, and start SD Core."
if [ "${api_fw_failed:-n}" = y ]; then
    printf '\n\033[1;31mWARNING: NO FIREWALL RULE LETS OTHER COMPUTERS REACH THE SD CORE API. To allow it, in SD Core as an administrator:\n\n    remote.api on\n\nor "remote.api local" for this computer only.\033[0m\n\n'
fi
# 03 Dec 26 S.334 (audit D3, D6): the ssh twins of the API's block above.
if [ "${ssh_unbound:-n}" = failed ]; then
    printf '\n\033[1;31mWARNING: SSH STILL LISTENS ON THIS COMPUTER ONLY; OTHER COMPUTERS CANNOT SIGN IN. A ListenAddress in /etc/ssh/sshd_config\nor /etc/ssh/sshd_config.d/ names only 127.0.0.1 or ::1 (see the message above). Change it, then in SD Core as an administrator:\n\n    remote.ssh on\n\033[0m\n'
elif [ "${ssh_fw_failed:-n}" = y ]; then
    printf '\n\033[1;31mWARNING: NO FIREWALL RULE LETS OTHER COMPUTERS REACH SSH ON PORT 22. To allow it, in SD Core as an administrator:\n\n    remote.ssh on\n\033[0m\n'
fi
# --------------------
echo "---------------------------"
echo
# 09 Sep 26  One outcome to report now: the download is always deleted.
printf "%bThe temporary source code directory used during the install%b\n" "$GREEN" "$NC"
echo "has been deleted."
echo
# 14 Nov 26: an upgrade keeps /home/sd, so "has been created" was wrong there.
if [ "$keep_access" = y ]; then
    echo "The /home/sd directory was kept, with its accounts."
else
    echo "The /home/sd directory has been created."
fi
echo "User directories are created under /home/sd/user_accounts."
echo "Group directories are created under /home/sd/group_accounts."
echo "Accounts are only created using CREATE-ACCOUNT in SD."
echo
if [ "${ssh_boundary_ok:-0}" -eq 1 ]; then
    echo "Over ssh, SD accounts are forced into SD and sdsys is denied network"
    echo "login; /etc/ssh/sshd_config was backed up to"
    echo "/etc/ssh/sshd_config.before-sd."
    echo
fi
# 26 Oct 26  The ROOTBIN block fails open (the install is no worse than before), so its warning, which scrolls away behind the password steps, is repeated here.
if [ "${rootbin_sealed:-0}" -ne 1 ]; then
    printf "%b" "$RED"
    echo "WARNING: the files root runs ($sdsysdir/bin) were NOT sealed; see the warning printed before the passwords."
    echo "Until they are, whoever holds the sdsys login can change a program that root runs."
    printf "%b\n" "$NC"
fi
# 22 Sep 2026 - both messages below used to claim a ufw rule unconditionally.
#   ufw is Debian/Ubuntu's firewall front-end; on the three restored branches
#   there is normally none to add a rule to (Fedora and openSUSE ship
#   firewalld, Arch ships nothing by default), so the claim was wrong there
#   even though the ufw call itself was already safely guarded.  $have_ufw was
#   computed once, earlier, alongside the package install.
#   04 Oct 2026: the rule may be firewalld's now; $fw_tool names which.
#   02 Nov 2026 - S.105: Debian and Ubuntu only now; the messages stand, since
#   either may have ufw, firewalld or no firewall at all.
# 29 Nov 26 - S.315: the six outcomes in plain words: no ssh server (and how to add one), local only, local and remote; no API, local only, local and remote.
# ACCESS-SUMMARY-BEGIN
if [ "$sshd_present" != y ]; then
    echo "ssh access: NO SSH SERVER - none is installed and port 22 is not opened.  To add one later:"
    echo "  sudo apt-get install openssh-server  then  sudo /usr/local/sbin/ssh-forcecommand --install"
elif [ "$allow_ssh" = "y" ]; then
    if [ "${ssh_unbound:-n}" = failed ]; then
        echo "ssh access: NOT ENABLED for other computers - sshd still listens on this computer only (see the red block at the top"
        echo "  of this summary)."
    elif [ "$fw_tool" != none ] && [ "${ssh_fw_added:-n}" = y ]; then
        echo "ssh access: ENABLED - sshd runs at boot; a $fw_tool allow rule for 22 was added."
    elif [ "$fw_tool" != none ]; then
        echo "ssh access: ENABLED - sshd runs at boot, but the $fw_tool allow rule for 22 was NOT added (see the red block"
        echo "  at the top of this summary): other computers cannot reach it yet."
    else
        echo "ssh access: ENABLED - sshd runs at boot on port 22 (no ufw or firewalld found;"
        echo "  open port 22 with this distribution's own firewall tool if it has one)."
    fi
elif [ "$keep_access" = y ]; then
    echo "ssh access: kept as it was before the upgrade - sshd and port 22 left as the box had them."
elif [ "${ssh_local_only:-n}" = y ]; then
    echo "ssh access: LOCAL only - the ssh server this install added listens on this computer only (127.0.0.1 and ::1)."
    echo "  To let other computers in later, as sdsys:  remote.ssh on"
elif [ "${ssh_local_only:-n}" = failed ]; then
    echo "ssh access: LOCAL only was NOT completed - the ssh server this install added may still listen for other computers;"
    echo "  no rule for 22 was added.  To finish it:  sudo /usr/local/sbin/ssh-forcecommand --local-only"
elif [ "$fw_active" = y ]; then
    echo "ssh access: LOCAL only - the ssh server is installed and no $fw_tool rule for 22 was added."
else
    echo "ssh access: LOCAL only - the ssh server is installed and no rule for 22 was added; no firewall is"
    echo "  active, so other computers can still reach port 22."
fi
if [ "$api_choice" = none ]; then
    echo "API access: NONE - the API listener is not started and not enabled.  To turn it on, as sdsys:"
    echo "  remote.api local  (this computer only)  or  remote.api on  (other computers too)."
elif [ "$allow_api" = "y" ]; then
    if [ "$fw_tool" != none ] && [ "${api_fw_added:-n}" = y ]; then
        echo "API access: OPEN - the network API listens on 0.0.0.0:$sd_api_port and a $fw_tool"
        echo "  allow rule for $sd_api_port was added.  Clients still enter an SD user/password."
    elif [ "${api_fw_narrowed:-n}" = y ]; then
        echo "API access: OPEN - the network API listens on 0.0.0.0:$sd_api_port; ufw admits it only as the administrator narrowed it"
        echo "  before the upgrade (kept).  remote.api on lets every address in again."
    elif [ "$fw_tool" != none ]; then
        echo "API access: OPEN - the network API listens on 0.0.0.0:$sd_api_port but the $fw_tool allow rule for"
        echo "  $sd_api_port was NOT added (see the red block at the top of this summary): other computers cannot reach it yet."
    else
        echo "API access: OPEN - the network API listens on 0.0.0.0:$sd_api_port (no ufw or firewalld found;"
        echo "  open TCP $sd_api_port with this distribution's own firewall tool if it has one)."
        echo "  Clients still enter an SD user/password."
    fi
else
    echo "API access: LOCAL only - the API listens on 127.0.0.1:$sd_api_port; a remote"
    echo "  client reaches it by tunnelling over ssh: ssh -L $sd_api_port:127.0.0.1:$sd_api_port <host>."
fi
# ACCESS-SUMMARY-END
echo "SD password for $tuser_lc (remote access through the SD API): $sd_pw_state."
case "$sd_pw_state" in
    set|kept*) ;;
    *) printf "%b" "$RED"
       echo "  It is required.  Log in as sdsys and, at the SD prompt:"
       echo "    MODIFY.PASSWORD $tuser_lc"
       echo "  Until then nothing can reach $tuser_lc through the API."
       printf "%b" "$NC" ;;
esac
echo "Linux password for sdsys (the administrator): $sdsys_pw_state."
case "$sdsys_pw_state" in
    set|kept*) ;;   # 14 Nov 26: "kept from the previous install" is a password too; asking to set one contradicted it
    *) echo "  Set one before administering:  sudo passwd sdsys"
       echo "  and keep to SD's rule, which passwd itself does not apply: at least"
       echo "  8 characters, with a lower-case letter, an upper-case letter, a"
       echo "  digit and a symbol." ;;
esac
# 19 Sep 26 dm - sdsys's SECOND password, reported apart from its first so the
#   two are never read as one.
# 20 Sep 26 dm - ALL THREE ARE REQUIRED NOW (owner, 20 Sep: "always require all
#   three passwords but don't ask if already exist"), so this reads like
#   $tuser_lc's when it is missing rather than calling itself optional.
echo "SD password for sdsys (API access as the administrator): $sdsys_sd_pw_state."
case "$sdsys_sd_pw_state" in
    set|kept*) ;;
    *) printf "%b" "$RED"
       echo "  It is required.  Log in as sdsys and, at the SD prompt:"
       echo "    MODIFY.PASSWORD sdsys"
       echo "  Until then no program can reach SD as the administrator.  Even"
       echo "  with it, SD admits sdsys over the API only from a process"
       echo "  running as sdsys on this machine."
       printf "%b" "$NC" ;;
esac
echo
echo "SD is administered ONLY by logging in as sdsys (its own password) and"
echo "running sd - that session has every admin verb.  There is no sudo or"
echo "su route into it.  sdsys signs in over ssh only while that door is open (its"
echo "password alone is then enough), and the API admits sdsys only from a process"
echo "running as sdsys on this machine, never from another computer.  A desktop-"
echo "sharing view of the console (VNC, TeamViewer) is a local login and works."
# 07 Nov 26  S.155: the state read back in SDSYS-SSH-STATE, and how to change it from an ordinary ssh login (a server with no screen has no local sdsys login).
# SDSYS-SSH-SUMMARY-BEGIN
# 29 Nov 26  S.315: no ssh server, so no door to report ("not known" said less than that).
if [ "${sshd_present:-y}" != y ]; then sdsys_ssh_state=no-server; fi
case "$sdsys_ssh_state" in
    no-server)
        echo "SDSYS over ssh: there is no ssh server." ;;
    *sdsys-arm=open*)
        echo "SDSYS over ssh: open.  To shut it:  sudo /usr/local/sbin/sd-elevate sdsys-ssh off"
        case "$sdsys_pw_state" in
            set|kept*) ;;
            *) echo "  sdsys has no Linux password yet, so ssh cannot let it in until one is set:  sudo passwd sdsys" ;;
        esac ;;
    *sdsys-arm=closed*)
        echo "SDSYS over ssh: shut.  To open it from any login with sudo:  sudo /usr/local/sbin/sd-elevate sdsys-ssh on"
        echo "  (or  remote.sdsys on  at the SD prompt as sdsys)" ;;
    *)
        echo "SDSYS over ssh: not known.  To see it:  sudo /usr/local/sbin/sd-elevate sdsys-ssh status" ;;
esac
# SDSYS-SSH-SUMMARY-END
echo
if [ "$sd_running_state" = running ]; then
    echo "SD is running now."
    echo
fi
# 30 Nov 26 dm  S.316 - NO "Restart Computer?" QUESTION (owner, 30 Nov 2026, approving "drop Linux Core's Restart Computer? and do what Windows
#            Core does: print sign out and back in only when the new group membership isn't active yet ... A new group needs only a fresh
#            login, not a reboot, and an installer shouldn't offer to reboot the machine": "your recommendations are fine").  The API socket is
#            started and enabled above (ENABLE-SERVICES), so nothing else waits for a reboot.  "id -nG" is the groups this login has NOW;
#            sdusers missing from it means the installing user was just added and must sign in again.  test-install-restart.sh, rows F.
# RESTART-NOTICE-BEGIN
if id -nG | tr ' ' '\n' | grep -qx sdusers; then
    echo "Open a terminal and enter 'sd' to connect to your SD home directory."
else
    printf "%b" "$YELLOW"
    echo "SIGN OUT AND BACK IN before you use SD: ${tuser}'s new membership of the sdusers group"
    echo "takes effect at the next login.  Then open a terminal and enter 'sd'."
    printf "%b" "$NC"
fi
# RESTART-NOTICE-END
echo
printf "%b----------------------------------------------------------------%b\n" "$NC" "$NC"
exit 0
