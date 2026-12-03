#!/bin/bash
#
# test-install-sshchoice.sh - the installer's two access menus and the six outcomes (S.315, 29 Nov 2026; owner, 29 Nov 2026: Windows gives six outcomes and
# "Linux should never have deviated from that.  If the ssh server is already installed it is not removed and the question to ask about installing the ssh
# server is not asked", then "You have three options for ssh: 1. no ssh server 2. local ssh access only 3. local and remote ssh access - and then the same
# type of question for API - of course if the ssh server is already installed there would be only two ssh options").  Blocks of installsdcore.sh, each cut
# between its markers: ACCESS-ASK (the menus), SSH-PACKAGE (openssh-server only when asked for), SSH-BOUNDARY, SSH-ENABLE, ENABLE-SERVICES (the API socket)
# and ACCESS-SUMMARY (the closing words), run in that order in one shell as the installer runs them.
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-sshchoice.sh
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-sshchoice.sh --selftest
#   INSTALLER=<copy of the installer> bash .../test-install-sshchoice.sh                     (what --selftest uses)
#
# FREE CHECK: no install, no sudo (a function that runs the command), no apt-get, systemctl or ssh-forcecommand (stubs that log their arguments), no sshd
# (sshd_installed is a stub that reads a marker file, which the stubbed "apt-get -y install openssh-server" makes).  /home/sd/ in a block is a scratch
# directory.  Each run is under the installer's own set and IFS lines.  Exit 0 every row passed, 1 a row failed, 2 it could not run.
#
#   M1  no ssh server: the ssh menu has three options and says nothing about a kept server; Enter and 1 are no ssh server, 2 local, 3 local and remote
#   M2  a server installed: it says the server is kept, offers two options and never "no ssh server"; Enter and 1 are local, 2 local and remote
#   M3  the API menu: three options; Enter and 1 are no API, 2 local, 3 local and remote; allow_ssh / allow_api are y for local and remote ONLY
#   M4  any other answer is asked again (3 where only two are offered, a word, 0) and the next answer counts; input that ends takes the tightest
#   K1  a saved configuration (or upgrade_over=1): nothing asked, ssh_choice=kept, api_choice=local, allow_ssh and allow_api n
#   O1-O6  THE SIX OUTCOMES, run through all six blocks: what apt-get, systemctl, ssh-forcecommand and the firewall were asked, and what the summary says
#          (30 Nov 26, owner "Yes, like Windows": "local only" with a server THIS install added asks ssh-forcecommand --local-only - loopback only - and
#          the summary says this computer only, firewall or none; O6 holds the firewall caveat for a server that was already there, and only for it)
#   O7  a server installed and "local only": openssh-server is not installed again, nothing removes it, and it is NOT made local-only (never reconfigured)
#   O9  --local-only fails: a warning with the command to finish it, no rule for 22, and the summary says local only was NOT completed
#   O8  an upgrade of a machine with no ssh server: nothing asked, nothing installed, no sshd step, the summary says there is no ssh server
#   O10 (3 Dec 26, S.337) SSHD-BYSD: a server this install added is recorded in /etc/sdcore/sshd-by-sd (a scratch directory here), for local and for
#       local and remote alike; a server that was already there, and no server at all, are not recorded
#   O11 (3 Dec 26, S.334 D3; Windows' 453) local and remote, with SD's loopback drop-in left by an earlier install or with none: --not-local-only is
#       asked either way (it takes SD's file out, then reads sshd -T back) and the summary says ENABLED; when it fails, NOT ENABLED
#   O12 (3 Dec 26, S.334 D6) local and remote where the rule for 22 cannot be added: the summary says it was NOT added, never "was added"
#   P1  openssh-server is not in the required package call, and nothing in the installer removes or purges it
#   P2  a failing openssh-server install stops the install with exit 1 and says so
#   W   sshd_installed is defined before ACCESS-ASK; ACCESS-ASK comes before the first sudo; SSH-PACKAGE after PACKAGES-END and before SSH-BOUNDARY
# ANCHORED ON THE COMMANDS the stubs were given and the variables the blocks set; the printed words are checked only where a person reads the result.

HERE="$(cd "$(dirname "$0")" && pwd)"
THIS="$HERE/$(basename "$0")"
TREE="$(cd "$HERE/../../.." && pwd)"
INST="${INSTALLER:-$TREE/installsdcore.sh}"

if [ "${1:-}" = "--selftest" ]; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  caught=0; missed=0; total=0
  mut() {   # name, sed expression applied to the installer
    local f="$T/$1.sh"; total=$((total+1))
    sed -e "$2" "$TREE/installsdcore.sh" > "$f"
    if cmp -s "$TREE/installsdcore.sh" "$f"; then echo "  [MISSED] $1: the mutation changed nothing"; missed=$((missed+1)); return; fi
    if INSTALLER="$f" bash "$THIS" > "$T/$1.out" 2>&1; then echo "  [MISSED] $1: the check still passed"; missed=$((missed+1))
    else echo "  [caught] $1"; caught=$((caught+1)); fi
  }
  echo "selftest: the real installer first (must pass), then mutants (each must not)"
  bash "$THIS" > "$T/real.out" 2>&1 || { echo "  [FAIL] the real installer does not pass:"; tail -8 "$T/real.out"; exit 1; }
  echo "  [ok] the real installer passes"
  A='/^# ACCESS-ASK-BEGIN/,/^# ACCESS-ASK-END/'; P='/^# SSH-PACKAGE-BEGIN/,/^# SSH-PACKAGE-END/'; B='/^# SSH-BOUNDARY-BEGIN/,/^# SSH-BOUNDARY-END/'
  E='/^# SSH-ENABLE-BEGIN/,/^# SSH-ENABLE-END/'; S='/^# ENABLE-SERVICES-BEGIN/,/^# ENABLE-SERVICES-END/'; M='/^# ACCESS-SUMMARY-BEGIN/,/^# ACCESS-SUMMARY-END/'
  mut ssh-default-local       "$A s/^                \"\"|1 ) ssh_choice=none; break;;/                \"\"|1 ) ssh_choice=local; break;;/"
  mut ssh-installed-offers-no "$A s/^        echo \"  1) local ssh access only\"/        echo \"  1) no ssh server\"/"
  mut api-default-local       "$A s/^            \"\"|1 ) api_choice=none; break;;/            \"\"|1 ) api_choice=local; break;;/"
  mut any-answer-default      "$A s/^                \* ) echo \"Please answer 1, 2 or 3.\";;/                * ) ssh_choice=none; break;;/"
  mut local-opens-ssh         "$A s/^    if \[ \"\$ssh_choice\" = remote \]; then allow_ssh=y; fi/    if [ \"\$ssh_choice\" != none ]; then allow_ssh=y; fi/"
  mut local-opens-api         "$A s/^    if \[ \"\$api_choice\" = remote \]; then allow_api=y; fi/    if [ \"\$api_choice\" != none ]; then allow_api=y; fi/"
  mut upgrade-asks            "$A s/^if \[ -f \/home\/sd\/sd.conf \] || \[ \"\${upgrade_over:-0}\" -eq 1 \]; then/if false; then/"
  mut detect-after-ask        "$A{/^if sshd_installed; then sshd_had=y; fi/d}"
  mut ssh-always-installed    "$P s/^if \[ \"\$ssh_choice\" = local \] || \[ \"\$ssh_choice\" = remote \]; then/if true; then/"
  mut reinstalls-present      "$P s/^    if \[ \"\$sshd_had\" = y \]; then/    if false; then/"
  mut ssh-fail-goes-on        "$P{/^        exit 1$/d}"
  mut ssh-back-in-required    "s/ libssl-dev openssl python3-dev; then/ libssl-dev openssl openssh-server python3-dev; then/"
  mut boundary-without-sshd   "$B s/^if \[ \"\$sshd_present\" != y \]; then/if false; then/"
  mut enable-without-sshd     "$E s/^if \[ \"\$sshd_present\" != y \]; then/if false; then/"
  mut local-opens-port        "$E s/^    echo \"Local ssh access only: the ssh server this install added listens on this computer only, and port 22 is not opened.\"/    fw_allow 22\/tcp || true/"
  mut lo-not-asked            "$E s/^elif sudo \/usr\/local\/sbin\/ssh-forcecommand --local-only; then/elif true; then/"
  mut lo-on-present-server    "$E s/^elif \[ \"\$sshd_had\" = y \]; then/elif false; then/"
  mut lo-flag-not-set         "$E s/^    ssh_local_only=y$/    true/"
  mut lo-fail-goes-quiet      "$E s/^    ssh_local_only=failed$/    true/"
  mut summary-lo-gone         "$M s/^elif \[ \"\${ssh_local_only:-n}\" = y \]; then/elif false; then/"
  mut summary-lo-fail-gone    "$M s/^elif \[ \"\${ssh_local_only:-n}\" = failed \]; then/elif false; then/"
  mut no-api-starts-socket    "$S s/^if \[ \"\$api_choice\" = none \]; then/if false; then/"
  mut no-api-left-enabled     "$S s/^    sudo systemctl disable --now sdclient.socket 2>\/dev\/null || true/    true/"
  mut summary-no-server-gone  "$M s/^if \[ \"\$sshd_present\" != y \]; then/if false; then/"
  mut summary-no-api-gone     "$M s/^if \[ \"\$api_choice\" = none \]; then/if false; then/"
  mut summary-local-claims-fw "$M s/^elif \[ \"\$fw_active\" = y \]; then/elif true; then/"
  mut detect-path-only        "s/^sshd_installed() { command -v sshd >\/dev\/null 2>.1 || \[ -x \/usr\/sbin\/sshd \]; }/sshd_installed() { command -v sshd >\/dev\/null 2>\&1; }/"
  mut removes-server          "/^# SSH-PACKAGE-END/i sudo apt-get -y purge openssh-server || true"
  Y='/^# SSHD-BYSD-BEGIN/,/^# SSHD-BYSD-END/'
  mut bysd-not-recorded       "$Y s/^    if sudo mkdir -p \"\${sshd_rec%\/\*}\" \\\\$/    if false \\\\/"
  mut bysd-records-present    "$Y s/^if \[ \"\$sshd_had\" = n \] && \[ \"\$sshd_present\" = y \]; then/if [ \"\$sshd_present\" = y ]; then/"
  mut unbound-not-asked       "$E s/^    if sudo \/usr\/local\/sbin\/ssh-forcecommand --not-local-only; then ssh_unbound=y;/    if true; then ssh_unbound=y;/"
  mut unbound-fail-quiet      "$E s/; else ssh_unbound=failed; fi/; else true; fi/"
  mut ssh-rule-swallowed      "$E s/^        if fw_allow 22\/tcp; then ssh_fw_added=y; else ssh_fw_failed=y; fi/        fw_allow 22\/tcp || true; ssh_fw_added=y/"
  echo "selftest: $caught of $total mutants caught, $missed missed"
  [ "$missed" -eq 0 ]; exit $?
fi

cut_block() { awk -v b="# $1-BEGIN" -v e="# $1-END" '$0 == b {f=1; next} $0 == e {f=0} f {print}' "$INST"; }
ASK=$(cut_block ACCESS-ASK); PKG=$(cut_block SSH-PACKAGE); BND=$(cut_block SSH-BOUNDARY); ENA=$(cut_block SSH-ENABLE)
SVC=$(cut_block ENABLE-SERVICES); SUM=$(cut_block ACCESS-SUMMARY); BYS=$(cut_block SSHD-BYSD)
OPTS=$(grep -E '^(set -|IFS=)' "$INST" | head -2)
echo "installer : $INST"
for b in ASK PKG BYS BND ENA SVC SUM; do [ -z "${!b}" ] && { echo "test-install-sshchoice: CANNOT RUN - no $b block"; exit 2; }; done
[ -z "$OPTS" ] && { echo "test-install-sshchoice: CANNOT RUN - no set line"; exit 2; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
H="$T/home"; mkdir -p "$H"
pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  [PASS] $1"; else fail=$((fail+1)); echo "  [FAIL] $1   <- $3"; fi; }
sub() { printf '%s' "${1//\/home\/sd\//$H/}"; }

# run WHICH INPUT HAVE [FWACT] [RC_SSH]: WHICH is "ask" (ACCESS-ASK alone) or "all" (the six blocks in order).  HAVE y: an ssh server is there.  The calls
# go to $T/log; the output ends with the variables.
run() {
  local which="$1" body
  body="$(sub "$ASK")"
  if [ "$which" = all ]; then body="$body"$'\n'"$PKG"$'\n'"${BYS//\/etc\/sdcore\//$T/etc/}"$'\n'"$BND"$'\n'"${ENA//\/etc\/ssh\/sshd_config.d\//$T/sshd.d/}"$'\n'"$SVC"$'\n'"$SUM"; fi
  : > "$T/log"; rm -f "$T/sshd"; [ "$3" = y ] && : > "$T/sshd"; rm -rf "$T/etc" "$T/sshd.d"
  # [DROPIN] y: SD's loopback drop-in is there (S.334 D3); [RC_NLO] what --not-local-only returns; [RC_FW] what fw_allow returns (D6)
  [ "${7:-n}" = y ] && mkdir -p "$T/sshd.d" && : > "$T/sshd.d/zz-sd-local-only.conf"
  printf '%s' "$2" | OPTS="$OPTS" BLK="$body" LOG="$T/log" MARK="$T/sshd" FWACT="${4:-y}" RC_SSH="${5:-0}" RC_LO="${6:-0}" RC_NLO="${8:-0}" RC_FW="${9:-0}" bash -c '
      eval "$OPTS"; YELLOW=""; NC=""; RED=""; sd_api_port=4247; fw_tool=ufw; fw_active=$FWACT; api_fw_added=y
      lg() { { printf "%s" "$1"; shift; printf " %s" "$@"; echo; } >> "$LOG"; }
      read() { [ "${2:-}" = -p ] && echo "PROMPT: $3"; builtin read "$@"; }
      sshd_installed() { [ -e "$MARK" ]; }
      sudo() { if [ "$1" = /usr/local/sbin/ssh-forcecommand ]; then shift; lg ssh-forcecommand "$@"; [ "$1" = --local-only ] && return "$RC_LO"; [ "$1" = --not-local-only ] && return "$RC_NLO"; return 0; else "$@"; fi; }
      apt-get() { lg apt-get "$@"; if [ "$RC_SSH" = 0 ]; then : > "$MARK"; fi; return "$RC_SSH"; }
      systemctl() { lg systemctl "$@"; }
      fw_allow() { lg fw_allow "$@"; return "$RC_FW"; }
      eval "$BLK"
      echo "VARS keep=$keep_access ssh=$ssh_choice api=$api_choice allow_ssh=$allow_ssh allow_api=$allow_api present=${sshd_present:-unset}"' 2>&1
}
calls() { tr '\n' '|' < "$T/log"; }

# M1 / M2 / M3
rm -f "$H/sd.conf"; bad=""
for a in "" 1 2 3; do
  o=$(run ask "$a"$'\n'$'\n' n); want=none; [ "$a" = 2 ] && want=local; [ "$a" = 3 ] && want=remote
  [[ "$o" == *"VARS keep=n ssh=$want "* ]] || bad="$bad ssh[$a]"
done
o=$(run ask $'\n'$'\n' n)
np=$(printf '%s\n' "$o" | grep -c '^PROMPT: ')
row "M1 no ssh server: three options, Enter and 1 no server, 2 local, 3 local and remote; nothing said about a kept server" \
    "$([ -z "$bad" ] && [ "$np" = 2 ] && [[ "$o" == *"  1) no ssh server"* && "$o" == *"  2) local ssh access only"* && "$o" == *"  3) local and remote ssh access"* \
        && "$o" == *"PROMPT: Choose 1, 2 or 3 (Enter for 1): "* && "$o" != *"already installed"* ]] && echo 0 || echo 1)" "wrong for:$bad prompts=$np out: $o"
bad=""
for a in "" 1 2; do
  o=$(run ask "$a"$'\n'$'\n' y); want=local; [ "$a" = 2 ] && want=remote
  [[ "$o" == *"VARS keep=n ssh=$want "* ]] || bad="$bad ssh[$a]"
done
o=$(run ask $'\n'$'\n' y)
row "M2 a server installed: said kept, two options (local / local and remote), never 'no ssh server'; Enter and 1 local, 2 remote" \
    "$([ -z "$bad" ] && [[ "$o" == *"The ssh server is already installed; it is kept."* && "$o" == *"  1) local ssh access only"* && "$o" == *"  2) local and remote ssh access"* \
        && "$o" == *"PROMPT: Choose 1 or 2 (Enter for 1): "* && "$o" != *"no ssh server"* && "$o" != *"  3) local and remote ssh access"* ]] && echo 0 || echo 1)" "wrong for:$bad out: $o"
bad=""
for a in "" 1 2 3; do
  o=$(run ask $'\n'"$a"$'\n' n); want=none; [ "$a" = 2 ] && want=local; [ "$a" = 3 ] && want=remote
  [[ "$o" == *" api=$want "* ]] || bad="$bad api[$a]"
done
o=$(run ask $'\n'$'\n' n)
for pair in "1 1 n n" "2 2 n n" "3 3 y y" "2 3 n y" "3 1 y n"; do
  IFS=' ' read -r s a ws wa <<< "$pair"; o2=$(run ask "$s"$'\n'"$a"$'\n' n)
  [[ "$o2" == *"allow_ssh=$ws allow_api=$wa "* ]] || bad="$bad allow[$s$a]"
done
row "M3 the API menu: three options, Enter and 1 no API, 2 local, 3 local and remote; allow_ssh / allow_api y for local and remote only" \
    "$([ -z "$bad" ] && [[ "$o" == *"  1) no API"* && "$o" == *"  2) local API access only"* && "$o" == *"  3) local and remote API access"* ]] && echo 0 || echo 1)" "wrong for:$bad out: $o"
bad=""
o=$(run ask "x"$'\n'"0"$'\n'"2"$'\n'"9"$'\n'"3"$'\n' n); [[ "$o" == *"ssh=local api=remote "* && "$(printf '%s\n' "$o" | grep -c 'Please answer 1, 2 or 3.')" = 3 ]] || bad="$bad words"
o=$(run ask "3"$'\n'"2"$'\n'$'\n' y); [[ "$o" == *"ssh=remote api=none "* && "$o" == *"Please answer 1 or 2."* ]] || bad="$bad three-of-two"
o=$(run ask "x" n); [[ "$o" == *"ssh=none api=none "* ]] || bad="$bad ended-n"
o=$(run ask "" y); [[ "$o" == *"ssh=local api=none "* ]] || bad="$bad ended-y"
row "M4 any other answer is asked again and the next counts (3 where two are offered too); input that ends takes the tightest" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad"

# K1
: > "$H/sd.conf"; bad=""
for have in n y; do
  o=$(run ask "3"$'\n'"3"$'\n' "$have"); [[ "$o" == *"VARS keep=y ssh=kept api=local allow_ssh=n allow_api=n "* && "$o" != *PROMPT:* && "$o" == *"kept as it was"* ]] || bad="$bad have=$have"
done
rm -f "$H/sd.conf"
row "K1 a saved configuration: nothing asked, ssh kept, the API local until API-KEEP reads the note, nothing switched on" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad $o"
# (upgrade_over=1 is the same test line; test-install-upgradeover.sh W6 holds it.)

# O1-O6: the six outcomes, from the menus through the closing words
o=$(run all "1"$'\n'"1"$'\n' n); l=$(calls)
row "O1 no ssh server + no API: openssh-server not installed, no ssh-forcecommand, no sshd unit, no port; the socket disabled and stopped, never started; the summary says no server (and how to add one) and no API" \
    "$([[ "$l" != *apt-get* && "$l" != *ssh-forcecommand* && "$l" != *" ssh"* && "$l" != *fw_allow* && "$l" == *"systemctl disable --now sdclient.socket"* && "$l" != *"start sdclient.socket"* \
        && "$o" == *"present=n"* && "$o" == *"No ssh server: nothing is enabled and port 22 is not opened."* && "$o" == *"ssh access: NO SSH SERVER"*&& "$o" == *"sudo apt-get install openssh-server  then  sudo /usr/local/sbin/ssh-forcecommand --install"* \
        && "$o" == *"API access: NONE"* && "$o" != *WARNING* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "2"$'\n'"2"$'\n' n); l=$(calls)
row "O2 local ssh only + local API: openssh-server installed once, the boundary written, then --local-only; no sshd enable and no rule for 22; the socket started and enabled; summary: this computer only, and LOCAL API" \
    "$([[ "$l" == "apt-get -y install openssh-server|ssh-forcecommand --install|ssh-forcecommand --local-only|"* && "$l" != *"enable --now ssh"* && "$l" != *fw_allow* && "$l" == *"systemctl start sdclient.socket|systemctl enable sdclient.socket|"* \
        && "$l" != *disable* && "$o" == *"ssh access: LOCAL only - the ssh server this install added listens on this computer only (127.0.0.1 and ::1)."* && "$o" == *"remote.ssh on"* \
        && "$o" != *"can still reach port 22"* && "$o" == *"API access: LOCAL only"* && "$o" != *WARNING* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "3"$'\n'"3"$'\n' n); l=$(calls)
row "O3 local and remote ssh + local and remote API: openssh-server installed, the boundary, sshd enabled at boot, --not-local-only read back, 22/tcp allowed, never --local-only; the socket started; summary ENABLED and OPEN" \
    "$([[ "$l" == "apt-get -y install openssh-server|ssh-forcecommand --install|"* && "$l" == *"systemctl enable --now ssh|ssh-forcecommand --not-local-only|fw_allow 22/tcp|"* && "$l" == *"systemctl start sdclient.socket|"* && "$l" != *"--local-only"* \
        && "$o" == *"ssh access: ENABLED"* && "$o" == *"API access: OPEN"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "1"$'\n'"3"$'\n' n); l=$(calls)
row "O4 no ssh server + local and remote API: nothing for sshd, the API started; the summary names both" \
    "$([[ "$l" != *apt-get* && "$l" != *ssh-forcecommand* && "$l" != *"fw_allow 22"* && "$l" == *"systemctl start sdclient.socket|"* && "$o" == *"NO SSH SERVER"* && "$o" == *"API access: OPEN"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "3"$'\n'"1"$'\n' n); l=$(calls)
row "O5 local and remote ssh + no API: sshd enabled and 22 allowed; the socket disabled, not started" \
    "$([[ "$l" == *"fw_allow 22/tcp|"* && "$l" == *"systemctl disable --now sdclient.socket|"* && "$l" != *"start sdclient.socket"* && "$o" == *"ssh access: ENABLED"* && "$o" == *"API access: NONE"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "1"$'\n'"1"$'\n' y n); l=$(calls)
o2=$(run all "2"$'\n'"1"$'\n' n n); l2=$(calls)
row "O6 local ssh only with NO active firewall: a server that was already there gets no rule and the caveat (other computers can still reach port 22); one this install added is loopback only, no caveat" \
    "$([[ "$l" != *fw_allow* && "$l" != *local-only* && "$o" == *"no firewall is"* && "$o" == *"can still reach port 22"* && "$o" != *"no ufw rule"* \
        && "$l2" == *"ssh-forcecommand --local-only|"* && "$l2" != *fw_allow* && "$o2" == *"listens on this computer only"* && "$o2" != *"can still reach port 22"* ]] && echo 0 || echo 1)" "calls: $l / $l2 out: $o / $o2"
o=$(run all $'\n'$'\n' y); l=$(calls)
row "O7 a server already installed, Enter twice: local ssh only and no API; openssh-server NOT installed again, said kept; the boundary written; never made local-only; nothing removed" \
    "$([[ "$l" != *apt-get* && "$l" == "ssh-forcecommand --install|"* && "$l" != *local-only* && "$o" == *"ssh=local api=none "* && "$o" == *"present=y"* && "$o" == *"it is kept."* \
        && "$o" == *"the ssh server that was already installed is left as the box had it"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
o=$(run all "2"$'\n'"1"$'\n' n y 0 1); l=$(calls)
row "O9 --local-only fails: a WARNING with the command to finish it, no rule for 22, and the summary says local only was NOT completed" \
    "$([[ "$l" == *"ssh-forcecommand --local-only|"* && "$l" != *fw_allow* && "$o" == *"WARNING: the ssh server this install added could not be made to listen on this computer only"* \
        && "$o" == *"ssh access: LOCAL only was NOT completed"* && "$o" == *"sudo /usr/local/sbin/ssh-forcecommand --local-only"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
: > "$H/sd.conf"; o=$(run all "3"$'\n'"3"$'\n' n); l=$(calls); rm -f "$H/sd.conf"
row "O8 an upgrade of a machine with no ssh server: nothing asked, nothing installed, no sshd step, the summary says no ssh server" \
    "$([[ "$o" != *PROMPT:* && "$l" != *apt-get* && "$l" != *ssh-forcecommand* && "$l" != *fw_allow* && "$o" == *"NO SSH SERVER"* ]] && echo 0 || echo 1)" "calls: $l out: $o"
# O10 (S.337): the record of a server this install added
bad=""
for c in 2 3; do
  o=$(run all "$c"$'\n'"1"$'\n' n); [ -f "$T/etc/sshd-by-sd" ] && [[ "$o" == *"Recorded that this install added the ssh server"* && "$o" != *"could not record"* ]] || bad="$bad added[$c]"
done
o=$(run all "1"$'\n'"1"$'\n' y); [ ! -e "$T/etc/sshd-by-sd" ] && [[ "$o" != *"Recorded that"* ]] || bad="$bad present"
o=$(run all "1"$'\n'"1"$'\n' n); [ ! -e "$T/etc/sshd-by-sd" ] || bad="$bad none"
row "O10 a server this install added is recorded in sshd-by-sd (local, and local and remote); one already there, and no server, are not" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad out: $o"
# O11 / O12 (S.334 D3, D6)
o=$(run all "2"$'\n'"1"$'\n' y y 0 0 y 0); l=$(calls)
o2=$(run all "2"$'\n'"1"$'\n' y y 0 0 y 1); l2=$(calls)
o3=$(run all "2"$'\n'"1"$'\n' y y 0 0 n 1); l3=$(calls)
row "O11 local and remote with SD's loopback drop-in from an earlier install: --not-local-only asked, then the rule; ENABLED; when it fails (drop-in or the administrator's own loopback ListenAddress), NOT ENABLED and never ENABLED" \
    "$([[ "$l" == *"systemctl enable --now ssh|ssh-forcecommand --not-local-only|fw_allow 22/tcp|"* && "$o" == *"ssh access: ENABLED - sshd runs at boot; a ufw allow rule for 22 was added."* \
        && "$l2" == *"ssh-forcecommand --not-local-only|"* && "$o2" == *"ssh access: NOT ENABLED for other computers - sshd still listens on this computer only"* && "$o2" != *"ssh access: ENABLED"* \
        && "$l3" == *"ssh-forcecommand --not-local-only|"* && "$o3" == *"ssh access: NOT ENABLED for other computers"* && "$o3" != *"ssh access: ENABLED"* ]] && echo 0 || echo 1)" "calls: $l / $l2 / $l3 out: $o / $o2 / $o3"
o=$(run all "3"$'\n'"1"$'\n' n y 0 0 n 0 1); l=$(calls)
row "O12 local and remote where the rule for 22 cannot be added: the summary says it was NOT added, never 'was added'" \
    "$([[ "$l" == *"fw_allow 22/tcp|"* && "$o" == *"the ufw allow rule for 22 was NOT added"* && "$o" != *"rule for 22 was added"* ]] && echo 0 || echo 1)" "calls: $l out: $o"

# P1 / P2
code=$(grep -v '^ *#' "$INST")
req=$(printf '%s\n' "$code" | grep -E 'apt-get -y install git build-essential' || true)
rem=$(printf '%s\n' "$code" | grep -v -E '^ *echo ' | grep -E '(apt-get|apt|dpkg)[^#]*(remove|purge|-r |-P )[^#]*openssh' || true)
row "P1 openssh-server is not in the required package call, and nothing in the installer removes or purges it" \
    "$([ -n "$req" ] && [[ "$req" != *openssh-server* ]] && [ -z "$rem" ] && echo 0 || echo 1)" "required: $req | removes: $rem"
o=$(run all "2"$'\n'"2"$'\n' n y 100; echo "RC=$?"); l=$(calls)
row "P2 a failing openssh-server install stops the install (exit 1) and says so, before any sshd step" \
    "$([[ "$o" == *"RC=1"* && "$o" == *"Package installation using apt-get failed (openssh-server).  Exiting script."* && "$l" != *ssh-forcecommand* && "$o" != *VARS* ]] && echo 0 || echo 1)" "calls: $l out: $o"

# W
ln_() { grep -n -m1 -E "$1" "$INST" | cut -d: -f1; }
ld=$(ln_ '^sshd_installed\(\) \{ command -v sshd >/dev/null 2>&1 \|\| \[ -x /usr/sbin/sshd \]; \}$'); la=$(ln_ '^# ACCESS-ASK-BEGIN'); lae=$(ln_ '^# ACCESS-ASK-END')
ls_=$(ln_ '^if ! sudo -v'); lpe=$(ln_ '^# PACKAGES-END'); lp=$(ln_ '^# SSH-PACKAGE-BEGIN'); lb=$(ln_ '^# SSH-BOUNDARY-BEGIN'); le=$(ln_ '^# SSH-ENABLE-BEGIN')
echo "  W lines: sshd_installed=$ld ask=$la-$lae first-sudo=$ls_ packages-end=$lpe ssh-package=$lp boundary=$lb enable=$le"
row "W sshd_installed (command -v or /usr/sbin/sshd) before ACCESS-ASK, which is before the first sudo; SSH-PACKAGE after the packages and before the boundary and the enabling" \
    "$([ -n "$ld" ] && [ -n "$la" ] && [ -n "$lae" ] && [ -n "$ls_" ] && [ -n "$lpe" ] && [ -n "$lp" ] && [ -n "$lb" ] && [ -n "$le" ] \
        && [ "$ld" -lt "$la" ] && [ "$lae" -lt "$ls_" ] && [ "$lpe" -lt "$lp" ] && [ "$lp" -lt "$lb" ] && [ "$lb" -lt "$le" ] && echo 0 || echo 1)" "out of order"

echo "test-install-sshchoice: $pass passed, $fail failed"
[ "$pass" -eq 0 ] && { echo "test-install-sshchoice: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
