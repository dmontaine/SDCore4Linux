#!/bin/bash
#
# test-install-keepaccess.sh - an upgrade keeps access from other computers as it was (owner, 14 Nov 2026: "those questions should not be asked during an
# upgrade if the config file has been saved.  If closed they stay closed, if open they stay open").  Three blocks:
#   installsdcore.sh ACCESS-ASK  the two questions, skipped when /home/sd/sd.conf (the saved configuration) is there
#   installsdcore.sh API-KEEP    the API opened again from the uninstaller's note /home/sd/api-access.saved
#   deletesdcore.sh  API-SAVE    the note written when the configuration is kept and the API listens for other computers; REMOTE.API's drop-in
#                                removed when the configuration is deleted
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-keepaccess.sh
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-keepaccess.sh --selftest
#   INSTALLER=<copy> DELETER=<copy> bash .../test-install-keepaccess.sh      (what --selftest uses)
#
# FREE CHECK: no install, no sudo (a function), no systemd (systemctl a stub printing a given Listen).  /home/sd/ and /etc/systemd/system/ in a block
# become scratch directories; each block runs under its script's own set and IFS lines.
#
#   A1  no saved sd.conf: both menus asked (S.315, 29 Nov 26: two numbered menus; test-install-sshchoice.sh holds their answers); only 3 turns allow_* on
#   A2  a saved sd.conf: neither asked, keep_access=y, ssh kept, the API local, allow_ssh and allow_api stay n, and it says access is kept
#   K1  keep_access with a root-owned plain note saying open: allow_api=y, api_choice=remote and it says so; the note is gone
#   K1b (S.315) the same note saying off: api_choice=none, allow_api n, and it says the API is kept off; the note is gone
#   K2  a note not root's, a link, another word, or keep_access=n: allow_api unchanged; the note is gone either way
#   D7  (S.315) configuration kept, the socket inactive AND disabled (remote.api off, or "no API"): the note says off, mode 600
#   D1  configuration kept, the API listening on 0.0.0.0:4247 (or [::]:4247): the note says open, mode 600
#   D2  configuration kept, the API on 127.0.0.1 only: no note; a stale note is removed
#   D3  configuration deleted: no note, and REMOTE.API's drop-in is removed (with its directory when empty)
#   D4  (S.312, 23 Nov 26) configuration kept, the socket INACTIVE though its drop-in names 0.0.0.0 (and, since S.315, still enabled): no note
#   D5  configuration kept: the drop-in is removed as well;  D6  kept, active and open: the note says open and the drop-in still goes
#   K4  (S.312) the installer removes a drop-in an earlier uninstall left
#   W   order: ACCESS-ASK before the first sudo of the installer; API-KEEP before the API bind block and before sd.conf is restored;
#       API-SAVE after the configuration question and before the firewall rule is removed
# ANCHORED ON THE VARIABLES the blocks set and the files on disk.

HERE="$(cd "$(dirname "$0")" && pwd)"
THIS="$HERE/$(basename "$0")"
TREE="$(cd "$HERE/../../.." && pwd)"
INST="${INSTALLER:-$TREE/installsdcore.sh}"
DEL="${DELETER:-$TREE/deletesdcore.sh}"

if [ "${1:-}" = "--selftest" ]; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  caught=0; missed=0; total=0
  mut() {   # name, which (inst|del), sed expression
    local f="$T/$1.sh" src; [ "$2" = inst ] && src="$TREE/installsdcore.sh" || src="$TREE/deletesdcore.sh"
    total=$((total+1)); sed -e "$3" "$src" > "$f"
    if cmp -s "$src" "$f"; then echo "  [MISSED] $1: the mutation changed nothing"; missed=$((missed+1)); return; fi
    if [ "$2" = inst ]; then INSTALLER="$f" bash "$THIS" > "$T/$1.out" 2>&1; else DELETER="$f" bash "$THIS" > "$T/$1.out" 2>&1; fi
    if [ $? -ne 0 ]; then echo "  [caught] $1"; caught=$((caught+1)); else echo "  [MISSED] $1: the check still passed"; missed=$((missed+1)); fi
  }
  echo "selftest: the real scripts first (must pass), then mutants (each must not)"
  bash "$THIS" > "$T/real.out" 2>&1 || { echo "  [FAIL] the real scripts do not pass:"; tail -8 "$T/real.out"; exit 1; }
  echo "  [ok] the real scripts pass"
  A='/^# ACCESS-ASK-BEGIN/,/^# ACCESS-ASK-END/'; K='/^# API-KEEP-BEGIN/,/^# API-KEEP-END/'; S='/^# API-SAVE-BEGIN/,/^# API-SAVE-END/'
  mut asked-on-upgrade     inst "$A s/^if \[ -f \/home\/sd\/sd.conf \] || \[ \"\${upgrade_over:-0}\" -eq 1 \]; then/if false; then/"   # S.295: the line has had the upgrade_over test since S.282
  mut upgrade-opens-ssh    inst "$A s/^    keep_access=y$/    keep_access=y; allow_ssh=y/"
  mut any-answer-opens     inst "$A s/^            2 ) api_choice=local; break;;/            2 ) api_choice=remote; break;;/"   # S.315: the menu's local answer
  mut upgrade-api-off      inst "$A s/^    api_choice=local$/    api_choice=none/"                                             # S.315: no note is local, not off
  mut note-without-keep    inst "$K s/^if \[ \"\$keep_access\" = y \] \&\& /if /"
  mut note-any-owner       inst "$K s/ = 0 \]; then$/ != x ]; then/"
  mut note-any-word        inst "$K s/ = open \]; then$/ != x ]; then/"
  mut off-note-ignored     inst "$K s/^elif \[ \"\$api_note\" = off \]; then$/elif false; then/"                          # S.315
  mut save-no-off          del  "$S s/^    if \[ -z \"\$api_listen\" \] \&\& /    if false \&\& /"                        # S.315
  mut save-off-if-enabled  del  "$S s/ = disabled \]; then$/ != x ]; then/"                                                  # S.315
  mut note-kept            inst "$K{/^sudo rm -f \/home\/sd\/api-access.saved$/d}"
  mut keep-after-bind      inst "/^# API-KEEP-BEGIN/,/^# API-KEEP-END/d"
  mut save-when-deleted    del  "$S s/^if \[ \"\$conf_deleted\" = no \]; then$/if true; then/"
  mut save-any-listen      del  "$S s/        \*\" 0.0.0.0:4247 \"\*|\*\" \[::\]:4247 \"\*|\*\" \*:4247 \"\*)/        *)/"
  mut save-world-readable  del  "$S s/chmod 600/chmod 644/"
  mut stale-note-kept      del  "$S{/^sudo rm -f \"\$acct_path\/api-access.saved\"$/d}"
  mut dropin-kept          del  "$S{/sd-remote-api.conf$/{/rm -f/d}}"
  mut save-after-firewall  del  "/^# API-SAVE-BEGIN/,/^# API-SAVE-END/d"
  mut save-ignores-active  del  "$S s/= active \]; then$/!= xx ]; then/"                  # S.312
  mut dropin-only-deleted  del  "$S s/^if sudo test -e \/etc\/systemd\/system\/sdclient.socket.d\/sd-remote-api.conf ||/if [ \"\$conf_deleted\" = yes ] \&\& { sudo test -e \/etc\/systemd\/system\/sdclient.socket.d\/sd-remote-api.conf; } ||/"
  mut install-keeps-dropin inst "$K{/sd-remote-api.conf$/{/rm -f/d}}"
  echo "selftest: $caught of $total mutants caught, $missed missed"
  [ "$missed" -eq 0 ]; exit $?
fi

cut_block() { awk -v b="# $2-BEGIN" -v e="# $2-END" '$0 == b {f=1; next} $0 == e {f=0} f {print}' "$1"; }
ASK=$(cut_block "$INST" ACCESS-ASK); KEEP=$(cut_block "$INST" API-KEEP); SAVE=$(cut_block "$DEL" API-SAVE)
IOPTS=$(grep -E '^(set -|IFS=)' "$INST" | head -2); DOPTS=$(grep -E '^(set -|IFS=)' "$DEL" | head -2)
echo "installer : $INST"; echo "deleter   : $DEL"
for b in ASK KEEP SAVE; do [ -z "${!b}" ] && { echo "test-install-keepaccess: CANNOT RUN - no $b block"; exit 2; }; done
[ -z "$IOPTS" ] || [ -z "$DOPTS" ] && { echo "test-install-keepaccess: CANNOT RUN - no set line"; exit 2; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
H="$T/home"; E="$T/etc"; mkdir -p "$H" "$E/sdclient.socket.d"
pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  [PASS] $1"; else fail=$((fail+1)); echo "  [FAIL] $1   <- $3"; fi; }
sub() { local b="${1//\/home\/sd\//$H/}"; b="${b//\/etc\/systemd\/system\//$E/}"; printf '%s' "$b"; }

run_ask() {   # input
  printf '%s' "$1" | OPTS="$IOPTS" BLK="$(sub "$ASK")" bash -c '
      eval "$OPTS"; YELLOW=""; NC=""; sd_api_port=4247
      read() { [ "${2:-}" = -p ] && echo "PROMPT: $3"; builtin read "$@"; }
      sshd_installed() { return 1; }   # S.315: no ssh server here, so the ssh menu has its three options
      eval "$BLK"; echo "KEEP=$keep_access SSH=$allow_ssh API=$allow_api SC=$ssh_choice AC=$api_choice"' 2>&1
}
run_keep() {   # keep owner
  OPTS="$IOPTS" BLK="$(sub "$KEEP")" KA="$1" OWN="$2" bash -c '
      eval "$OPTS"; keep_access=$KA; allow_api=n; api_choice=local
      sudo() { if [ "$1" = stat ]; then echo "$OWN"; else "$@"; fi; }
      restore_warn() { echo "RESTORE-WARN: $1 | $2"; }   # S.292: what the block collects for the closing red block
      eval "$BLK"; echo "API=$allow_api AC=$api_choice"' 2>&1
}
run_save() {   # conf_deleted listen [active] [enabled]
  OPTS="$DOPTS" BLK="$(sub "$SAVE")" CD="$1" LISTEN="$2" ACTIVE="${3:-active}" ENABLED="${4:-enabled}" AP="$H" bash -c '
      eval "$OPTS"; conf_deleted=$CD; acct_path=$AP
      sudo() { "$@"; }
      restore_warn() { echo "RESTORE-WARN: $1 | $2"; }   # S.292 (the failure branch of the save collects a record)
      systemctl() { case "$1" in is-active) printf "%s\n" "$ACTIVE";; is-enabled) printf "%s\n" "$ENABLED";; *) printf "%s\n" "$LISTEN";; esac; }   # S.312, S.315
      eval "$BLK"; echo REACHED-END' 2>&1
}

# A1 / A2
rm -f "$H/sd.conf"; bad=""
o=$(run_ask "3"$'\n'"3"$'\n'); [[ "$o" == *"KEEP=n SSH=y API=y SC=remote AC=remote"* ]] || bad="$bad 33"
o=$(run_ask $'\n'$'\n'); [[ "$o" == *"KEEP=n SSH=n API=n SC=none AC=none"* ]] || bad="$bad enter"
o=$(run_ask "2"$'\n'"2"$'\n'); [[ "$o" == *"KEEP=n SSH=n API=n SC=local AC=local"* ]] || bad="$bad 22"
o=$(run_ask "y"$'\n'"yes"$'\n'); [[ "$o" == *"KEEP=n SSH=n API=n SC=none AC=none"* ]] || bad="$bad y-yes"   # the old y/N answers open nothing now
o=$(run_ask ""); [[ "$o" == *"KEEP=n SSH=n API=n SC=none AC=none"* ]] || bad="$bad ended"
np=$(printf '%s' "$(run_ask $'\n'$'\n')" | grep -c '^PROMPT: Choose ')
row "A1 no saved configuration: both menus asked, only 3 (local and remote) turns allow_ssh / allow_api on" "$([ -z "$bad" ] && [ "$np" = 2 ] && echo 0 || echo 1)" "wrong for:$bad prompts=$np"
: > "$H/sd.conf"; o=$(run_ask "3"$'\n'"3"$'\n')
row "A2 a saved configuration: nothing asked, access kept (ssh kept, the API local until API-KEEP), ssh and the API not switched on" \
    "$([[ "$o" == *"KEEP=y SSH=n API=n SC=kept AC=local"* && "$o" == *"kept as it was"* && "$o" != *PROMPT:* ]] && echo 0 || echo 1)" "$o"
rm -f "$H/sd.conf"

# K1 / K2
N="$H/api-access.saved"
echo open > "$N"; o=$(run_keep y 0)
row "K1 keep + a root-owned note saying open: allow_api=y, said, note gone, and NOTHING collected for the red block" "$([[ "$o" == *"API=y AC=remote"* && "$o" == *"kept open"* && "$o" != *RESTORE-WARN* ]] && [ ! -e "$N" ] && echo 0 || echo 1)" "$o"
echo off > "$N"; o=$(run_keep y 0)
row "K1b (S.315) keep + a root-owned note saying off: the API kept off (api_choice=none, allow_api n), said, note gone, nothing collected" "$([[ "$o" == *"API=n AC=none"* && "$o" == *"kept off"* && "$o" != *RESTORE-WARN* ]] && [ ! -e "$N" ] && echo 0 || echo 1)" "$o"
echo off > "$N"; o=$(run_keep y 1000); bad=""; [[ "$o" == *"API=n AC=local"* && "$o" == *"RESTORE-WARN: "* ]] || bad="$bad off-not-root"
echo off > "$N"; o=$(run_keep n 0); [[ "$o" == *"AC=local"* ]] || bad="$bad off-no-keep"
row "K1c (S.315) an off note not root's, or with no upgrade: not taken (the API stays as chosen) and the untrusted one is collected" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad $o"
bad=""
echo open > "$N"; o=$(run_keep y 1000); { [[ "$o" == *"API=n"* ]] && [ ! -e "$N" ]; } || bad="$bad not-root"; [[ "$o" == *"RESTORE-WARN: "*"| remote.api on"* ]] || bad="$bad not-root-silent"
rm -f "$N" "$T/tgt"; echo open > "$T/tgt"; ln -s "$T/tgt" "$N"; o=$(run_keep y 0); { [[ "$o" == *"API=n"* ]] && [ ! -L "$N" ]; } || bad="$bad link"; [[ "$o" == *"RESTORE-WARN: "*"| remote.api on"* ]] || bad="$bad link-silent"
echo opened > "$N"; o=$(run_keep y 0); { [[ "$o" == *"API=n"* ]] && [ ! -e "$N" ]; } || bad="$bad other-word"; [[ "$o" == *"RESTORE-WARN: "*"| remote.api on"* ]] || bad="$bad other-word-silent"
echo open > "$N"; o=$(run_keep n 0); { [[ "$o" == *"API=n"* ]] && [ ! -e "$N" ]; } || bad="$bad no-keep"; [[ "$o" == *"RESTORE-WARN: "*"| remote.api on"* ]] || bad="$bad no-keep-silent"
row "K2 a note not root's, a link, another word, or no upgrade: the API not opened; the note gone; and each is COLLECTED for the red block with 'remote.api on' (S.292: it used to be silent)" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad"
rm -f "$N"; o=$(run_keep y 0)
row "K3 no note at all: nothing collected (a fresh install is not warned about a note that never was)" "$([[ "$o" != *RESTORE-WARN* && "$o" == *"API=n"* ]] && echo 0 || echo 1)" "$o"
mkdir -p "$E/sdclient.socket.d"; printf '[Socket]\nListenStream=0.0.0.0:4247\n' > "$E/sdclient.socket.d/sd-remote-api.conf"; rm -f "$N"; o=$(run_keep y 0)
row "K4 (S.312) a REMOTE.API drop-in left by an earlier install: removed with its empty directory, and said" \
    "$([ ! -e "$E/sdclient.socket.d/sd-remote-api.conf" ] && [ ! -d "$E/sdclient.socket.d" ] && [[ "$o" == *"Removed an earlier API listener setting"* ]] && echo 0 || echo 1)" "$o"
mkdir -p "$E/sdclient.socket.d"

# D1-D3
bad=""
for l in "/run/sd.sock (Stream)"$'\n'"0.0.0.0:4247 (Stream)" "[::]:4247 (Stream)"; do
  rm -f "$N"; o=$(run_save no "$l"); { [ "$(cat "$N" 2>/dev/null)" = open ] && [ "$(stat -c %a "$N")" = 600 ] && [[ "$o" == *REACHED-END* ]]; } || bad="$bad [$l]"
done
row "D1 kept + listening for other computers: note says open, mode 600" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad"
echo open > "$N"; o=$(run_save no "/run/sd.sock (Stream)"$'\n'"127.0.0.1:4247 (Stream)")
row "D2 kept + local only: no note (a stale one removed)" "$([ ! -e "$N" ] && [[ "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"
echo open > "$N"; echo '[Socket]' > "$E/sdclient.socket.d/sd-remote-api.conf"; o=$(run_save yes "0.0.0.0:4247 (Stream)")
row "D3 configuration deleted: no note, REMOTE.API's drop-in and its empty directory removed" \
    "$([ ! -e "$N" ] && [ ! -e "$E/sdclient.socket.d/sd-remote-api.conf" ] && [ ! -d "$E/sdclient.socket.d" ] && [[ "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"
mkdir -p "$E/sdclient.socket.d"; echo '[Socket]' > "$E/sdclient.socket.d/sd-remote-api.conf"; rm -f "$N"
o=$(run_save no "/run/sd.sock (Stream)"$'\n'"0.0.0.0:4247 (Stream)" inactive)
row "D4 (S.312) kept + the socket inactive but enabled, its drop-in still naming 0.0.0.0: NO open note, so a reinstall does not open it" \
    "$([ ! -e "$N" ] && [[ "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "note: $(cat "$N" 2>/dev/null) | $o"
row "D5 (S.312) kept configuration: REMOTE.API's drop-in removed too (it outlived a keep uninstall and overrode the reinstall's local unit)" \
    "$([ ! -e "$E/sdclient.socket.d/sd-remote-api.conf" ] && [ ! -d "$E/sdclient.socket.d" ] && echo 0 || echo 1)" "$(ls -A "$E/sdclient.socket.d" 2>&1)"
mkdir -p "$E/sdclient.socket.d"; echo '[Socket]' > "$E/sdclient.socket.d/sd-remote-api.conf"; rm -f "$N"
o=$(run_save no "/run/sd.sock (Stream)"$'\n'"0.0.0.0:4247 (Stream)")
row "D6 (S.312) kept + active and open: the note says open AND the drop-in is removed (the note carries it; the installer opens the unit itself)" \
    "$([ "$(cat "$N" 2>/dev/null)" = open ] && [ ! -e "$E/sdclient.socket.d/sd-remote-api.conf" ] && echo 0 || echo 1)" "$o"
mkdir -p "$E/sdclient.socket.d"
rm -f "$N"; o=$(run_save no "/run/sd.sock (Stream)"$'\n'"127.0.0.1:4247 (Stream)" inactive disabled)
row "D7 (S.315) kept + the socket inactive AND disabled (remote.api off, or an install that chose no API): the note says off, mode 600, and it is said" \
    "$([ "$(cat "$N" 2>/dev/null)" = off ] && [ "$(stat -c %a "$N")" = 600 ] && [[ "$o" == *"next install keeps it off"* && "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "note: $(cat "$N" 2>/dev/null) | $o"
rm -f "$N"; o=$(run_save yes "/run/sd.sock (Stream)" inactive disabled)
row "D8 (S.315) the configuration deleted: no off note either" "$([ ! -e "$N" ] && [[ "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "note: $(cat "$N" 2>/dev/null) | $o"
mkdir -p "$E/sdclient.socket.d"

# W
ln_() { grep -n -m1 -E "$2" "$1" | cut -d: -f1; }
la=$(ln_ "$INST" '^# ACCESS-ASK-END'); ls_=$(ln_ "$INST" '^if ! sudo -v'); lk=$(ln_ "$INST" '^# API-KEEP-END'); lb=$(ln_ "$INST" 'Allowing API access from other computers')
lc=$(ln_ "$INST" '^    sudo mv /home/sd/sd.conf /etc'); lq=$(ln_ "$DEL" '^read -r -p "Keep your existing configuration'); lv=$(ln_ "$DEL" '^# API-SAVE-BEGIN'); lf=$(ln_ "$DEL" 'ufw delete allow 4247/tcp')
echo "  W lines: ask-end=$la first-sudo=$ls_ keep-end=$lk bind=$lb conf-restore=$lc | conf-q=$lq save=$lv fw-remove=$lf"
row "W the blocks are in order" "$([ -n "$la$ls_$lk$lb$lc$lq$lv$lf" ] && [ "$la" -lt "$ls_" ] && [ "$lk" -lt "$lb" ] && [ "$lk" -lt "$lc" ] && [ "$lq" -lt "$lv" ] && [ "$lv" -lt "$lf" ] && echo 0 || echo 1)" "out of order"

echo "test-install-keepaccess: $pass passed, $fail failed"
[ "$pass" -eq 0 ] && { echo "test-install-keepaccess: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
