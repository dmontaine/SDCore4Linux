#!/bin/bash
#
# test-install-confirm.sh - installsdcore.sh confirms AFTER its questions, below a summary of the answers, default NO (S.316; owner, 30 Nov
# 2026, approving "have both Linux installers confirm after a summary of your answers, default no ... It also matches Windows, whose Ready
# page lists the choices before Install": "your recommendations are fine").  The CONFIRM block, cut between its markers.
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-confirm.sh
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-confirm.sh --selftest
#   INSTALLER=<copy of the installer> bash .../test-install-confirm.sh                     (what --selftest uses)
#
# FREE CHECK: no install, no sudo.  The block runs under the installer's own set and IFS lines with the answers in variables and the
# confirmation on stdin.  Exit 0 every row passed, 1 a row failed, 2 it could not run.
#
#   A  only y or yes goes on; Enter, n, no, maybe and an input that ends stop the install with "Not installed: nothing was changed." (exit 0)
#   B  the summary names each answer: ssh (no server / local only / local and remote / kept), the API (none / local / remote / kept), the
#      gates (open / closed / an existing account keeps its own), and where sessions start
#   C  the prompt is "Continue? (y/N)"; the installer asks it exactly once; it comes after START-ASK-END and before the first sudo
# ANCHORED ON what the block printed and whether it reached the line after it.

HERE="$(cd "$(dirname "$0")" && pwd)"
THIS="$HERE/$(basename "$0")"
TREE="$(cd "$HERE/../../.." && pwd)"
INST="${INSTALLER:-$TREE/installsdcore.sh}"

if [ "${1:-}" = "--selftest" ]; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  caught=0; missed=0; total=0
  B='/^# CONFIRM-BEGIN/,/^# CONFIRM-END/'
  mutant() {
    local f="$T/$1.sh"; total=$((total+1))
    sed -e "$2" "$TREE/installsdcore.sh" > "$f"
    if cmp -s "$TREE/installsdcore.sh" "$f"; then echo "  [MISSED] $1: the mutation changed nothing"; missed=$((missed+1)); return; fi
    if INSTALLER="$f" bash "$THIS" > "$T/$1.out" 2>&1; then echo "  [MISSED] $1: the check still passed"; missed=$((missed+1))
    else echo "  [caught] $1"; caught=$((caught+1)); fi
  }
  echo "selftest: the real installer first (must pass), then mutants (each must not)"
  bash "$THIS" > "$T/real.out" 2>&1 || { echo "  [FAIL] the real installer does not pass:"; tail -8 "$T/real.out"; exit 1; }
  echo "  [ok] the real installer passes"
  mutant enter-goes-on        "$B s/    \* ) echo \"Not installed: nothing was changed.\"; exit 0 ;;/    * ) echo ;;/"
  mutant prompt-default-yes   "$B s|Continue? (y/N)|Continue? (Y/n)|"
  mutant no-ssh-line          "$B s/^    none)   echo \"  ssh access   : no ssh server\" ;;$/    none)   : ;;/"
  mutant gates-wrong          "$B s/every gate open for/every gate closed for/"
  mutant early-continue-back  '/^# Remote-access prompts (owner, 10 Sep 2026/i read -r -p "Continue? (y/N) " yn0'
  mutant invalid-taken-as-no  "$B s/        \* ) echo \"Please answer y or n.\" ;;/        * ) break ;;/"
  echo "selftest: $caught of $total mutants caught, $missed missed"
  [ "$missed" -eq 0 ]
  exit $?
fi

BLK=$(awk '$0 == "# CONFIRM-BEGIN" {f=1; next} $0 == "# CONFIRM-END" {f=0} f {print}' "$INST")
OPTS=$(grep -m1 -E '^set -' "$INST"; grep -m1 -E '^IFS=' "$INST")
echo "installer : $INST"
[ -z "$BLK" ] && { echo "test-install-confirm: CANNOT RUN - no CONFIRM block"; exit 2; }
case "$OPTS" in *IFS=*) ;; *) echo "test-install-confirm: CANNOT RUN - no set or IFS line"; exit 2 ;; esac

pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  [PASS] $1"; else fail=$((fail+1)); echo "  [FAIL] $1   <- $3"; fi; }

run() {   # input ssh_choice api_choice keep_access open_gates start_choice account-exists(0|1)
  local d; d=$(mktemp -d)
  [ "$7" = 1 ] && mkdir -p "$d/user_accounts/don"
  printf '%s' "$1" | OPTS="$OPTS" BLK="${BLK//\/home\/sd\//$d\/}" SC="$2" AC="$3" KA="$4" OG="$5" ST="$6" bash -c '
      eval "$OPTS"
      ssh_choice=$SC; api_choice=$AC; keep_access=$KA; open_gates=$OG; start_choice=$ST; tuser=don; tuser_lc=don; sd_api_port=4247
      eval "$BLK"
      echo "REACHED-AFTER"' 2>&1
  rm -rf "$d"
}

bad=""
for a in y Y yes YES; do out=$(run "$a"$'\n' none none n n menu 0); [[ "$out" == *REACHED-AFTER* ]] || bad="$bad '$a'"; done
for a in "" n no maybe; do out=$(run "$a"$'\n' none none n n menu 0); [[ "$out" != *REACHED-AFTER* && "$out" == *"Not installed: nothing was changed."* ]] || bad="$bad '$a'"; done
out=$(run "" none none n n menu 0); [[ "$out" != *REACHED-AFTER* ]] || bad="$bad ended"
row "A only y or yes goes on; Enter, n, no and an ended input stop it, saying nothing was changed; maybe then the input ends stops it" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad"
# 30 Nov 26 (owner, relayed by SD Core for Windows: "ask again on an invalid entry"): x and maybe are asked again; the y after them counts
out=$(run $'x\nmaybe\ny\n' none none n n menu 0)
row "D an invalid answer is asked again: x, maybe, then y goes on ('Please answer y or n.' twice)" \
    "$([[ "$out" == *REACHED-AFTER* ]] && [ "$(printf '%s\n' "$out" | grep -c 'Please answer y or n\.')" = 2 ] && echo 0 || echo 1)" "$out"

bad=""
o=$(run $'y\n' none none n n menu 0)
[[ "$o" == *"ssh access   : no ssh server"* && "$o" == *"API access   : no API"* && "$o" == *"closed for don's account"* && "$o" == *"start at the home screen"* ]] || bad="$bad tightest"
o=$(run $'y\n' local local n y terminal 0)
[[ "$o" == *"local ssh access only"* && "$o" == *"local API access only (port 4247)"* && "$o" == *"every gate open for don's account"* && "$o" == *"start at the command prompt"* ]] || bad="$bad local"
o=$(run $'y\n' remote remote n n menu 0)
[[ "$o" == *"local and remote ssh access"* && "$o" == *"local and remote API access (port 4247)"* ]] || bad="$bad remote"
o=$(run $'y\n' kept local y n menu 1)
[[ "$o" == *"ssh access   : kept as it was"* && "$o" == *"API access   : kept as it was"* && "$o" == *"account exists and keeps its own"* ]] || bad="$bad kept"
row "B the summary names every answer (tightest, local, remote, kept)" "$([ -z "$bad" ] && echo 0 || echo 1)" "wrong for:$bad"

code() { grep -n -E '^[[:space:]]*[^#[:space:]]' "$INST"; }
nq=$(code | grep -c 'read -r -p "Continue? (y/N) "')
L_START=$(grep -n '^# START-ASK-END$' "$INST" | cut -d: -f1)
L_CONF=$(grep -n '^# CONFIRM-BEGIN$' "$INST" | cut -d: -f1)
# The first privileged step that RUNS is "if ! sudo -v; then" (installsdcore.sh, "A CALLER WHO CANNOT SUDO IS REFUSED HERE"): every sudo above
# it is inside a function defined there and called later, or in the text "you must have sudo installed".
L_SUDO=$(grep -n -E '^if ! sudo -v; then$' "$INST" | head -1 | cut -d: -f1)
row "C one 'Continue? (y/N)' in the installer, after START-ASK-END (${L_START:-?}) and before the first privileged step, sudo -v (${L_SUDO:-?})" \
    "$([ "$nq" = 1 ] && [ -n "$L_START" ] && [ -n "$L_CONF" ] && [ -n "$L_SUDO" ] && [ "$L_CONF" -gt "$L_START" ] && [ "$L_CONF" -lt "$L_SUDO" ] && echo 0 || echo 1)" \
    "prompts=$nq start=$L_START confirm=$L_CONF sudo=$L_SUDO"

echo "test-install-confirm: $pass passed, $fail failed"
[ "$pass" -eq 0 ] && { echo "test-install-confirm: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
