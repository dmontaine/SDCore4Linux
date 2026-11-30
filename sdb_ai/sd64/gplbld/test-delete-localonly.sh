#!/bin/bash
#
# test-delete-localonly.sh - deletesdcore.sh LEAVES the local-only drop-in an install wrote for an ssh server it added (S.315, 30 Nov 2026; owner, 30 Nov
# 2026, on local-only ssh: "Yes, like Windows").  The server stays installed, so taking the file out would open it to other computers on the way out; SD
# Core for Windows' uninstaller leaves its 127.0.0.1 rule for the same reason ("an uninstaller must not open a network port on a machine on its way out").
# The installer's half is test-install-sshchoice.sh, the helper's test-ssh-forcecommand.py.
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-delete-localonly.sh
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-delete-localonly.sh --selftest
#   DELETER=<a copy of deletesdcore.sh> bash .../test-delete-localonly.sh      (what --selftest uses)
#
# FREE CHECK: no sudo (a function here), no sshd.  The text between "# LOCAL-ONLY-KEEP-BEGIN" and "# LOCAL-ONLY-KEEP-END" is cut out of the script, the
# drop-in's path is rewritten to a scratch file, and it runs under the script's OWN "set" and "IFS" lines.
#
#   L1  the drop-in is there: it is still there after the block, and the script says it was kept and how to open the server
#   L2  no drop-in: the block says nothing and makes none
#   S   static: nothing in deletesdcore.sh removes zz-sd-local-only.conf (only the printed advice names rm), and the markers occur once
# ANCHORED ON THE FILE ON DISK, then on the words printed.

HERE="$(cd "$(dirname "$0")" && pwd)"
THIS="$HERE/$(basename "$0")"
DEL="${DELETER:-$(cd "$HERE/../../.." && pwd)/deletesdcore.sh}"

if [ "${1:-}" = "--selftest" ]; then
  REAL="$(cd "$HERE/../../.." && pwd)/deletesdcore.sh"
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  caught=0; missed=0; total=0
  B='/^# LOCAL-ONLY-KEEP-BEGIN/,/^# LOCAL-ONLY-KEEP-END/'
  mutant() {   # name, sed expression
    local name="$1" expr="$2" f="$T/$1.sh" rc
    total=$((total+1))
    sed -e "$expr" "$REAL" > "$f"
    if cmp -s "$REAL" "$f"; then echo "  [MISSED] $name: the mutation changed nothing"; missed=$((missed+1)); return; fi
    DELETER="$f" bash "$THIS" > "$T/$name.out" 2>&1; rc=$?
    if [ "$rc" -ne 0 ]; then echo "  [caught] $name (exit $rc)"; caught=$((caught+1))
    else echo "  [MISSED] $name: the check still passed"; missed=$((missed+1)); fi
  }
  echo "selftest: the real script first (must pass), then mutants (each must not)"
  bash "$THIS" > "$T/real.out" 2>&1 || { echo "  [FAIL] the real script does not pass:"; tail -6 "$T/real.out"; exit 1; }
  echo "  [ok] the real script passes"
  mutant removes-dropin    "$B s/^if sudo test -f \/etc\/ssh\/sshd_config.d\/zz-sd-local-only.conf; then/if sudo rm -f \/etc\/ssh\/sshd_config.d\/zz-sd-local-only.conf; then/"
  mutant says-nothing      "$B{/^    echo \"Kept: /d}"
  mutant no-way-to-open    "$B{/To let other computers reach it/d}"
  mutant removed-elsewhere "/^# LOCAL-ONLY-KEEP-BEGIN/i sudo rm -f /etc/ssh/sshd_config.d/zz-sd-local-only.conf"
  echo "selftest: $caught of $total mutants caught, $missed missed"
  [ "$missed" -eq 0 ]; exit $?
fi

blk=$(awk '$0 == "# LOCAL-ONLY-KEEP-BEGIN" {f=1; next} $0 == "# LOCAL-ONLY-KEEP-END" {f=0} f {print}' "$DEL")
opts=$(grep -E '^(set -|IFS=)' "$DEL" | head -2)
echo "deleter : $DEL"
[ -n "$blk" ] || { echo "test-delete-localonly: CANNOT RUN - no LOCAL-ONLY-KEEP block"; exit 2; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  [PASS] $1"; else fail=$((fail+1)); echo "  [FAIL] $1   <- $3"; fi; }
F="$T/zz-sd-local-only.conf"
body="${blk//\/etc\/ssh\/sshd_config.d\/zz-sd-local-only.conf/$F}"
run() { OPTS="$opts" BLK="$body" bash -c 'eval "$OPTS"; sudo() { "$@"; }; eval "$BLK"; echo "END"' 2>&1; }

printf 'ListenAddress 127.0.0.1\nListenAddress ::1\n' > "$F"
o=$(run)
row "L1 the drop-in is there: still there afterwards; said kept, with the way to open the server" \
    "$([ -f "$F" ] && [[ "$o" == *"Kept: the ssh server SD installed still listens on this computer only"* && "$o" == *"To let other computers reach it:"* && "$o" == *END* ]] && echo 0 || echo 1)" "file: $(ls "$F" 2>&1) out: $o"
rm -f "$F"
o=$(run)
row "L2 no drop-in: nothing said, none made" "$([ ! -e "$F" ] && [ "$o" = END ] && echo 0 || echo 1)" "out: $o"

code=$(grep -v -E '^ *(#|echo )' "$DEL")
rms=$(printf '%s\n' "$code" | grep -E 'zz-sd-local-only' | grep -E '\brm\b|ssh-forcecommand --not-local-only' || true)
nb=$(grep -c -x '# LOCAL-ONLY-KEEP-BEGIN' "$DEL"); ne=$(grep -c -x '# LOCAL-ONLY-KEEP-END' "$DEL")
row "S nothing in deletesdcore.sh removes zz-sd-local-only.conf; the markers occur once" \
    "$([ -z "$rms" ] && [ "$nb" = 1 ] && [ "$ne" = 1 ] && echo 0 || echo 1)" "removes: $rms markers $nb/$ne"

echo "test-delete-localonly: $pass passed, $fail failed"
[ $((pass+fail)) -eq 0 ] && { echo "test-delete-localonly: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
