#!/bin/bash
#
# test-install-fwzones.sh - S.333 (owner, 3 Dec 2026: "Every zone, as Windows"): with firewalld the installer puts SD's rule into EVERY ACTIVE zone and
# records each zone it added it to; the uninstaller takes it out of exactly those; an upgrade puts the API back only in the zones it was still open in,
# so a zone the administrator closed by hand stays closed (the owner's question of 3 Dec: can an admin lock zones back down after SD opened them?).
#
#   installsdcore.sh FW-ZONES          fwd_allow_zones and its helpers
#   installsdcore.sh API-KEEP          the "zones:" line of /home/sd/api-access.saved
#   deletesdcore.sh  FW-ZONES-DELETE   the removal by the record, and the note's "zones:" line
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-install-fwzones.sh
#
# FREE CHECK: no install, no sudo (a function), no firewalld (gplbld/fake-firewalld.sh as firewall-cmd and firewall-offline-cmd, zone by zone, on a
# scratch state directory).  /etc/sdcore and /home/sd become scratch directories.  Each block runs under its own script's set line.
#
#   I1  two active zones, neither admitting 4247/tcp: added to both, runtime and saved, both recorded
#   I2  a zone whose target is ACCEPT and a zone that already lists the port: nothing added there, neither recorded
#   I3  the upgrade form (a zone list): only the listed zone gets it; another active zone, closed by hand, stays closed and unrecorded
#   I4  firewalld stopped: the default zone's saved set gets it, recorded, and the fallback is said
#   I5  firewalld running with no active zone: the default zone, said
#   D1  configuration KEPT (S.336, owner 3 Dec 2026: "all settings should be kept on all four versions when keep is chosen"): the rule stays in the
#       recorded zones it is in, said; a recorded zone closed by hand is said and left; the record keeps its lines; the note gets "zones: public"
#   D1d configuration deleted: removed from the recorded zones only (runtime and saved); a zone with its own 4247 entry SD did not add is untouched;
#       the 4247 lines leave the record and the 22/tcp lines stay
#   U2, U2d  (ufw) SD's plain rule: kept with the configuration, removed with it
#   D2  no record at all (an install before S.333): the default zone's exact entry is removed, as before
#   K1  API-KEEP reads the "zones:" line: api_zones_kept=y and the zones; a note with no such line leaves every active zone (api_zones_kept unset)
#   K2, K3, U1, U2  the same for ufw, narrowed by ADDRESS (owner, 3 Dec 2026: the narrowing "available and documented ... for each of the four
#       versions"): the uninstaller notes "ufw: narrowed" when ufw had no rule for every address, removes nothing of the administrator's, and the
#       installer then adds no rule for every address (api_fw_narrowed set before any fw_allow in the bind block)
# Each row was made to fail once by hand by taking out the code it holds (3 Dec 26).

HERE="$(cd "$(dirname "$0")" && pwd)"
TREE="$(cd "$HERE/../../.." && pwd)"
INST="${INSTALLER:-$TREE/installsdcore.sh}"
DEL="${DELETER:-$TREE/deletesdcore.sh}"
FAKE="$HERE/fake-firewalld.sh"

cut_block() { awk -v b="# $2-BEGIN" -v e="# $2-END" '{ t = $0; sub(/^[ \t]+/, "", t) } t == b { f = 1; next } t == e { f = 0 } f { print }' "$1"; }
ZONES=$(cut_block "$INST" FW-ZONES); KEEP=$(cut_block "$INST" API-KEEP); DZ=$(cut_block "$DEL" FW-ZONES-DELETE)
# The set AND the IFS line of each script (3 Dec 26, S.342): run with the set line alone, I2 and I3 passed while the real installer, under
# IFS=$'\n\t', ran "$saved --query-port" as ONE command word (so no zone ever "already admitted" a port) and kept " public home" as ONE zone.
IOPTS=$(grep -E '^(set -|IFS=)' "$INST" | head -2); DOPTS=$(grep -E '^(set -|IFS=)' "$DEL" | head -2)
[ "$(printf '%s\n' "$IOPTS" | grep -c '^IFS=')" = 1 ] || { echo "test-install-fwzones: CANNOT RUN - no IFS line read from $INST"; exit 2; }
echo "installer : $INST"; echo "deleter   : $DEL"
for b in ZONES KEEP DZ; do [ -z "${!b}" ] && { echo "test-install-fwzones: CANNOT RUN - no $b block"; exit 2; }; done
[ -x "$FAKE" ] || [ -f "$FAKE" ] || { echo "test-install-fwzones: CANNOT RUN - no $FAKE"; exit 2; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/etc" "$T/home"
ln -s "$FAKE" "$T/bin/firewall-cmd"; ln -s "$FAKE" "$T/bin/firewall-offline-cmd"
REC="$T/etc/fw-zones"
pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); echo "  [PASS] $1"; else fail=$((fail+1)); echo "  [FAIL] $1   <- $3"; fi; }
sub() { local b="${1//\/etc\/sdcore/$T/etc}"; b="${b//\/home\/sd\//$T/home/}"; b="${b//\/etc\/systemd\/system\//$T/etc/}"; printf '%s' "$b"; }

fw_reset() {   # running|stopped default "active zones" - an empty state, the active zones each bound to an interface
  rm -rf "$T/fw" "$REC"; mkdir -p "$T/fw/perm" "$T/fw/rt"; : > "$T/fw/log"
  [ "$1" = running ] && : > "$T/fw/running"
  echo "$2" > "$T/fw/default"
  : > "$T/fw/active"; local z i=0
  for z in $3; do i=$((i+1)); printf '%s\n  interfaces: eth%s\n' "$z" "$i" >> "$T/fw/active"; done
}
has() { grep -qx "$3" "$T/fw/$1/$2" 2>/dev/null; }   # has perm|rt ZONE "port 4247/tcp"

run_allow() {   # args for fw_allow
  OPTS="$IOPTS" BLK="$(sub "$ZONES")" FAKE_FW="$T/fw" PATH="$T/bin:$PATH" bash -c '
      eval "$OPTS"; fw_tool=firewalld
      sudo() { "$@"; }
      fwd_up() { [ -e "$FAKE_FW/running" ]; }
      eval "$BLK"
      fw_allow() { case "$fw_tool" in firewalld) fwd_allow_zones "$@" ;; esac; }
      fw_allow "$@" && echo RC=0 || echo RC=1' run "$@" 2>&1
}

# I1
fw_reset running public "public home"; o=$(run_allow 4247/tcp)
row "I1 two active zones: 4247/tcp added to both, runtime and saved, and both recorded" \
    "$(has perm public 'port 4247/tcp' && has rt public 'port 4247/tcp' && has perm home 'port 4247/tcp' && has rt home 'port 4247/tcp' \
       && grep -qx '4247/tcp public' "$REC" && grep -qx '4247/tcp home' "$REC" && [[ "$o" == *RC=0* ]] && echo 0 || echo 1)" "$o"
# I2
fw_reset running public "public trusted work"; echo "target ACCEPT" > "$T/fw/perm/trusted"; echo "port 4247/tcp" > "$T/fw/perm/work"; o=$(run_allow 4247/tcp)
row "I2 a zone with target ACCEPT and a zone already listing it: nothing added there, neither recorded; the other zone gets it" \
    "$(! has perm trusted 'port 4247/tcp' && ! grep -q 'trusted' "$REC" && ! grep -q 'work' "$REC" && has perm public 'port 4247/tcp' \
       && [[ "$o" == *"zone trusted already admits"* && "$o" == *"zone work already admits"* ]] && echo 0 || echo 1)" "$o"
# I2s (S.342, measured on a real install 3 Dec 26: firewalld's home zone carries the ssh service, and the installer added 22/tcp there anyway and
# recorded it, so remote.ssh off and the uninstaller would remove by a record of a rule the zone never needed)
fw_reset running public "public home"; echo "service ssh" > "$T/fw/perm/home"; o=$(run_allow 22/tcp)
row "I2s 22/tcp and a zone carrying the ssh service: nothing added there, not recorded; the other zone gets it" \
    "$(! has perm home 'port 22/tcp' && ! grep -q 'home' "$REC" && has perm public 'port 22/tcp' && grep -qx '22/tcp public' "$REC" \
       && [[ "$o" == *"zone home already admits"* ]] && echo 0 || echo 1)" "$o"
# I3 (the owner's question: a zone closed by hand stays closed through an upgrade).  The zone list is what API-KEEP reads from "zones: public work",
# leading space and all; work, still open, gets it back; home, closed by hand, stays closed.
fw_reset running public "public home work"; o=$(run_allow 4247/tcp " public work")
row "I3 upgrade form: only the zones the API was still open in (public, work) get it; home, closed by hand, stays closed and unrecorded" \
    "$(has perm public 'port 4247/tcp' && has perm work 'port 4247/tcp' && grep -qx '4247/tcp work' "$REC" \
       && ! has perm home 'port 4247/tcp' && ! has rt home 'port 4247/tcp' && ! grep -q home "$REC" && echo 0 || echo 1)" "$o"
# I4
fw_reset stopped public ""; o=$(run_allow 22/tcp)
row "I4 firewalld stopped: the default zone's saved set gets it, recorded, and it says why the default zone" \
    "$(has perm public 'port 22/tcp' && grep -qx '22/tcp public' "$REC" && [[ "$o" == *"not running"* ]] && echo 0 || echo 1)" "$o"
# I5
fw_reset running dmz ""; o=$(run_allow 22/tcp)
row "I5 firewalld running with no active zone: the default zone (dmz), and it says so" \
    "$(has perm dmz 'port 22/tcp' && has rt dmz 'port 22/tcp' && [[ "$o" == *"no active zone"* ]] && echo 0 || echo 1)" "$o"

run_del() {   # conf_deleted
  OPTS="$DOPTS" BLK="$(sub "$DZ")" FAKE_FW="$T/fw" PATH="$T/bin:$PATH" CD="$1" AP="$T/home" bash -c '
      eval "$OPTS"; conf_deleted=$CD; acct_path=$AP
      sudo() { "$@"; }
      if [ -e "$FAKE_FW/running" ]; then fwd_live=1; fwd_saved() { firewall-cmd --permanent "$@"; }; else fwd_live=0; fwd_saved() { firewall-offline-cmd "$@"; }; fi
      fwd_rule() { fwd_saved --list-ports 2>/dev/null | tr " " "\n" | grep -qx -- "$1"; }
      eval "$BLK"; echo REACHED-END' 2>&1
}
# D1
fw_reset running public "public home work"
for z in public home; do echo "port 4247/tcp" > "$T/fw/perm/$z"; echo "port 4247/tcp" > "$T/fw/rt/$z"; done
echo "port 4247/tcp" > "$T/fw/perm/work"; echo "port 4247/tcp" > "$T/fw/rt/work"
: > "$T/fw/perm/home"; : > "$T/fw/rt/home"                                  # the administrator closed home by hand
printf '# header\n4247/tcp public\n4247/tcp home\n22/tcp public\n' > "$REC"
echo open > "$T/home/api-access.saved"
o=$(run_del no)
# 3 Dec 26 (S.336, owner: "all settings should be kept on all four versions when keep is chosen"): with the configuration kept the rule and its record stay.
row "D1 configuration kept: the rule STAYS in the recorded zone it is in (Kept: said), home (closed by hand) said and left, work's own entry untouched, the record keeps its 4247 lines; note says zones: public" \
    "$(has perm public 'port 4247/tcp' && has rt public 'port 4247/tcp' && has perm work 'port 4247/tcp' && has rt work 'port 4247/tcp' \
       && grep -qx '4247/tcp public' "$REC" && grep -qx '22/tcp public' "$REC" && [ "$(sed -n 2p "$T/home/api-access.saved")" = "zones: public" ] \
       && [[ "$o" == *"Kept: the firewall rule for the SD API (firewalld port 4247/tcp, zone public)"* && "$o" == *"zone home no longer allowed"* && "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"
fw_reset running public "public home work"
echo "port 4247/tcp" > "$T/fw/perm/public"; echo "port 4247/tcp" > "$T/fw/rt/public"; echo "port 4247/tcp" > "$T/fw/perm/work"; echo "port 4247/tcp" > "$T/fw/rt/work"
printf '# header\n4247/tcp public\n4247/tcp home\n22/tcp public\n' > "$REC"; rm -f "$T/home/api-access.saved"
o=$(run_del yes)
row "D1d configuration deleted: removed from the recorded zones only (runtime and saved); work's own entry untouched; the 4247 lines leave the record, 22/tcp stays" \
    "$(! has perm public 'port 4247/tcp' && ! has rt public 'port 4247/tcp' && has perm work 'port 4247/tcp' && has rt work 'port 4247/tcp' \
       && ! grep -q '^4247/tcp' "$REC" && grep -qx '22/tcp public' "$REC" && [[ "$o" == *"Removed the firewall rule for the SD API (firewalld port 4247/tcp, zone public)"* && "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"
# D2
fw_reset running public "public"; echo "port 4247/tcp" > "$T/fw/perm/public"; rm -f "$T/home/api-access.saved"
o=$(run_del yes)
row "D2 no record (an install before S.333): the default zone's exact entry is removed, as before" \
    "$(! has perm public 'port 4247/tcp' && [[ "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"

run_keep() {   # fw_tool
  OPTS="$IOPTS" BLK="$(sub "$KEEP")" FT="$1" bash -c '
      eval "$OPTS"; keep_access=y; allow_api=n; api_choice=local; fw_tool=$FT
      sudo() { if [ "$1" = stat ]; then echo 0; else "$@"; fi; }
      restore_warn() { echo "RESTORE-WARN: $1 | $2"; }
      restore_saved_jobs() { :; }
      eval "$BLK"; echo "API=$allow_api KEPT=${api_zones_kept:-unset} ZONES=[${api_zones:-}]"' 2>&1
}
printf 'open\nufw: narrowed\nzones: public work\n' > "$T/home/api-access.saved"; o1=$(run_keep firewalld)
printf 'open\n' > "$T/home/api-access.saved"; o2=$(run_keep firewalld)
row "K1 API-KEEP reads the zones line (kept=y, the zones) and says so; with no such line every active zone (kept unset)" \
    "$([[ "$o1" == *"API=y KEPT=y ZONES=[ public work]"* && "$o1" == *"opened again in the firewalld zones"* && "$o2" == *"API=y KEPT=unset"* ]] && echo 0 || echo 1)" "$o1 // $o2"
printf 'open\nufw: narrowed\n' > "$T/home/api-access.saved"; o1=$(run_keep ufw)
printf 'open\n' > "$T/home/api-access.saved"; o2=$(run_keep ufw)
row "K2 (ufw) API-KEEP reads 'ufw: narrowed' and says no rule for every address is added back; with no such line it says nothing of it" \
    "$([[ "$o1" == *"none is added back"* && "$o2" != *"none is added back"* ]] && echo 0 || echo 1)" "$o1 // $o2"
bind=$(awk '/^if \[ -f "\$SYSTEMDPATH\/sdclient.socket" \]; then/ { f = 1 } f && /fw_allow|api_fw_narrowed=y/ { print NR": "$0 } /^# 29 Nov 26  S.315: "no API"/ { f = 0 }' "$INST" | head -3)
row "K3 (ufw) the API bind block sets api_fw_narrowed BEFORE any fw_allow, so a narrowed ufw gets no rule for every address" \
    "$([[ "$(printf '%s\n' "$bind" | head -1)" == *"api_fw_narrowed=y"* ]] && echo 0 || echo 1)" "$bind"

run_ufwdel() {   # conf_deleted "rules"
  OPTS="$DOPTS" BLK="$(sub "$(cut_block "$DEL" UFW-NARROW)")" CD="$1" RULES="$2" AP="$T/home" bash -c '
      eval "$OPTS"; conf_deleted=$CD; acct_path=$AP
      sudo() { "$@"; }
      ufw() { case "$1 ${2:-} ${3:-}" in "show added ") printf "Added user rules:\n%s\n" "$RULES" ;; "delete allow 4247/tcp") echo DELETED-PLAIN ;; esac; }
      eval "$BLK"; echo REACHED-END' 2>&1
}
if [ -z "$(cut_block "$DEL" UFW-NARROW)" ]; then row "U0 the UFW-NARROW block is there" 1 "no block"; else
printf 'open\n' > "$T/home/api-access.saved"; o=$(run_ufwdel no "ufw allow from 192.0.2.0/24 to any port 4247 proto tcp")
row "U1 (ufw) narrowed by the administrator, configuration kept, API open: the note gets 'ufw: narrowed'; no rule of his is removed" \
    "$([ "$(sed -n 2p "$T/home/api-access.saved")" = "ufw: narrowed" ] && [[ "$o" != *"Removed the firewall rule"* && "$o" == *REACHED-END* ]] && echo 0 || echo 1)" "$o"
printf 'open\n' > "$T/home/api-access.saved"; o=$(run_ufwdel no "ufw allow 4247/tcp")
row "U2 (ufw) SD's plain rule there, configuration kept (S.336): KEPT, not deleted, and no 'narrowed' line" \
    "$([ "$(sed -n 2p "$T/home/api-access.saved")" = "" ] && [[ "$o" == *"Kept: the firewall rule for the SD API (ufw allow 4247/tcp)"* && "$o" != *DELETED-PLAIN* ]] && echo 0 || echo 1)" "$o"
rm -f "$T/home/api-access.saved"; o=$(run_ufwdel yes "ufw allow 4247/tcp")
row "U2d (ufw) SD's plain rule there, configuration deleted: removed" \
    "$([[ "$o" == *"Removed the firewall rule for the SD API (ufw allow 4247/tcp)"* && "$o" != *"Kept:"* ]] && echo 0 || echo 1)" "$o"
fi

echo "test-install-fwzones: $pass passed, $fail failed"
[ "$pass" -gt 0 ] || { echo "test-install-fwzones: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
