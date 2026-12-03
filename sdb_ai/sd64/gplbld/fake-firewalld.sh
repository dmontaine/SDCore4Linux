#!/bin/bash
#
# fake-firewalld.sh - a stand-in for firewall-cmd and firewall-offline-cmd, for the free checks only (test-sd-elevate.py, test-install-fwzones.sh).
#
# START-HISTORY:
# 3 Dec 26 dm - S.333: written.  SD's firewalld rules go into every ACTIVE zone; this answers the handful of forms SD uses, zone by zone, so a check can
#               see which zones a change touched.  It is never installed and nothing in the product calls it.
# END-HISTORY
#
# Linked or copied as firewall-cmd and firewall-offline-cmd; the name it was called by says which (firewall-offline-cmd is always the SAVED set).
# The state is a directory, $FAKE_FW:
#   running          present while firewalld "runs"
#   default          the default zone's name
#   active           --get-active-zones' answer, as firewalld prints it ("public (default)" then "  interfaces: eth0")
#   perm/<zone>      the saved set of a zone, one entry a line: "port 4247/tcp", "port 1025-65535/tcp", "service ssh", "target ACCEPT"
#   rt/<zone>        the runtime set, the same form
#   log              every call, one line each, appended
# -q is accepted and ignored.  Anything it does not know exits 2, so a form SD starts to use unannounced fails a check rather than passing it.

S=${FAKE_FW:?FAKE_FW names the state directory}
echo "$(basename "$0") $*" >> "$S/log"
perm=0; zone=; act=; arg=
[ "$(basename "$0")" = firewall-offline-cmd ] && perm=1
for a in "$@"; do
  case $a in
    -q) ;;
    --permanent) perm=1 ;;
    --zone=*) zone=${a#--zone=} ;;
    --state|--get-active-zones|--get-default-zone|--get-target|--list-ports|--reload) act=$a ;;
    --query-port=*|--add-port=*|--remove-port=*|--query-service=*) act=${a%%=*}; arg=${a#*=} ;;
    *) echo "fake-firewalld: unknown argument $a" >&2; exit 2 ;;
  esac
done
case $act in
  --state) if [ -e "$S/running" ]; then echo running; exit 0; else echo 'not running'; exit 252; fi ;;
  --get-active-zones) [ -e "$S/running" ] || exit 252; cat "$S/active" 2>/dev/null; exit 0 ;;
  --get-default-zone) cat "$S/default"; exit 0 ;;
  --reload) [ -e "$S/running" ] || exit 252; rm -rf "$S/rt"; cp -r "$S/perm" "$S/rt"; echo success; exit 0 ;;   # the runtime set becomes the saved one
esac
[ "$perm" -eq 1 ] || [ -e "$S/running" ] || exit 252
[ -n "$zone" ] || zone=$(cat "$S/default")
if [ "$perm" -eq 1 ]; then f=$S/perm/$zone; else f=$S/rt/$zone; fi
mkdir -p "${f%/*}"; touch "$f"
inrange() {   # $1 port/proto: an entry "port N/proto" or "port A-B/proto" covers it
  local p=${1%/*} pr=${1#*/} e lo hi
  while read -r k e; do
    [ "$k" = port ] || continue
    [ "${e#*/}" = "$pr" ] || continue
    e=${e%/*}; lo=${e%-*}; hi=${e#*-}
    [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ] && return 0
  done < "$f"
  return 1
}
case $act in
  --get-target) t=$(awk '$1 == "target" { print $2 }' "$f"); echo "${t:-default}" ;;
  --list-ports) awk '$1 == "port" { printf "%s%s", sep, $2; sep = " " } END { print "" }' "$f" ;;
  --query-port) inrange "$arg" ;;
  --query-service) grep -qx "service $arg" "$f" ;;
  --add-port) grep -qx "port $arg" "$f" || echo "port $arg" >> "$f"; echo success ;;
  --remove-port) grep -vx "port $arg" "$f" > "$f.new"; mv "$f.new" "$f"; echo success ;;
  *) echo "fake-firewalld: no action" >&2; exit 2 ;;
esac
