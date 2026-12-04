#!/bin/bash
#
# test-mkrelease-utilities.sh - mkrelease.sh's --utilities DIR (the 2.0-1 release; owner, 4 Dec 2026: "the only difference is that this release zip will
# contain the utilities folder"; 2 Dec: "there should be a new directory utilities"): utilities/transfer_utility and utilities/account_migration, each held
# to its COMMIT.txt as Windows' mkrelease.ps1 -Utilities holds them (its RELEASE_1.1 427).
#
#   bash /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/test-mkrelease-utilities.sh
#
# FREE CHECK: no sudo, no install, no sd.  It RUNS the working tree's gplbld/mkrelease.sh, with STAGING_DIR and ZIPS_DIR pointed at a scratch directory
# (mktemp -d); the real Project_Staging and Project_Zips are never named.  Nothing is fetched, tagged or committed.  It needs what mkrelease.sh needs (the
# documentation repository beside this one with the Changes document and chapter PDFs of the version in gplsrc/revstamp.h, zip, unzip), as
# test-mkrelease-clients.sh does.  Exit 0 every row passed, 1 a row failed, 2 it could not run.
#
#   U1  a utilities folder with only one of the two: exit 2, "must hold exactly", nothing staged, no zip
#   U2  a third folder beside the two: refused the same way
#   U3  account_migration without COMMIT.txt: exit 2, "has no COMMIT.txt"
#   U4  a file COMMIT.txt does not name: exit 2, "is not named in its COMMIT.txt"
#   U5  a file whose bytes differ from COMMIT.txt's sha256: exit 2, "does not match the sha256"
#   U6  COMMIT.txt names a file that is not there: exit 2, "which is not in the folder"
#   U7  a folder inside transfer_utility: exit 2, "holds a folder"
#   U8  --utilities with no value: exit 2
#   A   a package with --utilities: made; utilities/account_migration and utilities/transfer_utility hold exactly the fixture's files and COMMIT.txt, the
#       same bytes, in the staging folder AND the unpacked zip; the summary names both with their file counts and says nothing NOT INCLUDED for them;
#       SHA256SUMS names nothing under utilities/ (it is source/ only)
#   B   a package without it: the summary says "NOT INCLUDED: utilities/", and the zip has no utilities/
#
# NOT MEASURED HERE, and said so: the real builds and scripts (the fixtures are random bytes and small texts), mutants of mkrelease.sh (the script finds the
# repository from its own path, so a mutated copy elsewhere would not run; each refusal row is the check of one branch of check_utilities).

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
MK="$HERE/mkrelease.sh"
DOCS="${DOCS_REPO:-$(cd "$REPO/.." && pwd)/SDCore4LinuxDocs}"

cannot() { echo "test-mkrelease-utilities: CANNOT RUN - $*"; exit 2; }

[ -f "$MK" ] || cannot "no $MK"
for c in zip unzip sha256sum cmp git; do command -v "$c" >/dev/null || cannot "$c is not installed"; done
VERSION=$(sed -n 's/^#define SD_REV_STAMP[[:space:]]*"\(LC[0-9.-]*\)".*/\1/p' "$REPO/sdb_ai/sd64/gplsrc/revstamp.h" | head -1)
[ -n "$VERSION" ] || cannot "no SD_REV_STAMP in gplsrc/revstamp.h"
REF=$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null) || cannot "$REPO is not a git repository"
git -C "$DOCS" rev-parse --git-dir >/dev/null 2>&1 || cannot "no documentation repository at $DOCS (DOCS_REPO=...)"
DOCSREF=$(git -C "$DOCS" rev-parse --abbrev-ref HEAD)
ls "$DOCS/Changes/pdf/"*"-changes-$VERSION.pdf" >/dev/null 2>&1 || cannot "no Changes document for $VERSION in $DOCS/Changes/pdf"

T=$(mktemp -d) || cannot "mktemp"
trap 'rm -rf "$T"' EXIT
export TMPDIR="$T"
mkdir "$T/st0" "$T/zp0" "$T/st" "$T/zp" "$T/st2" "$T/zp2"
good() {   # good DIR - a correct utilities folder: two files each and a COMMIT.txt naming them
  local d="$1"
  mkdir -p "$d/account_migration" "$d/transfer_utility"
  printf 'sdexport fixture\n' > "$d/account_migration/sdexport"; printf 'sdimport fixture\n' > "$d/account_migration/sdimport"
  head -c 3000 /dev/urandom > "$d/transfer_utility/transfer-utility.deb"; head -c 2000 /dev/urandom > "$d/transfer_utility/transfer-utility-setup.exe"
  (cd "$d/account_migration" && { echo "fixture: AccountMigration main"; sha256sum sdexport sdimport; } > COMMIT.txt)
  (cd "$d/transfer_utility" && { echo "fixture: TransferUtility v1.1.0"; sha256sum transfer-utility.deb ./transfer-utility-setup.exe; } > COMMIT.txt)
}
good "$T/ok"
# THE NULL CASE: a fixture that is not what the rows say would let them pass on nothing
[ "$(ls "$T/ok/account_migration" | wc -l)" = 3 ] && [ "$(ls "$T/ok/transfer_utility" | wc -l)" = 3 ] \
  && [ "$(grep -c -E '^[0-9a-f]{64} ' "$T/ok/account_migration/COMMIT.txt")" = 2 ] || cannot "the fixture is not as made"

echo "script under test : $MK"
echo "version / ref     : $VERSION from $REF ($(git -C "$REPO" rev-parse --short=12 HEAD)), documentation $DOCS at $DOCSREF"
echo "scratch           : $T"

pass=0; fail=0
row() { if [ "$2" -eq 0 ]; then pass=$((pass+1)); printf '  [PASS] %s\n' "$1"; else fail=$((fail+1)); printf '  [FAIL] %s   <- %s\n' "$1" "$3"; fi; }
ok() { [ "$1" = yes ] && echo 0 || echo 1; }
mk() {
  local st="$1" zp="$2"; shift 2
  echo "    run: STAGING_DIR=$st ZIPS_DIR=$zp DOCS_REPO=$DOCS bash $MK $*" >&2
  STAGING_DIR="$st" ZIPS_DIR="$zp" DOCS_REPO="$DOCS" bash "$MK" "$@" 2>&1
  echo "RC=$?"
}
rc_of() { printf '%s\n' "$1" | sed -n 's/^RC=//p' | tail -1; }
nothing() { [ -z "$(ls -A "$T/st0")" ] && [ -z "$(ls -A "$T/zp0")" ]; }
COMMON=("$VERSION" --ref "$REF" --docs-ref "$DOCSREF" --allow-dev)
refused() {   # refused NAME WORDING DIR
  local OUT; OUT=$(mk "$T/st0" "$T/zp0" "${COMMON[@]}" --label ref --utilities "$3")
  row "$1" "$(ok "$([ "$(rc_of "$OUT")" = 2 ] && printf '%s\n' "$OUT" | grep -q -F -- "$2" && ! printf '%s\n' "$OUT" | grep -q '^Made ' && nothing && echo yes)")" \
      "$OUT; staging: $(ls -A "$T/st0" | tr '\n' ' ')"
}
variant() { rm -rf "$T/v"; good "$T/v"; }

echo "--- U: the refusals (before anything is staged)"
variant; rm -rf "$T/v/transfer_utility"
refused "U1 only account_migration: exit 2, 'must hold exactly', nothing staged" "must hold exactly account_migration/ and transfer_utility/" "$T/v"
variant; mkdir "$T/v/extra"
refused "U2 a third folder beside the two: refused, nothing staged" "must hold exactly account_migration/ and transfer_utility/" "$T/v"
variant; rm "$T/v/account_migration/COMMIT.txt"
refused "U3 account_migration without COMMIT.txt: refused" "utilities/account_migration has no COMMIT.txt" "$T/v"
variant; printf 'stray\n' > "$T/v/account_migration/README.md"
refused "U4 a file COMMIT.txt does not name: refused" "utilities/account_migration/README.md is not named in its COMMIT.txt" "$T/v"
variant; printf 'changed\n' >> "$T/v/transfer_utility/transfer-utility.deb"
refused "U5 a file whose bytes differ from its sha256: refused" "utilities/transfer_utility/transfer-utility.deb does not match the sha256" "$T/v"
variant; rm "$T/v/account_migration/sdimport"
refused "U6 COMMIT.txt names a file that is not there: refused" "COMMIT.txt names sdimport, which is not in the folder" "$T/v"
variant; mkdir "$T/v/transfer_utility/sub"
refused "U7 a folder inside transfer_utility: refused" "utilities/transfer_utility holds a folder" "$T/v"
OUT=$(mk "$T/st0" "$T/zp0" "${COMMON[@]}" --utilities)
row "U8 --utilities with no value: exit 2, a value is needed, nothing staged" \
    "$(ok "$([ "$(rc_of "$OUT")" = 2 ] && printf '%s\n' "$OUT" | grep -q -F -- '--utilities needs a value' && nothing && echo yes)")" "$OUT"

same_files() {   # same_files FIXTUREDIR PACKAGEDIR - the same names and bytes, at least one file
  local a="$1" b="$2" f n=0
  [ -d "$b" ] || return 1
  [ "$(cd "$a" && ls -A | LC_ALL=C sort)" = "$(cd "$b" && ls -A | LC_ALL=C sort)" ] || return 1
  for f in "$a"/*; do cmp -s "$f" "$b/$(basename "$f")" || return 1; n=$((n+1)); done
  [ "$n" -gt 0 ]
}

echo "--- A: a package with --utilities"
OUT=$(mk "$T/st" "$T/zp" "${COMMON[@]}" --label uta --utilities "$T/ok")
zipf=$(ls "$T/zp"/*.zip 2>/dev/null | head -1); stagef=$(ls -d "$T/st"/*/ 2>/dev/null | head -1)
mkdir "$T/un"; [ -n "$zipf" ] && unzip -q "$zipf" -d "$T/un"; unf=$(ls -d "$T/un"/*/ 2>/dev/null | head -1)
row "A1 made: exit 0, 'Made', one zip" "$(ok "$([ "$(rc_of "$OUT")" = 0 ] && printf '%s\n' "$OUT" | grep -q '^Made ' && [ -n "$zipf" ] && echo yes)")" "$OUT"
for sub in account_migration transfer_utility; do
  row "A2 $sub: the fixture's files and COMMIT.txt, the same bytes, in the staging folder" "$(ok "$(same_files "$T/ok/$sub" "${stagef}utilities/$sub" && echo yes)")" "staged: $(ls -A "${stagef}utilities/$sub" 2>&1 | tr '\n' ' ')"
  row "A3 $sub: the same in the unpacked zip" "$(ok "$(same_files "$T/ok/$sub" "${unf}utilities/$sub" && echo yes)")" "unpacked: $(ls -A "${unf}utilities/$sub" 2>&1 | tr '\n' ' ')"
done
row "A4 the summary names both folders with their counts, and no 'NOT INCLUDED: utilities/'" \
    "$(ok "$(printf '%s\n' "$OUT" | grep -q -F 'utilities/: account_migration 3 file(s), transfer_utility 3 file(s), each matching its COMMIT.txt' && ! printf '%s\n' "$OUT" | grep -q -F 'NOT INCLUDED: utilities/' && echo yes)")" "$OUT"
row "A5 SHA256SUMS names nothing under utilities/ (source/ only)" "$(ok "$([ -n "$unf" ] && [ -f "${unf}SHA256SUMS" ] && ! grep -q 'utilities/' "${unf}SHA256SUMS" && echo yes)")" "$(grep -c '' "${unf}SHA256SUMS" 2>&1) lines"

echo "--- B: a package without it"
OUT=$(mk "$T/st2" "$T/zp2" "${COMMON[@]}" --label utb)
zip2=$(ls "$T/zp2"/*.zip 2>/dev/null | head -1)
row "B1 made, the summary says 'NOT INCLUDED: utilities/', and the zip holds no utilities/" \
    "$(ok "$([ "$(rc_of "$OUT")" = 0 ] && printf '%s\n' "$OUT" | grep -q -F 'NOT INCLUDED: utilities/' && [ -n "$zip2" ] && ! unzip -l "$zip2" | grep -q '/utilities/' && echo yes)")" "$OUT"

echo "test-mkrelease-utilities: $pass passed, $fail failed"
[ "$pass" -gt 0 ] || { echo "test-mkrelease-utilities: NOTHING RAN"; exit 2; }
[ "$fail" -eq 0 ]
