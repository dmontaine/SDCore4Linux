#!/bin/bash
#
# mkrelease.sh - stage the release package and zip it (S.144 and S.23; owner, 3 Nov 2026: "for this version the source code will be included in the
# installer zip so that it does not need to be downloaded during install"; 15 Sep: "staging directory and then a zip").
#
# 11 Nov 26 dm - S.151: --clients-windows DIR, the Windows client libraries, to clients/Windows64 (owner: "we distribute windows client information with the
#            linux core server just as we distribute the linux clients with the windows core server").  A clients folder with no file in it is now refused,
#            for --clients as well: a package must not claim clients and carry none.  gplbld/test-mkrelease-clients.sh runs both options.
# 12 Nov 26 dm - S.151: --clients-openssl4 DIR, the Linux client libraries built against OpenSSL 4 (Ubuntu 26.10), to clients/Linux64-openssl4; --clients
#            is the OpenSSL 3 build (Debian 13, Ubuntu 26.04).  Owner: "Both, one per OpenSSL".
# 12 Nov 26 dm - S.151: --clients-bindings DIR (clients/bindings: the header and the language bindings).
# 23 Nov 26 dm - the owner, 22 Nov (T2030), "Own numbers": the release tag is LC2.0-0 (not v2.0-0), so REF may be an LC tag.
# 23 Nov 26 dm - the owner, 22 Nov (T1900): the release is LC2.0-0, so VERSION is LC...; lcver lowers every letter (tr 'L' 'l' would make lC2.0-0).
# 04 Dec 26 dm - the 2.0-1 release (owner, 4 Dec 2026: "the only difference is that this release zip will contain the utilities folder"): --utilities DIR,
#            utilities/transfer_utility and utilities/account_migration, each held to its COMMIT.txt (Windows' -Utilities, its RELEASE_1.1 427).
#            gplbld/test-mkrelease-utilities.sh runs it.
# 22 Nov 26 dm - S.302, owner: "pull the 32 bit dlls from the release" (they are kept, in the private store): no clients/Windows32, and a clients folder that holds one is refused.
#
#   bash sdb_ai/sd64/gplbld/mkrelease.sh LC2.0-1 [--ref REF] [--docs-ref REF] [--readme FILE] [--clients DIR] [--clients-openssl4 DIR] [--clients-windows DIR]
#            [--clients-bindings DIR] [--books DIR] [--utilities DIR] [--force]
#
#   VERSION        the release, as named in the Changes document: LC2.0-0 (the owner, 22 Nov 2026: WC / WS / LC / LS)
#   --ref REF      main or a release tag of THIS repository, LC2.0-0 (or an older v tag) (default: main).  Only what is committed
#                  there goes in; the working tree is not read.  Nothing is fetched, pushed, merged or tagged.
#   --docs-ref REF the same for the documentation repository (default: the same name as REF, which must exist there)
#   --readme FILE  README.txt for the package (the owner reads it before anything is distributed; this script does not write one)
#   --clients DIR  a folder copied to clients/Linux64 (libsdcli.so and sdclilib.so built against OpenSSL 3: built files, not in the repository)
#   --clients-openssl4 DIR  a folder copied to clients/Linux64-openssl4 (the same two files built against OpenSSL 4, for Ubuntu 26.10)
#   --clients-windows DIR  a folder copied to clients/Windows64 (the Windows client library and its import library, built on the Windows machine)
#                  There is no 32-bit set: a folder with qmclilib, qmclient or their import libraries is refused, in any option (S.302).
#   --clients-bindings DIR  a folder copied to clients/bindings (sdclilib.h and the language bindings, the same files for every platform)
#                  Each clients folder must exist and hold at least one file, and no folder; none is listed in SHA256SUMS.
#   --books DIR   the book PDFs SD-Core-for-Linux-VERSION-*.pdf of this version, copied to documentation/ (built by tools/mkbook.py and mkbookpdf.py in the docs repository)
#   --utilities DIR  a folder holding exactly transfer_utility/ (the SD Core Transfer Utility's builds for both platforms) and account_migration/
#                  (sdexport, sdimport, README and LICENSE from dmontaine/AccountMigration), copied to utilities/.  Each must hold a COMMIT.txt whose
#                  sha256 lines name every other file in it, and match them, so what ships is a released build or committed scripts, never a
#                  working tree (owner, 2 Dec 2026: "there should be a new directory utilities"; as Windows' mkrelease.ps1 -Utilities).  Checked
#                  before staging and again in the unpacked zip; not listed in SHA256SUMS, which is source/ only.
#   --force        replace an existing staging folder and zip of this version
#   --allow-dev    build from a branch other than main or a release tag (a TEST package for the VM install; never distribute it)
#   --label LABEL  names a release candidate: SDCore-LC2.0-0-rc1.zip, from the tag LC2.0-0-rc1 (the installer says "pre-release" when the tag ends -rcN; the version stamp is unchanged)
#
# MAKES, beside the repositories:  Project_Staging/SDCore-VERSION/  and  Project_Zips/SDCore-VERSION.zip
#
#   installsdcore.sh, deletesdcore.sh   from REF (the same bytes as source/)
#   source/                             `git archive REF` (what a clone of REF holds, without .git), source/docs/{User,Administrator}/markdown from the
#                                       documentation repository, and source/SDCORE-RELEASE (commit=, branch=, version=, docs_commit=)
#   SHA256SUMS                          one line for EVERY file under source/ and no other: the installer's PACKAGE-SOURCE block refuses a package whose
#                                       list and tree differ in either direction
#   sd-core-for-linux-lVERSION-changes.{pdf,html,md}   the Changes document, lower case (the installer's CHANGES-DOC block copies only that pattern)
#   pdf/                                the per-chapter PDFs of the three books and the TUIGuide, as user-NN-..., administrator-NN-..., gettingstarted-NN-...,
#                                       tuiguide-NN-... (the names collide otherwise: every set has 00a-copyright-and-licence.pdf; docs.install takes lower
#                                       case, 80 characters)
#   README.txt, clients/Linux64/, clients/Linux64-openssl4/, clients/Windows64/, clients/bindings/, utilities/   only when given
#
# THEN it unpacks the zip into a scratch folder and checks it as the installer will: SHA256SUMS, the tree against the list, SDCORE-RELEASE against REF,
# bash -n on both scripts.  Exit 0 made and checked, 1 a check failed (the zip is removed), 2 it could not start.
#
# NOT DONE HERE, and said so: rebuilding the PDFs (S.23; the script only warns when a book's markdown is newer than its PDFs), reading the README, an
# install from the zip on a VM (test-install-package.sh runs the verification block; the VM covers the rest), the merge to main, the tag, the push.

set -euo pipefail

die()  { echo "mkrelease: $*" >&2; exit 2; }
fail() { echo "mkrelease: CHECK FAILED: $*" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PROJECTS="$(cd "$REPO/.." && pwd)"
DOCS="${DOCS_REPO:-$PROJECTS/SDCore4LinuxDocs}"
STAGING="${STAGING_DIR:-$PROJECTS/Project_Staging}"
ZIPS="${ZIPS_DIR:-$PROJECTS/Project_Zips}"

check_clients() {   # check_clients OPTION DIR - a clients folder exists and holds files, and nothing but files (cp without -r stops at a folder, after staging has begun)
    [ -z "$2" ] && return 0
    [ -d "$2" ] || die "no clients folder $2 ($1 DIR)"
    [ -n "$(find -L "$2" -mindepth 1 -maxdepth 1 -type f ! -name '.*' | head -1)" ] || die "the clients folder $2 is empty ($1 DIR: a package must not claim clients and carry none)"
    [ -z "$(find -L "$2" -mindepth 1 -maxdepth 1 ! -type f ! -name '.*' | head -1)" ] || die "the clients folder $2 holds something that is not a file ($1 DIR: its files are copied, not its folders)"
    [ -z "$(find -L "$2" -mindepth 1 -maxdepth 1 \( -iname '*qmclilib*' -o -iname '*qmclient*' \) | head -1)" ] || die "the clients folder $2 holds the 32-bit Windows client ($1 DIR: it is not in the release, S.302)"
}
check_utilities() { # check_utilities DIR - exactly transfer_utility/ and account_migration/, each held to its COMMIT.txt (as Windows' -Utilities)
    [ -z "$1" ] && return 0
    [ -d "$1" ] || die "no utilities folder $1 (--utilities DIR)"
    local got sub f name sum listed
    got=$(find -L "$1" -mindepth 1 -maxdepth 1 ! -name '.*' -printf '%f\n' | LC_ALL=C sort | tr '\n' ' ')
    [ "$got" = "account_migration transfer_utility " ] || die "the utilities folder $1 must hold exactly account_migration/ and transfer_utility/, and holds: $got"
    for sub in account_migration transfer_utility; do
        [ -d "$1/$sub" ] || die "utilities/$sub is not a folder"
        [ -z "$(find -L "$1/$sub" -mindepth 1 -maxdepth 1 ! -type f ! -name '.*' | head -1)" ] || die "utilities/$sub holds a folder: its files are copied, not its folders"
        [ -f "$1/$sub/COMMIT.txt" ] || die "utilities/$sub has no COMMIT.txt (the sha256 of every file in it, so only a committed build or committed scripts ship)"
        listed=$(sed -n 's/^\([0-9a-f]\{64\}\)[[:space:]]\+\(\.\/\)\{0,1\}\([^[:space:]]\+\)[[:space:]]*$/\3 \1/p' "$1/$sub/COMMIT.txt")
        while IFS= read -r f; do
            name=$(basename "$f")
            sum=$(printf '%s\n' "$listed" | awk -v n="$name" '$1 == n { print $2 }')
            [ -n "$sum" ] || die "utilities/$sub/$name is not named in its COMMIT.txt"
            [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$sum" ] || die "utilities/$sub/$name does not match the sha256 in its COMMIT.txt"
        done < <(find -L "$1/$sub" -mindepth 1 -maxdepth 1 -type f ! -name '.*' ! -name COMMIT.txt)
        while IFS=' ' read -r name sum; do
            [ -z "$name" ] || [ -f "$1/$sub/$name" ] || die "utilities/$sub/COMMIT.txt names $name, which is not in the folder"
        done <<< "$listed"
        [ -n "$listed" ] || die "utilities/$sub/COMMIT.txt names no file"
    done
}
copy_clients() {    # copy_clients DIR NAME - the folder's files to clients/NAME of the package
    [ -z "$1" ] && return 0
    mkdir -p "$stage/clients/$2"
    cp -p "$1"/* "$stage/clients/$2/"
}

version=""; ref=""; docs_ref=""; readme=""; clients=""; clients_ssl4=""; clients_win=""; clients_bind=""; books=""; utilities=""; force=0; allow_dev=0; label=""
while [ $# -gt 0 ]; do
    case "$1" in
        --ref)      [ $# -ge 2 ] || die "--ref needs a value"; ref="$2"; shift 2 ;;
        --docs-ref) [ $# -ge 2 ] || die "--docs-ref needs a value"; docs_ref="$2"; shift 2 ;;
        --readme)   [ $# -ge 2 ] || die "--readme needs a value"; readme="$2"; shift 2 ;;
        --clients)  [ $# -ge 2 ] || die "--clients needs a value"; clients="$2"; shift 2 ;;
        --clients-openssl4) [ $# -ge 2 ] || die "--clients-openssl4 needs a value"; clients_ssl4="$2"; shift 2 ;;
        --clients-windows) [ $# -ge 2 ] || die "--clients-windows needs a value"; clients_win="$2"; shift 2 ;;
        --clients-windows32) die "--clients-windows32 is gone: the 32-bit Windows client is not in the release (S.302)" ;;
        --clients-bindings) [ $# -ge 2 ] || die "--clients-bindings needs a value"; clients_bind="$2"; shift 2 ;;
        --books)   [ $# -ge 2 ] || die "--books needs a value"; books="$2"; shift 2 ;;
        --utilities) [ $# -ge 2 ] || die "--utilities needs a value"; utilities="$2"; shift 2 ;;
        --force)    force=1; shift ;;
        --allow-dev) allow_dev=1; shift ;;
        --label)    [ $# -ge 2 ] || die "--label needs a value"; label="$2"; shift 2 ;;
        -h|--help)  sed -n '3,49p' "$0"; exit 0 ;;
        -*)         die "unknown option $1" ;;
        *)          [ -z "$version" ] || die "one VERSION only"; version="$1"; shift ;;
    esac
done
[[ "$version" =~ ^LC[0-9]+\.[0-9]+-[0-9]+$ ]] || die "VERSION looks like LC2.0-0"
lcver=$(printf '%s' "$version" | tr 'A-Z' 'a-z')  # lower case, as the installer's name pattern needs it (lc2.0-0)
[[ -z "$label" || "$label" =~ ^[a-z0-9]{1,12}$ ]] || die "--label is lower case letters and digits, up to 12 (rc1)"
pkgname="SDCore-$version${label:+-$label}"        # SDCore-LC2.0-0-rc1: a release candidate is not mistaken for the release (the version stamp inside is the same)

git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1 || die "$REPO is not a git repository"
git -C "$DOCS" rev-parse --git-dir >/dev/null 2>&1 || die "no documentation repository at $DOCS (DOCS_REPO=...)"
[ -d "$STAGING" ] || die "no staging folder $STAGING"
[ -d "$ZIPS" ] || die "no zip folder $ZIPS"
for c in zip unzip sha256sum tar; do command -v "$c" >/dev/null || die "$c is not installed"; done

[ -n "$ref" ] || ref=main
[[ "$ref" =~ ^[A-Za-z0-9._-]{1,40}$ ]] || die "REF must be a plain branch or tag name (letters, digits . _ -, up to 40): the package records it as branch="
commit=$(git -C "$REPO" rev-parse --verify -q "${ref}^{commit}") || die "no such ref in $REPO: $ref"
# a release is made from main (after Dev is merged into it) or from its tag, never from Dev (owner, 3 Nov 2026); --allow-dev makes a TEST package, named so
case "$ref" in
    main|LC[0-9]*|v[0-9]*) ;;            # LC2.0-0 from this release on (the owner, 22 Nov 2026: "Own numbers"); v1.1-3 and older are v tags
    *) [ "$allow_dev" -eq 1 ] || die "a release package is made from main or a release tag (LC2.0-0, or an older v tag), not from $ref (merge Dev into main on the owner's word first; --allow-dev makes a test package that must not be distributed)" ;;
esac
[ -n "$docs_ref" ] || docs_ref="$ref"
docs_commit=$(git -C "$DOCS" rev-parse --verify -q "${docs_ref}^{commit}") || die "no such ref in $DOCS: $docs_ref (--docs-ref)"
[ -z "$readme" ] || [ -f "$readme" ] || die "no README file $readme"
check_clients --clients "$clients"
check_clients --clients-openssl4 "$clients_ssl4"
check_clients --clients-windows "$clients_win"
check_clients --clients-bindings "$clients_bind"
check_utilities "$utilities"
[ -z "$books" ] || ls "$books"/SD-Core-for-Linux-"$version"-*.pdf >/dev/null 2>&1 || die "no SD-Core-for-Linux-$version-*.pdf in $books (--books DIR: the book PDFs of THIS version)"

if [ -n "$(git -C "$REPO" status --porcelain --untracked-files=no)" ]; then
    echo "NOTE: $REPO has uncommitted changes to tracked files; they are NOT in the package (it is made from $ref, ${commit:0:12})."
fi

# nothing the installer refuses may go in: a link or a special file in source/ stops the install, and a name with a newline or backslash cannot be listed
if git -C "$REPO" ls-tree -r "$commit" | awk '$1!="100644" && $1!="100755" {bad=1} END{exit !bad}'; then
    fail "$ref holds a link or a submodule (the installer refuses anything in source/ that is not a plain file)"
fi
if git -C "$REPO" ls-tree -r --name-only -z "$commit" | tr '\0' '\n' | grep -q '[\\]'; then
    fail "$ref holds a file name with a backslash"
fi

stage="$STAGING/$pkgname"
zipf="$ZIPS/$pkgname.zip"
if [ -e "$stage" ] || [ -e "$zipf" ]; then
    [ "$force" -eq 1 ] || die "$stage or $zipf exists (--force replaces both)"
    rm -rf -- "$stage"; rm -f -- "$zipf"
fi
scratch=$(mktemp -d); trap 'rm -rf "$scratch"' EXIT
mkdir "$stage" "$stage/source" "$stage/source/docs" "$stage/pdf"

echo "Making $version from $ref ${commit:0:12} (documentation $docs_ref ${docs_commit:0:12})"
git -C "$REPO" archive "$commit" | tar -x -C "$stage/source"
git -C "$DOCS" archive "$docs_commit" User/markdown Administrator/markdown | tar -x -C "$stage/source/docs"
[ -d "$stage/source/sdb_ai/sd64" ] || fail "the archive has no sdb_ai/sd64"
for d in User Administrator; do
    ls "$stage/source/docs/$d/markdown"/*.md >/dev/null 2>&1 || fail "the documentation repository has no $d/markdown/*.md at $docs_ref"
done
printf 'commit=%s\nbranch=%s\nversion=%s\ndocs_commit=%s\nlabel=%s\n' "$commit" "$ref" "$version" "$docs_commit" "$label" > "$stage/source/SDCORE-RELEASE"

# the installers sit beside source/, the same bytes as in it
for f in installsdcore.sh deletesdcore.sh; do
    [ -f "$stage/source/$f" ] || fail "$ref has no $f"
    cp -p "$stage/source/$f" "$stage/$f"
done

# the Changes document, under the lower-case name the installer copies into the shared account
for ext in pdf html md; do
    case "$ext" in md) dir=markdown ;; *) dir=$ext ;; esac
    src=$(ls "$DOCS/Changes/$dir/"*"-changes-$version.$ext" 2>/dev/null | head -1 || true)
    [ -n "$src" ] || fail "no Changes/$dir/*-changes-$version.$ext in $DOCS (the Changes document must be built first)"
    cp -p "$src" "$stage/sd-core-for-linux-$lcver-changes.$ext"
done

# the per-chapter PDFs, with the book in the name
npdf=0
# 19 Nov 26 dm - the TUIGuide (using the full-screen pages) ships as a fourth set, tuiguide-NN: the owner, asked whether it should ship: "Yes, ship it".
for book in "User:user" "Administrator:administrator" "GettingStarted:gettingstarted" "TUIGuide:tuiguide"; do
    dir=${book%%:*}; pre=${book##*:}
    ls "$DOCS/$dir/pdf/"*.pdf >/dev/null 2>&1 || fail "no PDFs in $DOCS/$dir/pdf (rebuild them: S.23)"
    if [ -n "$(find "$DOCS/$dir/markdown" -name '*.md' -newer "$(ls -t "$DOCS/$dir/pdf/"*.pdf | head -1)" 2>/dev/null | head -1)" ]; then
        echo "WARNING: some $dir markdown is newer than the newest $dir PDF - the PDFs may be stale (S.23 rebuilds them)."
    fi
    for p in "$DOCS/$dir/pdf/"*.pdf; do
        name=$(basename "$p" .pdf)
        [ "$name" != index ] || continue          # the set's index page is not a chapter
        if [ ! -f "$DOCS/$dir/markdown/$name.md" ]; then
            echo "NOTE: $dir/pdf/$name.pdf has no markdown page of that name (left over from an earlier build); not packaged."
            continue
        fi
        b="$pre-$(basename "$p")"
        [[ "$b" =~ ^[a-z0-9][a-z0-9._-]{0,79}$ ]] || fail "the PDF name $b is not one docs.install takes (lower case letters, digits . _ -, up to 80)"
        [ ! -e "$stage/pdf/$b" ] || fail "two PDFs are named $b"
        head -c5 "$p" | grep -q '^%PDF-' || fail "$p is not a PDF"
        cp -p "$p" "$stage/pdf/$b"
        npdf=$((npdf+1))
    done
done

[ -z "$readme" ]  || cp -p "$readme" "$stage/README.txt"
copy_clients "$clients" Linux64
copy_clients "$clients_ssl4" Linux64-openssl4
copy_clients "$clients_win" Windows64
copy_clients "$clients_bind" bindings
if [ -n "$utilities" ]; then  # each folder whole, its COMMIT.txt with it (checked above, checked again in the unpacked zip below)
    for sub in account_migration transfer_utility; do
        mkdir -p "$stage/utilities/$sub"
        cp -p "$utilities/$sub"/* "$stage/utilities/$sub/"
    done
fi
if [ -n "$books" ]; then      # the books of this version only (an old L1.1-3 book in the same folder is never packaged), each a PDF
    mkdir -p "$stage/documentation"
    for b in "$books"/SD-Core-for-Linux-"$version"-*.pdf; do
        head -c5 "$b" | grep -q '^%PDF-' || fail "$b is not a PDF"
        cp -p "$b" "$stage/documentation/"
    done
fi

# SHA256SUMS: every file under source/, nothing else, paths relative to the package folder
(cd "$stage" && find source -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)

(cd "$STAGING" && zip -q -r -X "$zipf" "$pkgname")

# CHECK THE ZIP AS THE INSTALLER WILL FIND IT
rm_zip() { rm -f -- "$zipf"; }
unzip -q "$zipf" -d "$scratch"
u="$scratch/$pkgname"
[ -d "$u/source/sdb_ai/sd64" ] || { rm_zip; fail "the unpacked zip has no source/sdb_ai/sd64"; }
(cd "$u" && sha256sum --quiet --strict -c SHA256SUMS >/dev/null 2>&1) || { rm_zip; fail "SHA256SUMS does not match the unpacked zip"; }
[ "$(cd "$u" && find source -type f | wc -l)" = "$(grep -c '' "$u/SHA256SUMS")" ] || { rm_zip; fail "SHA256SUMS and source/ list different files"; }
[ -z "$(cd "$u" && find source ! -type f ! -type d | head -1)" ] || { rm_zip; fail "source/ holds something that is neither a file nor a directory"; }
[ "$(sed -n 's/^commit=//p' "$u/source/SDCORE-RELEASE")" = "$commit" ] || { rm_zip; fail "SDCORE-RELEASE does not name $commit"; }
for f in installsdcore.sh deletesdcore.sh; do
    bash -n "$u/$f" || { rm_zip; fail "bash -n $f"; }
    cmp -s "$u/$f" "$u/source/$f" || { rm_zip; fail "$f beside the package differs from source/$f"; }
done
[ "$(git -C "$REPO" show "$commit:installsdcore.sh" | sha256sum | cut -d' ' -f1)" = "$(sha256sum < "$u/installsdcore.sh" | cut -d' ' -f1)" ] || { rm_zip; fail "installsdcore.sh is not the one committed at $ref"; }
ls "$u"/sd-core-for-linux-"$lcver"-changes.* >/dev/null 2>&1 || { rm_zip; fail "the Changes files are missing from the zip"; }
if [ -n "$utilities" ]; then  # the unpacked utilities still match their COMMIT.txt files
    (check_utilities "$u/utilities") || { rm_zip; fail "utilities/ in the zip does not match its COMMIT.txt files"; }
fi

nsrc=$(grep -c '' "$stage/SHA256SUMS")
echo
echo "Made $zipf"
echo "  source files $nsrc, per-chapter PDFs $npdf, commit $commit, branch $ref"
[ -n "$readme" ]  || echo "  NOT INCLUDED: README.txt (--readme FILE; the owner reads it before anything is distributed)"
[ -n "$books" ]   || echo "  NOT INCLUDED: documentation/ (--books DIR; the book PDFs of this version, made by mkbook.py and mkbookpdf.py)"
[ -n "$clients" ] || echo "  NOT INCLUDED: clients/Linux64 (--clients DIR; libsdcli.so and sdclilib.so are built files, not in the repository)"
[ -n "$clients_ssl4" ] || echo "  NOT INCLUDED: clients/Linux64-openssl4 (--clients-openssl4 DIR; the same two files built against OpenSSL 4, for Ubuntu 26.10)"
[ -n "$clients_win" ] || echo "  NOT INCLUDED: clients/Windows64 (--clients-windows DIR; the Windows client library and its import library come from the Windows machine)"
[ -n "$clients_bind" ] || echo "  NOT INCLUDED: clients/bindings (--clients-bindings DIR; sdclilib.h and the language bindings)"
[ -n "$utilities" ] || echo "  NOT INCLUDED: utilities/ (--utilities DIR; transfer_utility/ and account_migration/, each with its COMMIT.txt)"
[ -z "$utilities" ] || echo "  utilities/: account_migration $(find "$stage/utilities/account_migration" -type f | wc -l) file(s), transfer_utility $(find "$stage/utilities/transfer_utility" -type f | wc -l) file(s), each matching its COMMIT.txt"
echo "  sha256 for the README:"
echo "    installsdcore.sh  $(sha256sum < "$stage/installsdcore.sh" | cut -d' ' -f1)"
echo "    deletesdcore.sh   $(sha256sum < "$stage/deletesdcore.sh" | cut -d' ' -f1)"
echo "    SHA256SUMS        $(sha256sum < "$stage/SHA256SUMS" | cut -d' ' -f1)"
echo "    $(basename "$zipf")  $(sha256sum < "$zipf" | cut -d' ' -f1)"
