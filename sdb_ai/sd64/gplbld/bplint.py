#!/usr/bin/env python3
"""bplint.py - the SD BASIC traps that cost a sandbox build, caught by reading the source before the compile.

  python3 /home/don/SDCoreProject/SDCore4Linux/sdb_ai/sd64/gplbld/bplint.py FILE...     lint these programs
  python3 .../bplint.py --all          every program of sdsys/gpl.bp (headers *.h are skipped), less the baseline
  python3 .../bplint.py --hook         a Claude Code PostToolUse hook (Edit|Write): the payload on stdin, a decision on stdout
  python3 .../bplint.py --selftest     the mutants below must each be found, the controls must pass, the hook must answer right

No sudo, no install, no sd.  Exit 0 no error, 1 an error was found, 2 it could not run (the compiler's tables were not read).
WARNINGS NEVER BLOCK and never change the exit status.  The hook mode always exits 0 and fails open on an internal fault.

START-HISTORY:
3 Dec 26 dm  Written (S.330, the hooks-and-skills design of 3 Dec, H3).  The traps below each cost at least one sandbox build:
             a session writes a program, the free checks cannot see it (no free check compiles BASIC), and the first build stops.
END-HISTORY

THE WORDS ARE THE COMPILER'S OWN, READ EACH RUN - NOT A LIST KEPT HERE:
  statements, non.debug.statements, restricted.statements, reserved.names, intrinsics, screen.names    sdsys/gpl.bp/bcomp
  the constants every program has (add "SD" ... to defined.tokens; SD.<platform>)                        sdsys/gpl.bp/bcomp
  the operator words (opname_strings: CAT LT GT EQ NE LE GE AND OR MATCH MATCHES)                         gplsrc/op_str3.c
  the platform name of SD.<platform> (PLATFORM_NAME)                                                       gplsrc/sddefs.h
  OSPATH's keys outside $internal (x_ospath's switch and its key table)                                    gplsrc/op_xfun.c
  the internal OS$ key names, and the public ones                                  sdsys/gpl.bp/int$keys.h, sdsys/syscom/keys.h
The tables come from the tree the linted file is in (Core or Solo); a file outside a tree uses this tool's own tree.

WHAT IT CHECKS, on code with strings and comments (* ! REM, ;*) taken out, $ directive lines skipped:
  E1  a string that closes and is followed at once by a quote: SD BASIC has no '' escape (S.214, 11 Nov 26; debug:1785, edit:413).
      The test is test-sqescape-units.py's own doubled(), imported.
  E2  an unknown word at the start of a statement (a word followed by another operand, which is no assignment, call or label):
      closeseq ("use CLOSE": B-005, removed with S.87, the first sandbox build stopped at SECOND.COMPILE on it) and equ ("use EQUATE": B-010).
  E3  an operator word (the tokeniser always makes an operator of NE, EQ, LT ...) or a compiler constant (SD, SD.LINUX) used
      as a variable or a label: assigned to, a FOR variable, a name: label.  sd = downcase(nm) gave "Variable name not found
      where expected" on 2 Dec 26 (SD is a constant, 0).  bcomp's reserved.names (FROM, TO, BY, IN, ON, LOCKED ...) are NOT
      counted: they only end an expression inside some statements, and shipped programs assign to in, by, on and locked.
  E4  two spellings of one name in a program, each given a value or declared (x = , FOR x, COMMON, DIM, EQUATE, an argument):
      SD BASIC folds case in names, so the constant TI.PAD and the COMMON variable ti.pad were ONE variable (30 Oct 26).
      A name only read in another case (a header's TKN.EQ written tkn.eq) is the same name and is not reported.
  E5  a PRINT or CRT ending in ':' whose next line begins with an operand or an operator: the ':' ends the PRINT (it keeps
      the cursor on the line); it does not join the next line on.
  W6  (warning) oconv / iconv with a D code whose year is followed by a digit ('DY4' gives garbage, 21521): the digits go
      before the letters, 'D4Y'; 'DY' is the year.
  W7  (warning) OSPATH( in a program without $internal whose key is not one x_ospath (gplsrc/op_xfun.c) means the same way:
      outside $internal OS$MAPPED.NAME (10) is OS$PARENT and returns the current directory; it does not map.
  W8  (warning) a guard written with AND / OR on one line - assigned(x) and ... x ..., x # '' and x<...>: SD BASIC evaluates
      both sides (it does not short-circuit), so the guard does not guard.  Nest the test.  (x # '' and x[1,1] is not
      reported: a substring of '' is ''.)
  E9  (the hook, for a file that is new to git) its $catalog name is already held by another program of the directory
      (test-catalognames-units.py's catalog_names(), imported; 15 Oct 26: the last program catalogued wins).

THE BASELINE.  gplbld/bplint-baseline.txt lists findings on the shipped tree that are known and kept (each with its reason);
--all and the hook leave those out.  A line is FILE<TAB>CHECK<TAB>the source line, trimmed; a '#' line is a comment.
There is none today: Core's and Solo's gpl.bp read 0 errors and 0 warnings (3 Dec 26), so the file is absent; it is made only
when a finding is kept on purpose, each line under a '#' line that says why.

THE HOOK.  PostToolUse, matcher Edit|Write: a path under sdsys/gpl.bp/ (one level, not *.h, not gpl.bp.out) in Core or Solo,
or under a bp/ or *.bp/ directory (a session's test program), is linted.  An error is "decision": "block" with file:line and
the fix (the file is already written: the block tells the session, it does not undo the write); warnings go back as context.
Nothing else is looked at.

THE SELFTEST.  One mutant per check, written as the historical bad line where there is one, must be found by exactly that
check; each has a control (the fixed line) that must pass; the hook's path filter and its answer are checked both ways.
gplbld/test-bplint-units.py (a free check) runs the same mutants and the whole shipped gpl.bp as the control, and times it.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SD64 = os.path.dirname(HERE)
BASELINE = os.path.join(HERE, "bplint-baseline.txt")

# ---------------------------------------------------------------------------------------------------------------------------
# Reading the compiler's tables

_tables_cache = {}


def _read(path):
    with open(path, "rb") as f:
        return f.read().decode("latin-1")


def strip_tail_comment(line):
    """LINE without a ;* or ;! tail comment, strings kept"""
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c in "'\"\\":
            j = line.find(c, i + 1)
            if j < 0:
                return line
            i = j + 1
            continue
        if c == ";":
            rest = line[i + 1:].lstrip()
            if rest[:1] in ("*", "!"):
                return line[:i]
        i += 1
    return line


def _module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Tables:
    """the compiler's words, read from one tree (sd64 directory)"""

    def __init__(self, sd64):
        self.sd64 = sd64
        bp = os.path.join(sd64, "sdsys", "gpl.bp")
        bcomp = strip_lines(_read(os.path.join(bp, "bcomp")))
        lists = {"statements": [], "non.debug.statements": [], "restricted.statements": [], "reserved.names": [],
                 "intrinsics": [], "screen.names": []}
        assign = re.compile(r"^\s*(statements|non\.debug\.statements|restricted\.statements|reserved\.names|intrinsics|screen\.names)"
                            r"\s*(<[^>]*>)?\s*:?=\s*(.*)$", re.I)
        for ln in bcomp:
            m = assign.match(ln)
            if not m:
                continue
            table, sub = m.group(1).lower(), (m.group(2) or "").replace(" ", "")
            # reserved.names: field 1 is reserved everywhere; a statement adds its own words as field 2 and takes them away again
            if table == "reserved.names" and sub not in ("", "<1,-1>"):
                continue
            lists[table].extend(s.upper() for s in re.findall(r'"([^"]*)"', m.group(3).split(";", 1)[0]))
        self.statements = set(lists["statements"]) | set(lists["non.debug.statements"])
        self.restricted = set(lists["restricted.statements"])
        self.reserved = set(lists["reserved.names"])
        self.intrinsics = set(lists["intrinsics"])
        self.screen = set(lists["screen.names"])
        # the constants every program has
        platform = ""
        try:
            m = re.search(r'#define\s+PLATFORM_NAME\s+"([^"]+)"', _read(os.path.join(sd64, "gplsrc", "sddefs.h")))
            platform = m.group(1).upper() if m else ""
        except OSError:
            pass
        self.constants = set()
        for ln in bcomp:
            m = re.match(r"""^\s*add\s+(.+?)\s*,.*\bto\s+defined\.tokens\b""", ln, re.I)
            if not m:
                continue
            expr = m.group(1)
            lit = re.fullmatch(r"""["']([^"']+)["']""", expr)
            pre = re.fullmatch(r"""["']([^"']+)["']\s*:\s*upcase\(\s*system\(\s*1010\s*\)\s*\)""", expr, re.I)
            if lit:
                self.constants.add(lit.group(1).upper())
            elif pre and platform:
                self.constants.add(pre.group(1).upper() + platform)
        # the operator words of the tokeniser
        c = _read(os.path.join(sd64, "gplsrc", "op_str3.c"))
        m = re.search(r"opname_strings\[\]\s*=\s*\{([^}]*)\}", c)
        self.opnames = set(s.upper() for s in re.findall(r'"([^"]+)"', m.group(1))) if m else set()
        # every word the compiler compares a token with (a clause word such as CAPTURING): not a program's own name
        words = set()
        for ln in bcomp:
            words.update(w.upper() for w in re.findall(r"""["']([A-Za-z][A-Za-z0-9.$_]*)["']""", ln))
        # the words that cannot be a variable or a label: the tokeniser makes an operator of each operator word, and the
        # constants are replaced by their value.  reserved.names is NOT here: the shipped programs assign to in, by, on and
        # locked (_fold, ide_name, home_pins, create_account), which bcomp only uses to end an expression in some statements.
        self.banned = self.opnames | self.constants
        self.vocab = words | self.statements | self.restricted | self.reserved | self.intrinsics | self.screen | self.opnames | self.constants
        # OSPATH outside $internal
        x = _read(os.path.join(sd64, "gplsrc", "op_xfun.c"))
        i = x.find("x_ospath()  -  OSPATH")
        j = x.find("Private void x_ospath() {")
        k = x.find("default:", j)
        block = x[i:j] if 0 <= i < j else ""
        self.xospath_names = {}
        for num, name in re.findall(r"\b(\d+)\s+((?:OS\$)?[A-Z][A-Z.]+)", block):
            nm = name if name.startswith("OS$") else "OS$" + name
            self.xospath_names[nm] = int(num)
        self.xospath_keys = set(int(n) for n in re.findall(r"case\s+(\d+)\s*:", x[j:k])) if 0 <= j < k else set()
        self.xospath_byno = {}
        for nm, n in self.xospath_names.items():
            self.xospath_byno.setdefault(n, nm)
        self.int_keys = self._defines(os.path.join(bp, "int$keys.h"), "OS$")
        self.pub_keys = self._defines(os.path.join(sd64, "sdsys", "syscom", "keys.h"), "OS$")
        self.int_byno = {}
        for nm, n in self.int_keys.items():
            self.int_byno.setdefault(n, nm)
        self.bpdir = bp

    @staticmethod
    def _defines(path, prefix):
        out = {}
        try:
            for nm, n in re.findall(r"^\s*\$define\s+(" + re.escape(prefix) + r"[A-Za-z0-9.$]+)\s+(\d+)", _read(path), re.M | re.I):
                out.setdefault(nm.upper(), int(n))
        except OSError:
            pass
        return out

    def problems(self):
        """why these tables cannot be trusted (the null case refused out loud), or []"""
        p = []
        if len(self.statements) < 150:
            p.append("only %d statement words read from bcomp" % len(self.statements))
        if len(self.reserved) < 10:
            p.append("only %d reserved names read from bcomp" % len(self.reserved))
        if len(self.intrinsics) < 200:
            p.append("only %d intrinsic names read from bcomp" % len(self.intrinsics))
        if "SD" not in self.constants:
            p.append("the SD constant was not read from bcomp's defined.tokens")
        if len(self.opnames) < 8:
            p.append("only %d operator words read from op_str3.c" % len(self.opnames))
        if len(self.xospath_keys) < 10 or len(self.xospath_names) < 10:
            p.append("x_ospath's keys were not read from op_xfun.c")
        return p


def strip_lines(text):
    return [strip_tail_comment(ln) for ln in text.replace("\r\n", "\n").split("\n")]


def tree_of(path):
    """the sd64 directory of the tree PATH lies in, else this tool's own"""
    d = os.path.dirname(os.path.abspath(path))
    for _ in range(8):
        if os.path.isfile(os.path.join(d, "sdsys", "gpl.bp", "bcomp")) and os.path.isdir(os.path.join(d, "gplsrc")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return SD64


def tables_for(sd64):
    if sd64 not in _tables_cache:
        _tables_cache[sd64] = Tables(sd64)
    return _tables_cache[sd64]


# ---------------------------------------------------------------------------------------------------------------------------
# The tokens of one line

TOK_RE = re.compile(r"""
  (?P<ws>[ \t]+)
| (?P<str>'[^']*'|"[^"]*"|\\[^\\]*\\)
| (?P<unclosed>['"\\].*$)
| (?P<num>\d+(?:\.\d*)?|\.\d+)
| (?P<at>@[A-Za-z][A-Za-z0-9._%$]*)
| (?P<name>[A-Za-z][A-Za-z0-9._%$]*)
| (?P<op>:=|\+=|-=|\*=|/=|<=|>=|=<|=>|<>|><|->|\*\*|//|.)
""", re.X)

ASSIGN_OPS = {"=", ":=", "+=", "-=", "*=", "/="}


class Tok:
    __slots__ = ("kind", "text", "col", "sp")

    def __init__(self, kind, text, col, sp):
        self.kind, self.text, self.col, self.sp = kind, text, col, sp

    @property
    def up(self):
        return self.text.upper()

    def __repr__(self):
        return "%s:%s" % (self.kind, self.text)


def tokens(line):
    """the tokens of one physical line of code, a ;* or ;! tail (or ; REM) dropped"""
    out = []
    pos, n, sp = 0, len(line), True
    while pos < n:
        m = TOK_RE.match(line, pos)
        kind = m.lastgroup
        text = m.group(kind)
        if kind == "ws":
            sp = True
            pos = m.end()
            continue
        if kind == "unclosed":
            kind = "str"
        if kind == "op" and text == ";":
            rest = line[m.end():].lstrip()
            if rest[:1] in ("*", "!") or re.match(r"rem\b", rest, re.I):
                break
        out.append(Tok(kind, text, pos, sp))
        sp = False
        pos = m.end()
    return out


def is_comment_line(s):
    t = s.lstrip()
    return t[:1] in ("*", "!") or re.match(r"rem(\s|$)", t, re.I) is not None


def logical_lines(text):
    """[(first line number, [physical line numbers], tokens)] for the code of TEXT: comment and $ lines dropped, a line ending
    in a comma or ~ joined to the next as bcomp joins them"""
    out = []
    lines = text.replace("\r\n", "\n").split("\n")
    cur, nos = None, []
    for no, raw in enumerate(lines, 1):
        s = raw.rstrip()
        if not s.strip() or (cur is None and (is_comment_line(s) or s.lstrip().startswith("$"))):
            continue
        cont = s.endswith("~")
        if cont:
            s = s[:-1]
        toks = tokens(s)
        if cur is None:
            cur, nos = toks, [no]
        else:
            cur = cur + toks
            nos.append(no)
        if cont or (toks and toks[-1].text == ","):
            continue
        out.append((nos[0], nos, cur))
        cur, nos = None, []
    if cur is not None:
        out.append((nos[0], nos, cur))
    return out


def split_statements(toks):
    """the statements of one logical line: split at ';'; the first may start with a label (returned separately)"""
    label = None
    i = 0
    if toks and toks[0].kind == "num":
        label, i = toks[0], 1
        if i < len(toks) and toks[i].text == ":":
            i += 1
    elif len(toks) >= 2 and toks[0].kind == "name" and toks[1].text == ":" and (len(toks) == 2 or toks[2].text != "="):
        label, i = toks[0], 2
    stmts, cur = [], []
    for t in toks[i:]:
        if t.text == ";":
            if cur:
                stmts.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        stmts.append(cur)
    return label, stmts


CLAUSE_SPLIT = {"THEN", "ELSE", "LOCKED"}


def sub_statements(stmt):
    """the statement and those that start after THEN / ELSE / LOCKED / ON ERROR on the same line (not inside an IF expression).
    A clause on a line of its own (then x = 1, locked goto l, on error stop) is the statement after the clause word."""
    out = []
    while stmt:
        if stmt[0].kind == "name" and stmt[0].up in ("THEN", "LOCKED"):
            stmt = stmt[1:]
            continue
        if len(stmt) > 1 and stmt[0].kind == "name" and stmt[0].up == "ON" and stmt[1].kind == "name" and stmt[1].up == "ERROR":
            stmt = stmt[2:]
            continue
        out.append(stmt)
        if stmt[0].kind != "name" or (len(stmt) > 1 and stmt[1].text in ASSIGN_OPS):
            break                           # an assignment: a THEN in it belongs to an IF expression
        depth, cut = 0, None
        for k, t in enumerate(stmt):
            if t.text in "([":
                depth += 1
            elif t.text in ")]":
                depth -= 1
            elif k > 0 and t.kind == "name" and t.up == "IF":
                break                       # an IF expression (x = if a then b else c), or a nested IF handled in its turn
            elif k > 0 and depth <= 0 and t.kind == "name" and t.up in CLAUSE_SPLIT:
                if t.up == "LOCKED" and stmt[0].up in ("IF", "CASE", "WHILE", "UNTIL"):
                    continue                # if locked then ...: a variable called locked
                cut = k
                break
        if cut is None:
            break
        stmt = stmt[cut + 1:]
    return out


# ---------------------------------------------------------------------------------------------------------------------------
# The checks

HINTS = {"CLOSESEQ": "use CLOSE (closeseq went with S.87)", "EQU": "use EQUATE (equ went with S.87)"}


class Finding:
    def __init__(self, path, line, check, msg, src):
        self.path, self.line, self.check, self.msg, self.src = path, line, check, msg, src

    @property
    def warning(self):
        return self.check.startswith("W")

    def __str__(self):
        return "%s:%d: %s %s" % (self.path, self.line, self.check, self.msg)


_sq = None
_cat = None


def sq_doubled(line):
    global _sq
    if _sq is None:
        _sq = _module(os.path.join(HERE, "test-sqescape-units.py"), "bplint_sqescape")
    return _sq.doubled(line)


def lint_text(text, path, tb):
    """[Finding] for one program's TEXT"""
    found = []
    lines = text.replace("\r\n", "\n").split("\n")
    internal = any(re.match(r"\s*\$internal\b", ln, re.I) for ln in lines)

    def add(no, check, msg):
        found.append(Finding(path, no, check, msg, lines[no - 1].strip() if 0 < no <= len(lines) else ""))

    # E1, per physical line
    for no, ln in enumerate(lines, 1):
        if ln.lstrip().startswith("$"):
            continue
        col = sq_doubled(ln)
        if col:
            add(no, "E1", "a string closes and a quote follows at once (column %d): SD BASIC has no '' escape; write the quote inside the "
                          "other delimiter, \"it's\"" % col)

    logical = logical_lines(text)
    names = {}
    for idx, (no, nos, toks) in enumerate(logical):
        label, stmts = split_statements(toks)
        # E3: an operator word or a compiler constant as a label
        if label is not None and label.kind == "name" and label.up in tb.banned:
            add(no, "E3", "%s is a word the compiler reserves (%s); it cannot be a label" % (label.text, why_reserved(label.up, tb)))
        last_sub = None
        for stmt in stmts:
            for sub in sub_statements(stmt):
                check_statement(sub, no, tb, add)
                for t in defined_names(sub):     # E4: the names this statement gives a value or declares
                    if t.up not in tb.vocab:
                        names.setdefault(t.up, {}).setdefault(t.text, no)
                last_sub = sub
        # E5
        if last_sub:
            first = last_sub[0]
            last = toks[-1]
            if (first is not None and first.kind == "name" and first.up in ("PRINT", "CRT", "DISPLAY") and last.text == ":"
                    and idx + 1 < len(logical) and logical[idx + 1][0] == nos[-1] + 1):
                nt = logical[idx + 1][2]
                if nt and continues_expression(nt):
                    add(no, "E5", "%s ends in ':' and the next line begins with %r: the ':' keeps the cursor on the line, it does "
                                  "not join the next line on; end the line with a comma or ~ to continue it, or put it in one statement"
                        % (first.text.lower(), nt[0].text))
        # W6, W7, W8
        check_calls(toks, no, tb, internal, add)
        for stmt in stmts:
            check_guard(stmt, no, add)
    for up, spell in sorted(names.items()):
        if len(spell) > 1:
            (a, la), (b, lb) = sorted(spell.items(), key=lambda kv: kv[1])[:2]
            add(lb, "E4", "%s (line %d) and %s are ONE variable, each given a value or declared: SD BASIC folds the case of names; "
                          "rename one" % (a, la, b))
    found.sort(key=lambda f: (f.line, f.check))
    return found


def why_reserved(up, tb):
    if up in tb.constants:
        return "a constant every program has, bcomp's defined.tokens"
    if up in tb.opnames:
        return "an operator word, op_str3.c"
    return "bcomp's reserved.names"


def continues_expression(nt):
    t = nt[0]
    if t.kind == "str" or t.kind == "at":
        return True
    if t.kind == "op" and t.text in (":", "+", "-", "/", ",", "=", "<", ">", "&", "#", "^", "(", "<=", ">=", "<>"):
        return True
    if t.kind == "num" and len(nt) > 1 and nt[1].kind == "op" and nt[1].text in (":", "+", "-", "*", "/"):
        return True
    return False


DECLARE = {"COMMON", "DIM", "DIMENSION", "SUBROUTINE", "FUNCTION", "EQUATE"}


def defined_names(st):
    """the name tokens statement ST assigns (x = , x<1> = , FOR x =) or declares (COMMON, DIM, argument lists, EQUATE x TO)"""
    t0 = st[0]
    if t0.kind != "name":
        return []
    nxt = st[1] if len(st) > 1 else None
    if nxt is not None and (nxt.text in ASSIGN_OPS or (nxt.text in ("<", "[") and not nxt.sp)):
        return [t0]
    if t0.up == "FOR" and nxt is not None and nxt.kind == "name":
        return [nxt]
    if t0.up in DECLARE:
        # SUBROUTINE / FUNCTION: the arguments (depth 1); COMMON, DIM, EQUATE: the names at depth 0 that start an item
        # (after the statement word, a comma, or COMMON's /block/ name, which is not a variable)
        want = 1 if t0.up in ("SUBROUTINE", "FUNCTION") else 0
        out, depth, prev, slashes = [], 0, t0, 0
        for t in st[1:]:
            if t.text == "/" and depth == 0:
                slashes += 1
            elif t.text in ("(", "["):
                depth += 1
            elif t.text in (")", "]"):
                depth -= 1
            elif (t.kind == "name" and depth == want and slashes != 1
                  and (prev is t0 or prev.text in (",", "(", "/") or (prev.kind == "name" and prev.up == "MAT"))):
                if not (t.up == "MAT" and t0.up != "EQUATE"):
                    out.append(t)
            prev = t
        return out
    return []


def check_statement(st, no, tb, add):
    t0 = st[0]
    nxt = st[1] if len(st) > 1 else None
    if t0.kind != "name":
        return
    up = t0.up
    banned = tb.banned
    is_assign = nxt is not None and (nxt.text in ASSIGN_OPS or (nxt.text in ("<", "[") and not nxt.sp))
    # E3: an assignment to a reserved word, or a FOR variable that is one
    if is_assign and up in banned:
        add(no, "E3", "%s is a word the compiler reserves (%s); it cannot be a variable: choose another name" % (t0.text, why_reserved(up, tb)))
        return
    if up == "FOR" and nxt is not None and nxt.kind == "name" and nxt.up in banned:
        add(no, "E3", "%s is a word the compiler reserves (%s); it cannot be the FOR variable" % (nxt.text, why_reserved(nxt.up, tb)))
        return
    # E2: a statement word the compiler does not have
    if up in tb.statements or up in tb.restricted:
        return
    if nxt is None:
        return
    if nxt.text in ASSIGN_OPS or nxt.text in ("<", "[", "(", "->", ":", "{"):
        return
    if nxt.kind in ("name", "str", "num", "at") or (nxt.kind == "op" and nxt.text in ("!", "@")):
        hint = HINTS.get(up, "an assignment needs '=', a call needs CALL")
        add(no, "E2", "%s is not a statement of this compiler (bcomp's statements table): %s" % (t0.text, hint))


DCODE_Y = re.compile(r"^D[^Y]*Y\d", re.I)


def check_calls(toks, no, tb, internal, add):
    for k, t in enumerate(toks):
        if t.kind != "name" or k + 1 >= len(toks) or toks[k + 1].text != "(":
            continue
        args = call_args(toks, k + 1)
        if t.up in ("OCONV", "ICONV") and len(args) >= 2 and len(args[1]) == 1 and args[1][0].kind == "str":
            code = args[1][0].text[1:-1]
            if DCODE_Y.match(code):
                add(no, "W6", "%s(..., %s): a digit after the year is not a D-code form; the digits go first ('D4Y'), 'DY' is the year"
                    % (t.text.lower(), args[1][0].text))
        if t.up == "OSPATH" and not internal and len(args) >= 2 and len(args[1]) == 1:
            key = args[1][0]
            if key.kind == "num" and key.text.isdigit():
                n = int(key.text)
                if n not in tb.xospath_keys:
                    add(no, "W7", "ospath key %d is not one x_ospath knows outside $internal (op_xfun.c): STATUS() ER_ARGS" % n)
                elif n in tb.int_byno and tb.int_byno[n] != tb.xospath_byno.get(n):
                    add(no, "W7", "ospath key %d outside $internal is %s (x_ospath), not the internal %s"
                        % (n, tb.xospath_byno.get(n, "?"), tb.int_byno[n]))
            elif key.kind == "name" and key.up.startswith("OS$"):
                kn = key.up
                val = tb.pub_keys.get(kn, tb.int_keys.get(kn))
                if kn not in tb.xospath_names:
                    add(no, "W7", "ospath key %s is not one x_ospath knows outside $internal (op_xfun.c)%s" % (
                        key.text, "; its number %d there is %s" % (val, tb.xospath_byno.get(val, "an unknown key")) if val is not None else ""))
                elif val is not None and val != tb.xospath_names[kn]:
                    add(no, "W7", "ospath key %s is %d where it is defined, but x_ospath reads %s as %d" % (key.text, val, kn, tb.xospath_names[kn]))


def call_args(toks, lp):
    """the argument token lists of the call whose '(' is at LP"""
    args, cur, depth = [], [], 0
    for t in toks[lp + 1:]:
        if t.text in ("(", "["):
            depth += 1
        elif t.text in (")", "]"):
            if depth == 0:
                args.append(cur)
                return args
            depth -= 1
        elif t.text == "," and depth == 0:
            args.append(cur)
            cur = []
            continue
        cur.append(t)
    args.append(cur)
    return args


ANDOR = {"AND", "OR", "&"}
STOPS = {"THEN", "ELSE", "DO"}


def check_guard(stmt, no, add):
    for k, t in enumerate(stmt):
        if not ((t.kind == "name" and t.up in ("AND", "OR")) or (t.kind == "op" and t.text in ("&", "!"))):
            continue
        s = 0                               # the condition starts after the last THEN / ELSE / DO before the AND
        for j in range(k):
            if stmt[j].kind == "name" and stmt[j].up in STOPS:
                s = j + 1
        left = stmt[s:k]
        right = []
        for r in stmt[k + 1:]:
            if (r.kind == "name" and r.up in STOPS | {"AND", "OR"}) or (r.kind == "op" and r.text in ("&", "!")):
                break
            right.append(r)
        guarded = guard_vars(left)
        for v, kind in guarded:
            for j, r in enumerate(right):
                if r.kind != "name" or r.up != v:
                    continue
                nx = right[j + 1] if j + 1 < len(right) else None
                # x # '' and x[1,1] is harmless (a substring of '' is ''); the field of a value that may be absent is the trap
                if kind == "assigned" or (nx is not None and nx.text == "<" and not nx.sp):
                    add(no, "W8", "%s guards %s and the other side of %s uses it: both sides are evaluated (no short-circuit); "
                                  "nest the test" % (kind_text(kind, v), r.text, t.text.lower()))
                    return


def kind_text(kind, v):
    return "assigned(%s)" % v.lower() if kind == "assigned" else "%s # ''" % v.lower()


def guard_vars(left):
    """[(NAME, kind)] for the tests in LEFT that a guard is made of: assigned(x) / unassigned(x), and x # '' (or <>, ><, NE)"""
    out = []
    for k, t in enumerate(left):
        if t.kind != "name":
            continue
        nxt = left[k + 1:k + 4]
        if (t.up in ("ASSIGNED", "UNASSIGNED") and len(nxt) == 3 and nxt[0].text == "(" and nxt[1].kind == "name"
                and nxt[2].text == ")"):
            out.append((nxt[1].up, "assigned"))
        elif (len(nxt) >= 2 and (nxt[0].text in ("#", "<>", "><") or (nxt[0].kind == "name" and nxt[0].up == "NE"))
              and nxt[1].kind == "str" and len(nxt[1].text) == 2):
            out.append((t.up, "notempty"))
    return out


# ---------------------------------------------------------------------------------------------------------------------------
# Files, the baseline, the hook

def is_header(path):
    return os.path.basename(path).lower().endswith(".h")


def lint_file(path, tb=None):
    tb = tb or tables_for(tree_of(path))
    return lint_text(_read(path), path, tb)


def load_baseline(path=BASELINE):
    keep = set()
    try:
        for ln in _read(path).split("\n"):
            if not ln.strip() or ln.startswith("#"):
                continue
            parts = ln.split("\t")
            if len(parts) >= 3:
                keep.add((parts[0], parts[1], parts[2].strip()))
    except OSError:
        pass
    return keep


def unbaselined(findings, keep):
    return [f for f in findings if (os.path.basename(f.path), f.check, f.src) not in keep]


def gplbp_programs(sd64=SD64):
    bp = os.path.join(sd64, "sdsys", "gpl.bp")
    return sorted(os.path.join(bp, n) for n in os.listdir(bp) if os.path.isfile(os.path.join(bp, n)) and not is_header(n))


GPLBP_RE = re.compile(r"/sdsys/gpl\.bp/[^/]+$")
TESTBP_RE = re.compile(r"/(?:bp|[^/]+\.bp)/[^/]+$", re.I)


def hook_wants(path):
    """True when the hook lints PATH"""
    if not path or is_header(path):
        return False
    p = os.path.abspath(path)
    if "/gpl.bp.out/" in p or "/messages/" in p or p.lower().endswith(".out"):
        return False
    return bool(GPLBP_RE.search(p) or TESTBP_RE.search(p))


def new_to_git(path):
    try:
        r = subprocess.run(["git", "-C", os.path.dirname(path), "ls-files", "--error-unmatch", os.path.basename(path)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return r.returncode != 0
    except Exception:
        return False


def catalog_clash(path):
    """E9: the other programs of PATH's directory that hold its $catalog name"""
    global _cat
    m = re.search(r"^\$catalog(?:ue)?[ \t]+(\S+)", _read(path), re.I | re.M)
    if not m:
        return []
    if _cat is None:
        _cat = _module(os.path.join(HERE, "test-catalognames-units.py"), "bplint_catnames")
    owners = _cat.catalog_names(os.path.dirname(path)).get(m.group(1).lower(), [])
    return [o for o in owners if o != os.path.basename(path)]


def hook_answer(path, new_file=None):
    """the hook's JSON answer for PATH (a dict), or None to say nothing"""
    if not hook_wants(path) or not os.path.isfile(path):
        return None
    tb = tables_for(tree_of(path))
    if tb.problems():
        return {"systemMessage": "bplint: not run - " + "; ".join(tb.problems())}
    found = unbaselined(lint_file(path, tb), load_baseline())
    if new_file is None:
        new_file = new_to_git(path)
    if new_file:
        clash = catalog_clash(path)
        if clash:
            found.append(Finding(path, 1, "E9", "its $catalog name is already held by %s in the same directory: the last one "
                                                "catalogued wins (test-catalognames-units.py)" % " ".join(clash), ""))
    errs = [f for f in found if not f.warning]
    warns = [f for f in found if f.warning]
    if not errs and not warns:
        return None
    if errs:
        reason = ("bplint (the file is already written; fix it before the compile):\n" + "\n".join(str(f) for f in errs[:12]) +
                  ("\n... and %d more" % (len(errs) - 12) if len(errs) > 12 else ""))
        if warns:
            reason += "\nwarnings:\n" + "\n".join(str(f) for f in warns[:6])
        return {"decision": "block", "reason": reason}
    text = "bplint warnings (they do not block):\n" + "\n".join(str(f) for f in warns[:8])
    return {"systemMessage": text, "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}


def hook_main():
    try:
        payload = json.load(sys.stdin)
        ti = payload.get("tool_input") or {}
        path = ti.get("file_path") if isinstance(ti, dict) else None
        ans = hook_answer(path) if path else None
        if ans:
            print(json.dumps(ans))
    except Exception:
        pass
    return 0


# ---------------------------------------------------------------------------------------------------------------------------
# The mutants: one per check, the historical bad line where there is one, each with its control

PROLOGUE = "subroutine zzlint(nm)\n"
MUTANTS = [
    # (check, the bad program, the control: the fixed program)
    ("E1", "screen text 'The program''s screen' at 1,1\n", "screen text \"The program's screen\" at 1,1\n"),
    ("E2", "openseq 'x' to f else null\ncloseseq f\n", "openseq 'x' to f else null\nclose f\n"),
    ("E2", "equ BAR.MARK to char(124)\n", "equate BAR.MARK to char(124)\n"),
    ("E2", "if x then closeseq f\n", "if x then close f\n"),
    ("E3", "sd = downcase(nm)\n", "sdn = downcase(nm)\n"),
    ("E3", "ne = 1\n", "n.e = 1\n"),
    ("E3", "for eq = 1 to 3\nnext eq\n", "for e.q = 1 to 3\nnext e.q\n"),
    ("E3", "lt:\nreturn\n", "lt.here:\nreturn\n"),
    ("E3", "SD.LINUX = 1\n", "sd.linux.x = 1\n"),
    ("E4", "TI.PAD = 1\nti.pad = 2\n", "ti.pad = 1\nti.pad = 2\n"),
    ("E4", "common /tapeimg/ ti.pad, ti.pay\nTI.PAD = 12\n", "common /tapeimg/ ti.lpad, ti.lpay\nTI.PAD = 12\n"),
    ("E5", "crt 'The total is ':\n   'none'\n", "crt 'The total is ':\ncrt 'none'\n"),
    ("W6", "d = oconv(date(), 'DY4')\n", "d = oconv(date(), 'DY')\n"),
    ("W7", "p = ospath(nm, OS$MAPPED.NAME)\n", "p = ospath(nm, OS$FULLPATH)\n"),
    ("W7", "p = ospath(nm, 10)\n", "p = ospath(nm, 4)\n"),
    ("W8", "if assigned(x) and x<1> = 'a' then crt 1\n", "if assigned(x) then\n   if x<1> = 'a' then crt 1\nend\n"),
    ("W8", "if x # '' and x<1> = 'a' then crt 1\n", "if x # '' then\n   if x<1> = 'a' then crt 1\nend\n"),
]


def selftest():
    passed = failed = 0

    def row(name, ok, detail=""):
        nonlocal passed, failed
        passed += ok
        failed += not ok
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else "   <- " + detail))

    tb = tables_for(SD64)
    row("the compiler's tables were read (%d statements, %d reserved, %d constants, %d operator words, %d ospath keys)"
        % (len(tb.statements), len(tb.reserved), len(tb.constants), len(tb.opnames), len(tb.xospath_keys)),
        not tb.problems(), "; ".join(tb.problems()))
    row("SD is among the constants and CLOSESEQ is no statement, from bcomp itself",
        "SD" in tb.constants and "CLOSESEQ" not in tb.statements and "EQUATE" in tb.statements and "EQU" not in tb.statements)
    for check, bad, good in MUTANTS:
        got = [f.check for f in lint_text(PROLOGUE + bad + "return\n", "mutant", tb)]
        row("mutant %s found: %s" % (check, bad.split("\n")[0]), check in got and all(c == check for c in got), "got %r" % got)
        got = [f.check for f in lint_text(PROLOGUE + good + "return\n", "control", tb)]
        row("control %s passes: %s" % (check, good.split("\n")[0]), not got, "got %r" % got)
    # W7 is a warning only inside a program without $internal
    got = [f.check for f in lint_text("$internal\n" + PROLOGUE + "p = ospath(nm, OS$MAPPED.NAME)\nreturn\n", "internal", tb)]
    row("control W7: the same OSPATH in a $internal program passes", not got, "got %r" % got)
    # the hook
    tmp = tempfile.mkdtemp(prefix="bplint.")
    try:
        bpd = os.path.join(tmp, "sdsys", "gpl.bp")
        os.makedirs(bpd)
        os.makedirs(os.path.join(tmp, "bp"))
        bad = os.path.join(bpd, "zzbad")
        warn = os.path.join(bpd, "zzwarn")
        good = os.path.join(tmp, "bp", "zzgood")
        hdr = os.path.join(bpd, "zz.h")
        other = os.path.join(tmp, "notes.txt")
        for p, body in ((bad, PROLOGUE + "sd = 1\nreturn\n"), (warn, PROLOGUE + "d = oconv(date(), 'DY4')\nreturn\n"),
                        (good, PROLOGUE + "crt 1\nreturn\n"), (hdr, "sd = 1\n"), (other, "sd = 1\n")):
            with open(p, "w") as f:
                f.write(body)
        a = hook_answer(bad, new_file=False)
        row("hook: an error in gpl.bp blocks with file:line", bool(a) and a.get("decision") == "block" and ("zzbad:2: E3" in a.get("reason", "")), repr(a))
        a = hook_answer(warn, new_file=False)
        row("hook: a warning does not block", bool(a) and "decision" not in a and "W6" in a.get("systemMessage", ""), repr(a))
        row("hook: a clean bp/ program says nothing", hook_answer(good, new_file=False) is None)
        row("hook: a header is not linted", hook_answer(hdr, new_file=False) is None)
        row("hook: a file outside bp/ and gpl.bp/ is not linted", hook_answer(other, new_file=False) is None)
        row("hook: gpl.bp.out and messages are not linted",
            not hook_wants("/x/sdsys/gpl.bp.out/zz") and not hook_wants("/x/sdsys/messages/m1") and hook_wants("/x/sdsys/gpl.bp/zz")
            and hook_wants("/tmp/a/test.bp/zz") and not hook_wants("/x/sdsys/gpl.bp/sub/zz"))
        with open(os.path.join(bpd, "zzcat1"), "w") as f:
            f.write("subroutine zzcat1\n$catalog !zzdup\nreturn\n")
        with open(os.path.join(bpd, "zzcat2"), "w") as f:
            f.write("subroutine zzcat2\n$catalog !ZZDUP\nreturn\n")
        a = hook_answer(os.path.join(bpd, "zzcat2"), new_file=True)
        row("hook: a new file whose $catalog name is taken blocks (E9)", bool(a) and "E9" in a.get("reason", ""), repr(a))
        a = hook_answer(os.path.join(bpd, "zzcat2"), new_file=False)
        row("hook: the same file, not new, is not asked about its catalogue name", a is None, repr(a))
        bl = os.path.join(tmp, "baseline.txt")
        with open(bl, "w") as f:
            f.write("# a kept finding\nzzbad\tE3\tsd = 1\n")
        row("baseline: a listed finding is left out", not unbaselined(lint_file(bad), load_baseline(bl)))
        row("baseline: an unlisted finding stays", len(unbaselined(lint_file(bad), load_baseline(os.path.join(tmp, "none")))) == 1)
    finally:
        for root, dirs, files in os.walk(tmp, topdown=False):
            for n in files:
                os.remove(os.path.join(root, n))
            for n in dirs:
                os.rmdir(os.path.join(root, n))
        os.rmdir(tmp)
    total = passed + failed
    if total < 15:
        print("selftest: only %d cases - nothing was really measured." % total)
        return 1
    print("bplint selftest: %d cases, %d failed" % (total, failed))
    return 1 if failed else 0


def main(argv):
    if "--hook" in argv:
        return hook_main()
    if "--selftest" in argv:
        return selftest()
    files = [a for a in argv if not a.startswith("--")]
    use_baseline = "--all" in argv
    if use_baseline:
        files = gplbp_programs()
    if not files:
        print(__doc__.split("\n\n")[0])
        return 2
    keep = load_baseline() if use_baseline else set()
    errors = warns = 0
    t0 = time.time()
    for p in files:
        try:
            tb = tables_for(tree_of(p))
        except OSError as e:
            print("bplint: cannot read the compiler's tables: %s" % e)
            return 2
        if tb.problems():
            print("bplint: cannot run - " + "; ".join(tb.problems()))
            return 2
        for f in unbaselined(lint_file(p, tb), keep):
            print(f)
            if f.warning:
                warns += 1
            else:
                errors += 1
    print("bplint: %d file(s), %d error(s), %d warning(s), %.2f s" % (len(files), errors, warns, time.time() - t0))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
