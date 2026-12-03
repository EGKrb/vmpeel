"""javascript-obfuscator (obfuscator.io)'s transformations undone, on the JavaScript peeler's tokenized text (string
literals are \\x01n\\x01 tokens there):

  * the string array: the array (a function returning it, or a variable), its rotation - an IIFE that shifts it
    until a checksum of parseInt()s of its entries equals a constant, evaluated here with JavaScript's number
    semantics - its accessor (an index offset; Base64 or RC4 encodings with their own alphabet) and the accessor's
    aliases; each call becomes its string;
  * control flow flattening: `var o = '2|0|1'.split('|'), i = 0; while (!![]) { switch (o[i++]) { case '0': ...;
    continue; ... } break; }` becomes the cases in their order;
  * proxy objects: `var p = {'abc': function(a, b) { return a + b; }, 'def': 'text'}` - p['abc'](x, y) becomes
    (x + y), p['def'] becomes 'text'.
"""

import base64
import math
import re

L = r"\x01\d+\x01"
ID = r"[A-Za-z_$][\w$]*"
NUM = r"0x[0-9a-fA-F]+|\d+(?:\.\d+)?"
B64_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="


def _num(s):
    return int(s, 16) if s.lower().startswith("0x") else (float(s) if "." in s else int(s))


def js_parse_int(s):
    """parseInt(s) (radix 10) as JavaScript computes it: NaN when no digits"""
    m = re.match(r"\s*([+-]?\d+)", s)
    return float(int(m.group(1))) if m else math.nan


def js_eval_arith(expr, call):
    """the value of an arithmetic expression of numbers, parseInt(call(...)), + - * / and parentheses, in
    double precision as JavaScript; call(args text) gives the string an accessor returns"""
    toks = re.findall(r"0x[0-9a-fA-F]+|\d+(?:\.\d+)?|parseInt|" + ID + r"\s*\([^()]*\)|[-+*/()]", expr)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def primary():
        t = take()
        if t == "(":
            v = add()
            if take() != ")":
                raise ValueError("parenthesis")
            return v
        if t == "-":
            return -unary_value()
        if t == "+":
            return unary_value()
        if t == "parseInt":
            if take() != "(":
                raise ValueError("parseInt")
            inner = take()
            if take() != ")":
                raise ValueError("parseInt")
            return js_parse_int(call(inner))
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+(?:\.\d+)?", t):
            return float(_num(t))
        raise ValueError(f"token {t}")

    def unary_value():
        return primary()

    def mul():
        v = primary()
        while peek() in ("*", "/"):
            op = take()
            r = primary()
            if op == "*":
                v = v * r
            else:
                v = v / r if r else (math.nan if v == 0 or v != v else math.copysign(math.inf, v) * math.copysign(1, r))
        return v

    def add():
        v = mul()
        while peek() in ("+", "-"):
            op = take()
            r = mul()
            v = v + r if op == "+" else v - r
        return v

    v = add()
    if pos[0] != len(toks):
        raise ValueError("trailing tokens")
    return v


def b64_decode(s):
    """obfuscator.io's Base64 (lowercase letters first), then UTF-8 (its decodeURIComponent of %xx)"""
    std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    t = s.translate(str.maketrans(B64_ALPHABET, std)).rstrip("=")
    data = base64.b64decode(t + "=" * (-len(t) % 4))
    return data.decode("utf-8", "replace")


def rc4_decode(s, key):
    data = b64_decode(s)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + ord(key[i % len(key)])) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for ch in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(chr(ord(ch) ^ S[(S[i] + S[j]) % 256]))
    return "".join(out)


def _balanced(text, start, open_ch="{", close_ch="}"):
    """the index after the bracket matching the one at `start`"""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def fold_numbers(text):
    """(0x1fc5+0x797+0x275b*-0x1) -> (2): integer expressions of + - * (numbersToExpressions), exact in JavaScript
    while they stay below 2^53"""
    pat = re.compile(r"\(\s*(-?\s*(?:0x[0-9a-fA-F]+|\d+)(?:\s*[-+*]\s*-?\s*(?:0x[0-9a-fA-F]+|\d+))+)\s*\)")

    def generated(expr):
        """the shape numbersToExpressions writes (hexadecimal terms only, three or more, or a * -0x1), not the
        program's own arithmetic (6 * 7 stays)"""
        nums = re.findall(r"0x[0-9a-fA-F]+|\d+", expr)
        return all(n.lower().startswith("0x") for n in nums) and (len(nums) >= 3 or re.search(r"\*\s*-\s*0x1\b", expr))

    def fold(m):
        if not generated(m.group(1)):
            return m.group()
        try:
            v = js_eval_arith(m.group(1), lambda c: (_ for _ in ()).throw(ValueError()))
        except (ValueError, IndexError):
            return m.group()
        if v != int(v) or abs(v) >= 2 ** 53:
            return m.group()
        v = int(v)
        return "(" + (hex(v) if v >= 0 else "-" + hex(-v)) + ")"
    # a whole argument too (between ( or , and , or ): the expression is all of it)
    arg = re.compile(r"(?<=[,(])(\s*-?\s*(?:0x[0-9a-fA-F]+|\d+)(?:\s*[-+*]\s*-?\s*(?:0x[0-9a-fA-F]+|\d+))+\s*)(?=[,)])")

    def fold_arg(m):
        if not generated(m.group(1)):
            return m.group()
        try:
            v = js_eval_arith(m.group(1), lambda c: (_ for _ in ()).throw(ValueError()))
        except (ValueError, IndexError):
            return m.group()
        if v != int(v) or abs(v) >= 2 ** 53:
            return m.group()
        v = int(v)
        return hex(v) if v >= 0 else "-" + hex(-v)
    for _ in range(8):
        new = arg.sub(fold_arg, pat.sub(fold, text))
        if new == text:
            break
        text = new
    return text


def string_array(p, text):
    """the string array's calls replaced by their strings (p: the peeler, for its tokens)"""
    # the array: function f(){var a=[...];f=function(){return a;};return f();}  or  var a=[...];
    m = re.search(r"function\s+(" + ID + r")\s*\(\s*\)\s*\{\s*(?:var|const|let)\s+(" + ID + r")\s*=\s*\[\s*(" + L +
                  r"(?:\s*,\s*" + L + r")*)\s*\]\s*;?\s*\1\s*=\s*function\s*\(\s*\)\s*\{\s*return\s+\2\s*;?\s*\}\s*;?\s*"
                  r"return\s+\1\s*\(\s*\)\s*;?\s*\}", text)
    if m:
        array_ref, items = m.group(1), [p.v(t) for t in re.findall(L, m.group(3))]
        array_call = re.escape(array_ref) + r"\s*\(\s*\)"
    else:
        m = re.search(r"(?:var|const|let)\s+(_0x[0-9a-f]+)\s*=\s*\[\s*(" + L + r"(?:\s*,\s*" + L + r")*)\s*\]", text)
        if not m:
            return text
        array_ref, items = m.group(1), [p.v(t) for t in re.findall(L, m.group(2))]
        array_call = re.escape(array_ref)
    # the accessor: a function of (index, key) whose body reaches the array and takes an offset off the index -
    # function g(a, b) { var c = f(); return g = function(d, e) { d = d - 0x1e0; ... }, g(a, b); } (v4),
    # function g(a, b) { a = a - 0x12f; var c = f(); var d = c[a]; return d; } (v5), var g = function(a, b) {...}
    acc = None
    for fm in re.finditer(r"(?:function\s+(" + ID + r")|(?:var|const|let)\s+(" + ID + r")\s*=\s*function)\s*\(\s*(" + ID +
                          r")\s*,\s*(" + ID + r")\s*\)\s*\{", text):
        end = _balanced(text, fm.end() - 1)
        body = text[fm.start():end]
        # the offset: a number, or an expression of numbers (numbersToExpressions)
        if end > 0 and re.search(array_call, body) and re.search(r"(" + ID + r")\s*=\s*\1\s*-\s*[(\d]", body):
            acc = (fm.group(1) or fm.group(2), fm.start(), end)
            break
    if not acc:
        return text
    acc_name = acc[0]
    body = text[acc[1]:acc[2]]
    mo = re.search(r"(" + ID + r")\s*=\s*\1\s*-\s*(\([-+*\s\dxa-fA-F]+\)|" + NUM + r")", body)
    try:
        off = int(js_eval_arith(mo.group(2), lambda c: (_ for _ in ()).throw(ValueError()))) if mo else 0
    except (ValueError, IndexError):
        return text
    values_in_body = [p.v(t) for t in re.findall(L, body)]
    encoding = "none"
    if B64_ALPHABET in values_in_body:
        # (rc4's % 256, folded from an expression: %(0x100))
        encoding = "rc4" if re.search(r"%\s*\(?\s*(?:0x100|256)\b", body) else "base64"

    def value(arr, idx, key):
        """the string at an index (a number, or a numeric string as JavaScript converts it)"""
        if isinstance(idx, str):
            idx = _num(idx.strip())
        i = int(idx) - off
        if not 0 <= i < len(arr):
            raise IndexError(i)
        s = arr[i]
        if encoding == "base64":
            return b64_decode(s)
        if encoding == "rc4":
            if not isinstance(key, str):
                raise ValueError("rc4 key")
            return rc4_decode(s, key)
        return s

    # aliases (var h = g;) and wrappers (function w(a, b, c) { return g(b - -0x2b2, a); }), chained
    aliases = {acc_name}
    wrappers = {}
    for _ in range(8):
        before = (len(aliases), len(wrappers))
        for am in re.finditer(r"(?:var|const|let|,)\s*(" + ID + r")\s*=\s*(" + ID + r")\s*(?=[;,])", text):
            if am.group(2) in aliases or am.group(2) in wrappers:
                aliases.add(am.group(1)) if am.group(2) in aliases else wrappers.setdefault(am.group(1), wrappers[am.group(2)])
        for wm in re.finditer(r"function\s+(" + ID + r")\s*\(([^()]*)\)\s*\{\s*return\s+(" + ID + r")\s*\(([^(){}]*)\)\s*;?\s*\}",
                              text):
            callee = wm.group(3)
            if callee in aliases or callee in wrappers:
                params = [x.strip() for x in wm.group(2).split(",") if x.strip()]
                wrappers[wm.group(1)] = (params, callee, [x.strip() for x in wm.group(4).split(",")])
        if (len(aliases), len(wrappers)) == before:
            break

    def evaluate(expr, env):
        """a wrapper's argument: one of its parameters, or arithmetic on them"""
        e = expr.strip()
        if e in env:
            return env[e]
        if re.fullmatch(L, e):
            return p.v(e)
        subst = re.sub(r"(?<![\w$])(" + ID + r")(?![\w$])",
                       lambda m: (repr(env[m.group(1)]) if isinstance(env.get(m.group(1)), (int, float)) else m.group())
                       if m.group(1) in env else m.group(), e)
        v = js_eval_arith(subst.replace("- -", "+ ").replace("--", "+"), lambda c: (_ for _ in ()).throw(ValueError()))
        if v != v or v != int(v):
            raise ValueError("index")
        return int(v)

    def call(name, args, arr, depth=0):
        if depth > 16:
            raise ValueError("wrapper chain")
        if name in aliases:
            return value(arr, args[0], args[1] if len(args) > 1 else None)
        params, callee, argexprs = wrappers[name]
        env = {pm: (args[i] if i < len(args) else None) for i, pm in enumerate(params)}
        return call(callee, [evaluate(x, env) for x in argexprs], arr, depth + 1)

    def literal(a):
        a = a.strip()
        if re.fullmatch(L, a):
            v = p.v(a)
            return v
        if re.fullmatch(r"-?\s*(?:" + NUM + r")", a):
            neg = a.startswith("-")
            v = _num(a.lstrip("-").strip())
            return -v if neg else v
        raise ValueError("argument")

    names = aliases | set(wrappers)
    callre = r"(?<![\w$.])(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + \
             r")\s*\(\s*((?:-?\s*(?:" + NUM + r")|" + L + r")(?:\s*,\s*(?:-?\s*(?:" + NUM + r")|" + L + r"))*)\s*\)"

    # the rotation: (function(a, b) { ... while (!![]) { try { var c = EXPR; if (c === b) break; else ... }
    rot = re.search(r"\(\s*function\s*\(\s*(" + ID + r")\s*,\s*(" + ID + r")\s*\)\s*\{", text)
    arr = list(items)

    def call_text(c):
        m2 = re.fullmatch(r"\s*(" + ID + r")\s*\((.*)\)\s*", c, re.S)
        if not m2 or m2.group(1) not in names:
            raise ValueError("call")
        return call(m2.group(1), [literal(x) for x in m2.group(2).split(",")], arr)
    rot_span = None
    while rot:
        rend = _balanced(text, text.index("{", rot.start()))
        tail = re.match(r"\s*\(\s*(" + ID + r")\s*,\s*(" + NUM + r")\s*\)\s*\)", text[rend:])
        rbody = text[rot.start():rend]
        if tail and tail.group(1) == array_ref:
            rot_span = (rot.start(), rend + tail.end())
        if tail and tail.group(1) == array_ref and "while" in rbody:
            target = float(_num(tail.group(2)))
            em = re.search(r"(?:var|let|const)\s+(" + ID + r")\s*=\s*(.*?);\s*if\s*\(\s*\1\s*===\s*" + re.escape(rot.group(2)),
                           rbody, re.S)
            if not em:
                break
            expr = em.group(2)
            for _ in range(len(arr) + 1):
                try:
                    v = js_eval_arith(expr, call_text)
                except (ValueError, IndexError, UnicodeDecodeError, ZeroDivisionError, KeyError, TypeError):
                    v = math.nan
                if v == target:
                    break
                arr.append(arr.pop(0))
            else:
                return text  # no rotation fits: leave it
            p.find("obfuscator", "obfuscator.io / javascript-obfuscator", 60,
                   f"string array {array_ref} rotated until its checksum is {tail.group(2)}")
            break
        if tail and tail.group(1) == array_ref:
            # older: shifted a constant number of times
            cnt = _num(tail.group(2))
            if re.search(r"\+\+\s*" + re.escape(rot.group(2)), rbody):
                cnt += 1
            for _ in range(cnt % max(1, len(arr)) if "while(--" in rbody.replace(" ", "") else 0):
                arr.append(arr.pop(0))
            break
        rot = re.compile(r"\(\s*function\s*\(\s*(" + ID + r")\s*,\s*(" + ID + r")\s*\)\s*\{").search(text, rend)

    def sub(mm):
        try:
            return p.tok(call(mm.group(1), [literal(x) for x in mm.group(2).split(",")], arr))
        except (IndexError, ValueError, UnicodeDecodeError, TypeError, KeyError):
            return mm.group()
    # (not inside the rotation: its checksum must keep calling the accessor until the whole machinery goes)
    if rot_span:
        new = re.sub(callre, sub, text[:rot_span[0]]) + text[rot_span[0]:rot_span[1]] + re.sub(callre, sub, text[rot_span[1]:])
    else:
        new = re.sub(callre, sub, text)
    if new != text:
        p.find("obfuscator", "obfuscator.io / javascript-obfuscator", 40,
               f"string array of {len(items)} ({encoding} encoding) through {acc_name}"
               + (f" and {len(wrappers)} wrapper(s)" if wrappers else ""))
        new = _remove_machinery(new, array_ref, acc_name, aliases, set(wrappers))
    return new


def _remove_machinery(text, array_ref, acc_name, names, wrappers=()):
    """the array, its accessor, its rotation, the accessor's aliases and wrappers taken out, when nothing else uses
    them"""
    out = text
    # wrappers no longer called (their own declarations only)
    for _ in range(8):
        changed = False
        for w in wrappers:
            m = re.search(r"function\s+" + re.escape(w) + r"\s*\(", out)
            if not m:
                continue
            end = _balanced(out, out.index("{", m.start()))
            rest = out[:m.start()] + out[end:]
            if end > 0 and not re.search(r"(?<![\w$.])" + re.escape(w) + r"(?![\w$])", rest):
                out = rest
                changed = True
        if not changed:
            break
    spans = []
    patterns = [(r"function\s+" + re.escape(array_ref) + r"\s*\(\s*\)\s*\{", False),
                (r"function\s+" + re.escape(acc_name) + r"\s*\(", False),
                (r"\(\s*function\s*\(\s*" + ID + r"\s*,\s*" + ID + r"\s*\)\s*\{", True)]
    for pattern, rotation in patterns:
        for m in re.finditer(pattern, out):
            end = _balanced(out, out.index("{", m.start()))
            if end < 0:
                continue
            if rotation:
                tail = re.match(r"\s*\(\s*" + re.escape(array_ref) + r"\s*,\s*[^)]*\)\s*\)\s*;?", out[end:])
                if not tail:
                    continue
                end += tail.end()
            spans.append((m.start(), end))
            break
    for a, b in sorted(spans, reverse=True):
        out = out[:a] + out[b:]
    alias = "|".join(re.escape(n) for n in names if n != acc_name) or "(?!)"
    acc = re.escape(acc_name)
    out = re.sub(r"(?:var|let|const)\s+(?:" + alias + r")\s*=\s*" + acc + r"\s*;", "", out)
    out = re.sub(r"((?:var|let|const)\s+)(?:" + alias + r")\s*=\s*" + acc + r"\s*,\s*", r"\1", out)
    out = re.sub(r",\s*(?:" + alias + r")\s*=\s*" + acc + r"(?=\s*[,;])", "", out)
    every = "|".join(re.escape(n) for n in list(names) + [array_ref])
    if re.search(r"(?<![\w$.])(?:" + every + r")(?![\w$])", out):
        return text  # still used somewhere: kept as it was
    return out.lstrip("\n")


def _call_value(call_text, arr, value):
    m = re.fullmatch(r"\s*" + ID + r"\s*\(\s*(" + NUM + r"|" + L + r")\s*(?:,\s*(" + L + r"|" + NUM + r"))?\s*\)\s*",
                     call_text)
    if not m:
        raise ValueError("call")
    return value(arr, m.group(1), m.group(2))


def control_flow(p, text):
    """switch-based flattening: the cases in the order of their sequence"""
    pat = re.compile(r"(?:(?:var|let|const)\s+|,\s*)(" + ID + r")\s*=\s*(" + L + r")\s*\[?\.?\s*(?:\[\s*(" + L + r")\s*\]|split)?"
                     r"\s*\(\s*(" + L + r")\s*\)\s*[,;]\s*(?:var|let|const)?\s*(" + ID + r")\s*=\s*(?:0x0|0)\s*;\s*"
                     r"while\s*\(\s*(?:!!\[\]|true|!0)\s*\)\s*\{\s*switch\s*\(\s*\1\s*\[\s*\5\s*\+\+\s*\]\s*\)\s*\{")
    for _ in range(64):
        m = pat.search(text)
        if not m:
            break
        sep_tok = m.group(4)
        seq = p.v(m.group(2)).split(p.v(sep_tok))
        switch_open = m.end() - 1
        switch_end = _balanced(text, switch_open)
        loop_open = text.rindex("{", m.start(), text.index("switch", m.start()))
        loop_end = _balanced(text, loop_open)
        if switch_end < 0 or loop_end < 0:
            break
        cases = _cases(p, text[switch_open + 1:switch_end - 1])
        if cases is None or not all(s in cases for s in seq):
            break
        out = []
        for s in seq:
            body = re.sub(r"\s*continue\s*;?\s*$", "", cases[s].strip())
            out.append(body)
        tail = text[loop_end:]
        # declared after a comma (var a = ..., o = ...): the declaration before it ends there
        head = text[:m.start()] + (";" if text[m.start()] == "," else "")
        text = head + "\n" + "\n".join(out) + "\n" + tail
        p.find("obfuscator", "control flow flattening", 60, f"a switch dispatcher over {len(seq)} cases undone")
    return text


def _cases(p, body):
    """{label: statements} of a switch body (no nested case at its depth)"""
    out, pos, depth, label, start = {}, 0, 0, None, 0
    i = 0
    while i < len(body):
        ch = body[i]
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth -= 1
        elif depth == 0 and body.startswith("case", i) and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] in "_$")):
            m = re.match(r"case\s*(" + L + r"|" + NUM + r")\s*:", body[i:])
            if m:
                if label is not None:
                    out[label] = body[start:i]
                t = m.group(1)
                label = p.v(t) if t.startswith("\x01") else str(_num(t))
                i += m.end()
                start = i
                continue
        i += 1
    if label is not None:
        out[label] = body[start:]
    return out or None


def proxy_objects(p, text):
    """proxy objects' members inlined: functions of one operator or one call, and constants"""
    decl = r"(?:(?:var|let|const)\s+|,\s*)({name})\s*=\s*\{{"
    for name0 in dict.fromkeys(m.group(1) for m in re.finditer(decl.format(name=ID), text)):
        # (found again in the text as it is now: inlining moves everything)
        m = re.search(decl.format(name=re.escape(name0)), text)
        if not m:
            continue
        start = text.index("{", m.start())
        end = _balanced(text, start)
        if end < 0:
            continue
        inner = text[start + 1:end - 1]
        members = {}
        ok = True
        # members: functions of one return, strings, numbers (the indexes javascript-obfuscator 5 moves into objects)
        for mm in re.finditer(r"(" + L + r"|" + ID + r")\s*:\s*(function\s*\(([^)]*)\)\s*\{\s*return\s+([^;{}]*?)\s*;?\s*\}|"
                              + L + r"|-?(?:" + NUM + r"))\s*(?:,|$)", inner):
            key = p.v(mm.group(1)) if mm.group(1).startswith("\x01") else mm.group(1)
            if mm.group(3) is not None or mm.group(2).startswith("function"):
                params = [x.strip() for x in (mm.group(3) or "").split(",") if x.strip()]
                members[key] = ("fn", params, mm.group(4))
            else:
                members[key] = ("const", mm.group(2))
        if not members or len(members) < 1:
            continue
        name = m.group(1)
        if re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:\[[^\]]*\]|\.\w+)\s*=[^=]", text):
            continue  # written to: not a proxy
        changed = [False]

        def access(mm2):
            key_tok = mm2.group(1) or mm2.group(2)
            key = p.v(key_tok) if key_tok.startswith("\x01") else key_tok
            mem = members.get(key)
            if not mem or mem[0] != "const":
                return mm2.group()
            changed[0] = True
            return mem[1]
        acc_re = r"(?<![\w$.])" + re.escape(name) + r"\s*(?:\[\s*(" + L + r")\s*\]|\.(" + ID + r"))(?!\s*\()"
        text = re.sub(acc_re, access, text)
        # calls: name[key](args): balanced arguments
        call_re = re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*(?:\[\s*(" + L + r")\s*\]|\.(" + ID + r"))\s*\(")
        pos = 0
        while True:
            cm = call_re.search(text, pos)
            if not cm:
                break
            key_tok = cm.group(1) or cm.group(2)
            key = p.v(key_tok) if key_tok.startswith("\x01") else key_tok
            mem = members.get(key)
            close = _balanced(text, cm.end() - 1, "(", ")")
            if not mem or mem[0] != "fn" or close < 0:
                pos = cm.end()
                continue
            args = _split_args(text[cm.end():close - 1])
            params, expr = mem[1], mem[2]
            if len(args) != len(params):
                pos = cm.end()
                continue
            new = expr
            for prm, arg in zip(params, args):
                new = re.sub(r"(?<![\w$.])" + re.escape(prm) + r"(?![\w$])", lambda _x, a=arg: "(" + a.strip() + ")", new)
            text = text[:cm.start()] + "(" + new + ")" + text[close:]
            changed[0] = True
            pos = cm.start() + 1
        if changed[0]:
            p.find("obfuscator", "obfuscator.io / javascript-obfuscator", 20, f"proxy object {name} inlined")
            text = _drop_unused_object(text, name)
    return text


def _drop_unused_object(text, name):
    """`var name = {...}` (or `, name = {...}` in a declaration list) removed when name is used nowhere else"""
    m = re.search(r"(?:(var|let|const)\s+|,\s*)" + re.escape(name) + r"\s*=\s*\{", text)
    if not m:
        return text
    end = _balanced(text, text.index("{", m.start()))
    rest = text[:m.start()] + text[end:]
    if re.search(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", rest):
        return text
    if m.group(1):
        # var name = {...};  or  var name = {...}, other = ...
        after = re.match(r"\s*;", text[end:]) or re.match(r"\s*,\s*", text[end:])
        if after and after.group().strip() == ",":
            return text[:m.start()] + m.group(1) + " " + text[end + after.end():]
        return text[:m.start()] + text[end + (after.end() if after else 0):]
    return rest


def _split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out
