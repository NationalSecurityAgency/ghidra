# Diff two JFR sample dumps (text) by inclusive frame counts.
import re
import sys
from collections import Counter


def load(path):
    raw = open(path, "rb").read()
    text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", errors="replace")
    stacks = []
    cur = None
    for line in text.splitlines():
        if "stackTrace = [" in line:
            cur = []
            stacks.append(cur)
            continue
        if cur is not None:
            s = line.strip()
            if s == "]":
                cur = None
                continue
            m = re.match(r"^([\w.$<>]+)\(", s)
            if m:
                cur.append(m.group(1))
    return stacks


def incl(stacks):
    c = Counter()
    for s in stacks:
        for name in set(s):
            c[name] += 1
    return c


on = load(sys.argv[1])
off = load(sys.argv[2])
con, coff = incl(on), incl(off)
print(f"ON samples={len(on)} OFF samples={len(off)}")
keys = sorted(set(con) | set(coff), key=lambda k: -(con[k] - coff[k]))
print(f"{'delta':>7} {'on%':>6} {'off%':>6}  frame")
for k in keys:
    d = con[k] - coff[k]
    if abs(d) < 15 and max(con[k], coff[k]) < 40:
        continue
    print(f"{d:7d} {100.0 * con[k] / max(len(on),1):6.2f} {100.0 * coff[k] / max(len(off),1):6.2f}  {k}")
