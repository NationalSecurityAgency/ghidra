# Summarize a JFR recording (jdk.ExecutionSample) by leaf method and by
# inclusive stack frame. Input is `jfr print --events jdk.ExecutionSample --stack-depth 64`
# output (also accepts JSON via --json). Usage:
#   jfr print --events jdk.ExecutionSample --stack-depth 64 file.jfr > samples.txt
#   python summarize-jfr.py samples.txt
import re
import sys
from collections import Counter

stacks = []
cur = None
raw = open(sys.argv[1], "rb").read()
text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", errors="replace")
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
        m = re.match(r"^([\w.$<>]+)\((.*)\)\s+line: (\d+)", s)
        if m:
            cur.append(f"{m.group(1)}({m.group(2)}:{m.group(3)})")
        elif s:
            cur.append(s)

print(f"samples={len(stacks)}")
leaf = Counter(s[0] for s in stacks if s)
print("\n== LEAF (inclusive of frame name only) ==")
for name, n in leaf.most_common(40):
    print(f"{n:6d} {100.0 * n / max(len(stacks), 1):5.2f}%  {name.split('(')[0]}")

incl = Counter()
for s in stacks:
    for name in set(f.split("(")[0] for f in s):
        incl[name] += 1
print("\n== INCLUSIVE (frame anywhere in stack) ==")
for name, n in incl.most_common(60):
    print(f"{n:6d} {100.0 * n / max(len(stacks), 1):5.2f}%  {name}")
