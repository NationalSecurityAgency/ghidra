import re, collections

def read_text(p):
    b = open(p, "rb").read()
    if b[:2] == b"\xff\xfe" or b[:2] == b"\xfe\xff":
        return b.decode("utf-16")
    return b.decode("utf-8", errors="replace")

alloc = collections.Counter(); alloc_bytes = collections.Counter(); cur = None
for line in read_text(".scratch/alloc-sample.txt").splitlines():
    s = line.strip()
    m = re.match(r"^objectClass = (\S+)", s)
    if m: cur = m.group(1)
    m = re.match(r"^weight = ([\d.]+) (\S+)$", s)
    if m and cur:
        w = float(m.group(1)); u = m.group(2)
        if u.startswith("kB"): w *= 1024
        elif u.startswith("MB"): w *= 1024*1024
        elif u.startswith("GB"): w *= 1024**3
        alloc_bytes[cur] += w; alloc[cur] += 1
tot = sum(alloc_bytes.values()) or 1
print("== allocation weight share (top 15) ==")
for c,b in alloc_bytes.most_common(15):
    print("%6.2f%%  n=%6d  %s" % (b/tot*100, alloc[c], c))
print("\n== decode hot classes ==")
for c in alloc_bytes:
    if any(k in c for k in ("ParserWalker","GenericAddress","ConstructState","ContextSet","PcodeEmit","AddressSet","RedBlackEntry")):
        print("%6.2f%%  n=%6d  %s" % (alloc_bytes[c]/tot*100, alloc[c], c))

incl = collections.Counter(); selfc = collections.Counter(); total = 0; frames = []; instack = False
for line in read_text(".scratch/exec-sample.txt").splitlines():
    if line.startswith("jdk.ExecutionSample {"):
        if frames:
            total += 1
            for m in set(frames): incl[m] += 1
            selfc[frames[0]] += 1
        frames = []; instack = False; continue
    if "stackTrace = [" in line: instack = True; continue
    if instack:
        if line.strip() == "]": instack = False; continue
        s = line.strip()
        if not s: continue
        s = re.sub(r"\s+line:\s*\d+$", "", s)
        s = re.sub(r"\((?:compiled code|native method|.*?)\)$", "", s)
        frames.append(s)
if frames:
    total += 1
    for m in set(frames): incl[m] += 1
    selfc[frames[0]] += 1
print("\n== execution samples total=%d ==" % total)
print("\n== inclusive: decode/address frames ==")
for m,c in incl.most_common():
    if any(k in m for k in ("ParserWalker","GenericAddress","SleighInstructionPrototype","PcodeEmit","SleighParserContext","readInstruction","Disassembler","InstructionPrototype","parse")):
        print("%6.2f%%  %s" % (c/total*100, m))
print("\n== top inclusive ==")
for m,c in incl.most_common(12): print("%6.2f%%  %s" % (c/total*100, m))
print("\n== top self ==")
for m,c in selfc.most_common(10): print("%6.2f%%  %s" % (c/total*100, m))
