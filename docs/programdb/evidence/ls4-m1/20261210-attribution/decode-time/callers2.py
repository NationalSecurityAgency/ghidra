import re, collections
def read_text(p):
    b=open(p,"rb").read()
    return b.decode("utf-16") if b[:2] in (b"\xff\xfe",b"\xfe\xff") else b.decode("utf-8","replace")
samples=[]; frames=[]; instack=False
for line in read_text(".scratch/exec-sample.txt").splitlines():
    if line.startswith("jdk.ExecutionSample {"):
        if frames: samples.append(frames)
        frames=[]; instack=False; continue
    if "stackTrace = [" in line: instack=True; continue
    if instack:
        if line.strip()=="]": instack=False; continue
        s=line.strip()
        if not s: continue
        s=re.sub(r"\s+line:\s*\d+$","",s); s=re.sub(r"\((?:compiled code|native method|.*?)\)$","",s)
        frames.append(s)
if frames: samples.append(frames)
c=collections.Counter()
for f in samples:
    if len(f)>2 and f[0].startswith("java.util.HashMap.getNode"):
        c[f[2]]+=1
print("callers of HashMap.get (depth 2):")
for m,k in c.most_common(10): print("  %4d  %s" % (k,m))
c2=collections.Counter()
for f in samples:
    if f and ("pinBuffer" in f[0] or "unpinBuffer" in f[0]):
        c2[f[2] if len(f)>2 else "(none)"]+=1
print("\ncallers of pin/unpin FFI (depth 2):")
for m,k in c2.most_common(10): print("  %4d  %s" % (k,m))
