import re, collections
def read_text(p):
    b = open(p,"rb").read()
    return b.decode("utf-16") if b[:2] in (b"\xff\xfe",b"\xfe\xff") else b.decode("utf-8","replace")
samples = []
frames=[]; instack=False
for line in read_text(".scratch/exec-sample.txt").splitlines():
    if line.startswith("jdk.ExecutionSample {"):
        if frames: samples.append(frames)
        frames=[]; instack=False; continue
    if "stackTrace = [" in line: instack=True; continue
    if instack:
        if line.strip()=="]": instack=False; continue
        s=line.strip()
        if not s: continue
        s=re.sub(r"\s+line:\s*\d+$","",s)
        s=re.sub(r"\((?:compiled code|native method|.*?)\)$","",s)
        frames.append(s)
if frames: samples.append(frames)
print("samples:",len(samples))
def callers(top):
    c=collections.Counter()
    for f in samples:
        if f and top in f[0]:
            c[f[1] if len(f)>1 else "(none)"]+=1
    return c
for top in ("HashMap.getNode","callPinBuffer","callUnpinBuffer","GenericAddress.<init>","checkValidStateRaw","LambdaForm$MH"):
    c=callers(top); n=sum(c.values())
    print("\n-- callers of %s (self samples=%d, %.2f%%) --" % (top,n,n/len(samples)*100))
    for m,k in c.most_common(7): print("   %4d  %s" % (k,m))
