# dump.py <disk.img|rom.ffu> <partition> <out>: copy one partition to a sparse file
import importlib.util,os,sys
def L(n):
    sp=importlib.util.spec_from_file_location(n,os.path.join(os.path.dirname(os.path.abspath(__file__)),n+'.py')); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
E=L('extract'); R=E.R; p,part,out=sys.argv[1:]
d=R.FFU(R.Src(p)) if p.lower().endswith('.ffu') else E.Raw(p); a,b=R.gpt(d)[part]; n=(b-a+1)*512; o=0
with open(out,'wb') as f:
    f.truncate(n)
    while o<n:
        x=d.read(a*512+o,min(1<<20,n-o))
        if x.count(0)!=len(x): f.seek(o); f.write(x)
        o+=1<<20
