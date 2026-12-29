# fsdeep.py <raw NTFS image>...: cross-check clusters, $Bitmap, folders and MFT (read-only)
import sys,os,struct,importlib.util
sp=importlib.util.spec_from_file_location('rntfs',os.path.join(os.path.dirname(os.path.abspath(__file__)),'rntfs.py')); R=importlib.util.module_from_spec(sp); sp.loader.exec_module(R)
class Raw:
    def __init__(s,p): s.f=open(p,'rb')
    def read(s,o,n): s.f.seek(o); return s.f.read(n)
def fixok(r):
    u,n=struct.unpack_from('<HH',r,4); return all(r[i*512-2:i*512]==r[u:u+2] for i in range(1,n))
def go(p):
    v=R.NTFS(Raw(p),0); q=v.d.read(0,512); tot=struct.unpack_from('<Q',q,40)[0]*512//v.cl; own=bytearray(tot); E=[]; use={}; dirs=[]
    raw=v.val(v.attrs(v.rec(0),0)[0x80,'']); N=len(raw)//v.rs; mb=v.val(v.attrs(v.rec(0),0)[0xb0,''])
    for i in range(N):
        r=raw[i*v.rs:(i+1)*v.rs]; bit=mb[i>>3]>>(i&7)&1
        if r[:4]!=b'FILE':
            if bit: E.append(('MFT bit set, no FILE record',i))
            continue
        fl=struct.unpack_from('<H',r,22)[0]
        if (fl&1)!=bit and i>=24: E.append(('MFT bit mismatch',i,fl,bit))
        if not fl&1: continue
        if not fixok(r): E.append(('bad fixup',i)); continue
        r=v.fix(r); base=int.from_bytes(r[32:38],'little'); use[i]=(struct.unpack_from('<H',r,16)[0],fl,base)
        o=struct.unpack_from('<H',r,20)[0]
        while (t:=struct.unpack_from('<I',r,o)[0])!=0xffffffff:
            ln=struct.unpack_from('<I',r,o+4)[0]
            if r[o+8]:
                k=o+struct.unpack_from('<H',r,o+32)[0]; l=0
                while r[k]:
                    a,b=r[k]&15,r[k]>>4; n=int.from_bytes(r[k+1:k+1+a],'little')
                    if b:
                        l+=int.from_bytes(r[k+1+a:k+1+a+b],'little',signed=True)
                        if i!=8 or True:
                            if l+n>tot: E.append(('run past the end',i,l,n))
                            else:
                                if any(own[l:l+n]): E.append(('cluster used twice',i,hex(t),l,n))
                                own[l:l+n]=b'\1'*n
                    k+=1+a+b
            o+=ln
    bm=v.val(v.attrs(v.rec(6),6)[0x80,'']); leak=miss=0
    for c in range(0,tot,8):
        x=bm[c>>3]; y=sum(own[c+j]<<j for j in range(min(8,tot-c)))
        if x!=y:
            m=(1<<min(8,tot-c))-1; miss+=bin(y&~x&m).count('1'); leak+=bin(x&~y&m).count('1')
    nd=ne=0
    for i,(s,fl,base) in use.items():
        if fl&2 and not base:
            nd+=1
            try:
                for n,ref in v.ls(i).items():
                    ne+=1
                    if ref not in use or not use[ref][1]&1: E.append(('entry points to a missing file',i,n,ref))
            except Exception as e: E.append(('bad folder',i,repr(e)))
    ref={r for i,(s,fl,b) in use.items() if fl&2 and not b for r in v.ls(i).values()}; orph=[i for i,(s,fl,b) in use.items() if not b and i>=24 and i not in ref]
    print(p,'| records',len(use),'folders',nd,'entries',ne,'| used but free in bitmap:',miss,'| leaked:',leak,'| orphans',len(orph),'| errors',len(E),E[:6]); return not E and not miss
if __name__=='__main__':
    import concurrent.futures as cf
    with cf.ProcessPoolExecutor(3) as x: r=list(x.map(go,sys.argv[1:]))
    sys.exit(0 if all(r) else 1)
