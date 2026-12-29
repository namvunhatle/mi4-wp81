# hv.py <hive> <out.txt>: small read-only registry hive reader
import struct,sys
class Hive:
    def __init__(s,p): s.b=open(p,'rb').read(); assert s.b[:4]==b'regf'; s.root=struct.unpack_from('<I',s.b,36)[0]
    def cell(s,o): o+=4096; n=-struct.unpack_from('<i',s.b,o)[0]; return s.b[o+4:o+n]
    def key(s,o):
        c=s.cell(o); assert c[:2]==b'nk'; f=struct.unpack_from('<H',c,2)[0]; ns,=struct.unpack_from('<I',c,20); sl,=struct.unpack_from('<I',c,28); nv,vl=struct.unpack_from('<II',c,36); nl,=struct.unpack_from('<H',c,72)
        nm=c[76:76+nl]; return nm.decode('latin1' if f&32 else 'utf-16le'),ns,sl,nv,vl,f
    def subs(s,k):
        if not k[1]: return
        def li(o):
            c=s.cell(o); n,=struct.unpack_from('<H',c,2)
            if c[:2]==b'ri':
                for i in range(n): yield from li(struct.unpack_from('<I',c,4+4*i)[0])
            else:
                w=4 if c[:2]==b'li' else 8
                for i in range(n): yield struct.unpack_from('<I',c,4+w*i)[0]
        for o in li(k[2]): yield o
    def vals(s,k):
        if not k[3]: return
        L=s.cell(k[4])
        for i in range(k[3]):
            c=s.cell(struct.unpack_from('<I',L,4*i)[0]); nl,ln,do,t,f=struct.unpack_from('<HIIIH',c,2); nm=c[20:20+nl].decode('latin1' if f&1 else 'utf-16le')
            if ln>>31: d=c[8:8+(ln&0x7fffffff)]
            else:
                q=s.cell(do) if ln else b''
                if q[:2]==b'db' and ln>16344:
                    n,lo=struct.unpack_from('<HI',q,2); l=s.cell(lo); d=b''.join(s.cell(struct.unpack_from('<I',l,4*j)[0])[:16344] for j in range(n))[:ln]
                else: d=q[:ln]
            yield nm,t,d
    def walk(s,o=None,p=''):
        k=s.key(s.root if o is None else o); p=p+'\\'+k[0] if o is not None else ''
        yield p,k,{n:(t,d) for n,t,d in s.vals(k)}
        for x in s.subs(k): yield from s.walk(x,p)
def show(t,d):
    if t in(1,2): return repr(d.decode('utf-16le','replace').rstrip('\0'))
    if t==7: return 'multi:'+repr(d.decode('utf-16le','replace').rstrip('\0').split('\0'))
    if t==4 and len(d)==4: return f'dword:{struct.unpack("<I",d)[0]:x}'
    return f'hex({t:x}):{len(d)}:{d[:400].hex()}'
if __name__=='__main__':
    with open(sys.argv[2],'w') as f:
        for p,k,v in Hive(sys.argv[1]).walk():
            f.write(f'[{p}]\n'); [f.write(f'  {n}={show(*x)}\n') for n,x in v.items()]
