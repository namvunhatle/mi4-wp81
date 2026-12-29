# Read-only NTFS, GPT and FFU readers. Works on a local FFU or over HTTP ranges
import sys,struct,os,urllib.request,concurrent.futures as cf,time
class Src:
    B=65536
    def __init__(s,u,cache=None): s.u=u; s.c=cache; s.f=None if u.startswith('http') else open(u,'rb'); s.n=0; cache and os.makedirs(cache,exist_ok=True)
    def blk(s,i):
        p=f'{s.c}/{i}'
        if os.path.exists(p): return open(p,'rb').read()
        for t in range(8):
            try:
                r=urllib.request.urlopen(urllib.request.Request(s.u,headers={'Range':f'bytes={i*s.B}-{(i+1)*s.B-1}','User-Agent':'curl/8'}),timeout=40); assert r.status==206; d=r.read(); break
            except Exception as e: time.sleep(1+t)
        else: raise IOError(i)
        open(p+'.t','wb').write(d); os.rename(p+'.t',p); s.n+=len(d); return d
    def read(s,o,n):
        if s.f: s.f.seek(o); return s.f.read(n)
        a,b=o//s.B,(o+n-1)//s.B
        with cf.ThreadPoolExecutor(8) as x: d=b''.join(x.map(s.blk,range(a,b+1)))
        return d[o-a*s.B:o-a*s.B+n]
class FFU:
    def __init__(s,src):
        s.s=src; h=struct.unpack('<I12sIIII',src.read(0,32)); c=h[2]*1024; al=lambda x:(x+c-1)//c*c
        o=al(h[0]+h[4]+h[5]); ih=struct.unpack('<I12sII',src.read(o,24)); s.man=src.read(o+24,ih[2]); o=al(o+ih[0]+ih[2])
        q=src.read(o,248); s.bs,nw,lw,nv,lv=struct.unpack_from('<5I',q,204); s.ver=struct.unpack_from('<HHHH',q,4)
        d=src.read(o+248+lv,lw); s.data=al(o+248+lv+lw); s.m={}; p=b=0
        for _ in range(nw):
            n,k=struct.unpack_from('<II',d,p); p+=8
            for i in range(n):
                m,ix=struct.unpack_from('<II',d,p); p+=8
                if m==0:
                    for j in range(k): s.m[ix+j]=b+j
            b+=k
    def read(s,o,n):
        r=b''
        while n:
            i,q=divmod(o,s.bs); k=min(n,s.bs-q)
            while i+(q+k)//s.bs in s.m and s.m.get(i+(q+k-1)//s.bs+1)==s.m.get(i,-9)+(q+k-1)//s.bs+1 and k<n: k=min(n,k+s.bs)
            r+=s.s.read(s.data+s.m[i]*s.bs+q,k) if i in s.m else bytes(k); o+=k; n-=k
        return r
class NTFS:
    def __init__(s,d,base):
        s.d=d; s.b=base; q=d.read(base,512); assert q[3:7]==b'NTFS',q[:16]; s.cl=512*q[13]; c=struct.unpack_from('<b',q,64)[0]; s.rs=1<<-c if c<0 else c*s.cl
        c=struct.unpack_from('<b',q,68)[0]; s.ix=1<<-c if c<0 else c*s.cl; s.mft=None
        r=s.fix(d.read(base+struct.unpack_from('<Q',q,48)[0]*s.cl,s.rs)); s.mft=s.attrs(r,0)[0x80,''][0]
    def fix(s,r):
        r=bytearray(r); u,n=struct.unpack_from('<HH',r,4)
        for i in range(1,n): r[i*512-2:i*512]=r[u+2*i:u+2*i+2]
        return bytes(r)
    def rec(s,n): return s.fix(s.rd(s.mft,n*s.rs,s.rs))
    def attrs(s,r,me):
        out={}; p=struct.unpack_from('<H',r,20)[0]
        while (t:=struct.unpack_from('<I',r,p)[0])!=0xffffffff:
            ln=struct.unpack_from('<I',r,p+4)[0]; nm=r[p+struct.unpack_from('<H',r,p+10)[0]:][:2*r[p+9]].decode('utf-16le'); fl=struct.unpack_from('<H',r,p+12)[0]
            if not r[p+8]: l,o=struct.unpack_from('<IH',r,p+16); v=(r[p+o:p+o+l],None,l,fl)
            else:
                svcn=struct.unpack_from('<Q',r,p+16)[0]; sz=struct.unpack_from('<Q',r,p+48)[0]; q=p+struct.unpack_from('<H',r,p+32)[0]; runs=[]; l=0
                while r[q]:
                    a,b=r[q]&15,r[q]>>4; n=int.from_bytes(r[q+1:q+1+a],'little'); l+=int.from_bytes(r[q+1+a:q+1+a+b],'little',signed=True); runs.append((n,l if b else None)); q+=1+a+b
                v=(None,runs,sz,fl)
            if (t,nm) in out and v[1]: o=out[t,nm]; out[t,nm]=(None,o[1]+v[1],o[2] if svcn else v[2],fl)
            else: out[t,nm]=[v][0]
            p+=ln
        if s.mft and (0x20,'') in out:
            L=s.val(out[0x20,'']); p=0; seen={me}
            exts=[]
            while p<len(L):
                ref=int.from_bytes(L[p+16:p+22],'little')
                if ref not in seen: seen.add(ref); exts.append(ref)
                p+=struct.unpack_from('<H',L,p+4)[0]
            for e in exts:
                for k,v in s.attrs(s.rec(e),e).items():
                    if k[0]==0x20: continue
                    if k in out and v[1]: out[k]=(None,out[k][1]+v[1],out[k][2] or v[2],v[3])
                    else: out[k]=v
        return {k:((v[1],v[2],v[3]) if s.mft is None and v[1] else v) for k,v in out.items()}
    def rd(s,runs,o,n):
        r=b''; pos=0
        for c,l in runs:
            e=pos+c*s.cl
            while n and pos<=o<e: k=min(n,e-o); r+=s.d.read(s.b+l*s.cl+o-pos,k) if l is not None else bytes(k); o+=k; n-=k
            pos=e
        return r
    def val(s,v): return v[0] if v[1] is None else s.rd(v[1],0,v[2])
    def ls(s,n):
        a=s.attrs(s.rec(n),n); out={}
        def ent(b,p):
            while True:
                ref=int.from_bytes(b[p:p+6],'little'); l,kl,f=struct.unpack_from('<HHH',b,p+8)
                if f&2: return
                out[b[p+16+66:p+16+66+2*b[p+16+64]].decode('utf-16le').lower()]=ref; p+=l
        r=s.val(a[0x90,'$I30']); ent(r,16+struct.unpack_from('<I',r,16)[0])
        if (0xa0,'$I30') in a:
            x=s.val(a[0xa0,'$I30'])
            for i in range(0,len(x),s.ix):
                if x[i:i+4]==b'INDX': b=s.fix(x[i:i+s.ix]); ent(b,24+struct.unpack_from('<I',b,24)[0])
        return out
    def path(s,p):
        n=5
        for c in p.lower().strip('/').split('/'): n=s.ls(n)[c]
        return n
    def file(s,n):
        a=s.attrs(s.rec(n),n)
        v=a.get((0x80,''))
        if v is None or v[3]&0xff or (0x80,'WofCompressedData') in a: raise IOError('compressed or special file '+str([k for k in a]))
        return s.val(v)
def gpt(d):
    h=d.read(512,512); assert h[:8]==b'EFI PART'; lba,n,z=struct.unpack_from('<QII',h,72); t=d.read(lba*512,n*z)
    return {t[i*z+56:i*z+128].decode('utf-16le').strip('\0'):struct.unpack_from('<QQ',t,i*z+32) for i in range(n) if any(t[i*z:i*z+16])}
if __name__=='__main__':
    s=Src(sys.argv[1],sys.argv[2]); out=sys.argv[3]; d=FFU(s); print('FFU',d.ver,[l for l in d.man.decode('latin1').splitlines() if 'OSVersion' in l or 'PlatformId' in l]); g=gpt(d); print(len(g),'partitions')
    v=NTFS(d,g['MainOS'][0]*512); S=v.path('Windows/System32'); L=v.ls(S); D=v.ls(L['drivers']); print('System32',len(L),'drivers',len(D)); os.makedirs(out+'/drivers',exist_ok=True)
    open(out+'/list.txt','w').write('\n'.join(['S '+x for x in sorted(L)]+['D '+x for x in sorted(D)]))
    for f in sys.argv[4:]:
        try:
            m,o=(L,out) if f in L else (D,out+'/drivers'); b=v.file(m[f]); open(f'{o}/{f}','wb').write(b); print('ok',f,len(b),b[:2],flush=True)
        except Exception as e: print('ERROR',f,repr(e),flush=True)
    print('downloaded KB',s.n//1000)
