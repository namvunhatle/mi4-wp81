# ffu2img.py <in.ffu> <out.img> [size]: expand an FFU v1 image with one store
import sys,struct
f=open(sys.argv[1],'rb'); h=struct.unpack('<I12sIIII',f.read(32)); c=h[2]*1024
al=lambda x:(x+c-1)//c*c
o=al(h[0]+h[4]+h[5]); f.seek(o); ih=struct.unpack('<I12sII',f.read(24)); f.read(ih[2]) 
o=al(o+ih[0]+ih[2]); f.seek(o); s=f.read(248)
upd,maj,mn,fmaj,fmin=struct.unpack_from('<IHHHH',s,0); plat=s[12:204].split(b'\0')[0]
bs,nw,lw,nv,lv=struct.unpack_from('<5I',s,204)
print('ver',maj,mn,fmaj,fmin,plat,'block',hex(bs),'descs',nw,'len',lw,'val',nv,lv,'rest',struct.unpack_from('<6I',s,224))
f.seek(o+248+lv); d=f.read(lw); data=al(o+248+lv+lw)
p=0;b=0;size=0;w=[]
for _ in range(nw):
    n,cnt=struct.unpack_from('<II',d,p); p+=8
    for i in range(n):
        m,ix=struct.unpack_from('<II',d,p); p+=8; w.append((m,ix,b,cnt))
    b+=cnt
assert p<=lw
size=max((ix+k)*bs for m,ix,_,k in w if m==0); end=[x for x in w if x[0]==2]
print('blocks',b,'max',hex(size),'end-relative',end,'method',{x[0] for x in w})
g=open(sys.argv[2],'wb'); size=int(sys.argv[3],0) if len(sys.argv)>3 else size; g.truncate(size)
for m,ix,src,k in w:
    pos=ix*bs if m==0 else size-(ix+1)*bs
    if m not in(0,2): raise SystemExit('method?')
    f.seek(data+src*bs); g.seek(pos); buf=f.read(k*bs); assert len(buf)==k*bs; g.write(buf)
