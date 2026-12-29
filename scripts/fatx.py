# fatx.py <disk.img|rom.ffu> <partition> <outdir>: copy a FAT12/16 partition
import sys,os,struct,importlib.util
sp=importlib.util.spec_from_file_location('extract',os.path.join(os.path.dirname(os.path.abspath(__file__)),'extract.py')); E=importlib.util.module_from_spec(sp); sp.loader.exec_module(E); R=E.R
p,part,out=sys.argv[1:]; d=R.FFU(R.Src(p)) if p.endswith('.ffu') else E.Raw(p); a,b=R.gpt(d)[part]; v=d.read(a*512,(b-a+1)*512)
bps,spc,rsv,nf,ne,ts,_,fs=struct.unpack_from('<HBHBHHBH',v,11); assert bps in(512,1024,2048,4096),'not FAT'
ts=ts or struct.unpack_from('<I',v,32)[0]
root=(rsv+nf*fs)*bps; data=root+ne*32; cl=spc*bps; f0=rsv*bps; nc=(ts*bps-data)//cl; f12=nc<4085
def nx(c):
    if f12: x=struct.unpack_from('<H',v,f0+c*3//2)[0]; x=x>>4 if c&1 else x&4095; return x if x<0xff0 else 0xffff
    return struct.unpack_from('<H',v,f0+2*c)[0]
def chain(c):
    r=[]
    while 2<=c<0xfff0: r.append(v[data+(c-2)*cl:data+(c-1)*cl]); c=nx(c)
    return b''.join(r)
def walk(b,o):
    os.makedirs(o,exist_ok=True); L=''
    for i in range(0,len(b),32):
        e=b[i:i+32]
        if e[0]==0: break
        if e[0]==0xe5: L=''; continue
        if e[11]==15: L=(e[1:11]+e[14:26]+e[28:32]).decode('utf-16le','replace').split('\0')[0].rstrip('\uffff')+L; continue
        n=L or (e[:8].decode('latin1').strip()+('.'+e[8:11].decode('latin1').strip() if e[8:11].strip() else '')); L=''
        if e[11]&8 or n in('.','..'): continue
        assert '/' not in n
        c,s=struct.unpack_from('<HI',e,26)
        if e[11]&16: walk(chain(c),o+'/'+n)
        else: open(o+'/'+n,'wb').write(chain(c)[:s])
walk(v[root:data],out)
