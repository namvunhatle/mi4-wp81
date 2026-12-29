# mkflash.py: flash/wp81mi4.img (sparse) + flash/rawprogram0.xml. Writes only GPT, UEFI_*_NV, EFIESP, MainOS and Data.
import struct,uuid,zlib,os,importlib.util
def L(n):
    sp=importlib.util.spec_from_file_location(n,os.path.join(os.path.dirname(os.path.abspath(__file__)),n+'.py')); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
R=L('rntfs')
D=30777344; SS=512; MAIN=524288; ML=5039680; DATA=MAIN+ML; DL=19853312; EFI=154624; EL=65536
class Raw:
    def __init__(s,p): s.f=open(p,'rb')
    def read(s,o,n): s.f.seek(o); return s.f.read(n)
w=Raw('win10.img'); h=w.read(512,512); lba,n,z=struct.unpack_from('<QII',h,72); assert (lba,n,z)==(2,128,128); T=bytearray(w.read(1024,n*z))
def ent(nm):
    for i in range(n):
        if T[i*z+56:i*z+128].decode('utf-16le').strip('\0')==nm: return i*z
g=lambda x:uuid.UUID(x).bytes_le
o=ent('MainOS'); struct.pack_into('<QQ',T,o+32,MAIN,MAIN+ML-1); assert T[o+16:o+32]==g('a76b8ce2-0187-4c13-8fca-8651c9b0620a')
o=ent('Data'); struct.pack_into('<QQ',T,o+32,DATA,DATA+DL-1); T[o+16:o+32]=g('bd82d2ee-bef3-470f-8de3-ffa1f249f84b')
o=ent('DPP'); T[o+16:o+32]=g('f506ebfd-fbb7-4775-8347-d508472709db')
o=ent('EFIESP'); assert struct.unpack_from('<QQ',T,o+32)==(EFI,EFI+EL-1)
P=sorted(struct.unpack_from('<QQ',T,i*z+32) for i in range(n) if any(T[i*z:i*z+16])); assert all(a[1]<b[0] for a,b in zip(P,P[1:])) and P[-1][1]<=D-34
def hdr(my,alt,el):
    x=bytearray(h[:92]); struct.pack_into('<I',x,16,0); struct.pack_into('<QQQQ',x,24,my,alt,34,D-34); struct.pack_into('<Q',x,72,el); struct.pack_into('<I',x,88,zlib.crc32(T)); struct.pack_into('<I',x,16,zlib.crc32(bytes(x))); return bytes(x)+bytes(420)
mbr=bytearray(w.read(0,512)); struct.pack_into('<I',mbr,446+12,D-1)
f=open('flash/wp81mi4.img','wb'); f.truncate(D*SS); C=[]
def put(sec,b): f.seek(sec*SS); f.write(b)
put(0,bytes(mbr)+hdr(1,D-1,2)+bytes(T)); C.append((0,34))
put(D-33,bytes(T)+hdr(D-1,1,D-33)); C.append((D-33,33))
C+=[(2048,512),(3072,512)]                      # UEFI_BS_NV, UEFI_RT_NV = 0
e=bytearray(open('hybrid/efiesp.fat','rb').read()); assert len(e)==EL*SS; struct.pack_into('<I',e,28,EFI); put(EFI,e); C.append((EFI,EL))
def ntfs(p,base,ln):
    v=R.NTFS(Raw(p),0); q=v.d.read(0,512); tot=struct.unpack_from('<Q',q,40)[0]; assert tot==ln-1 and os.path.getsize(p)==ln*SS; sc=v.cl//SS
    bm=v.val(v.attrs(v.rec(6),6)[0x80,'']); c=0; N=tot//sc; r=[]
    while c<N:
        if bm[c>>3]>>(c&7)&1:
            s=c
            while c<N and bm[c>>3]>>(c&7)&1: c+=1
            r.append([s*sc,(c-s)*sc])
        else: c+=1
    m=[r[0]]
    for a,b in r[1:]:
        if a-(m[-1][0]+m[-1][1])<=2048: m[-1][1]=a+b-m[-1][0]
        else: m.append([a,b])
    for a,b in m:
        k=0
        while k<b: x=v.d.read((a+k)*SS,min(2048,b-k)*SS); (x.count(0)!=len(x)) and put(base+a+k,x); k+=2048
        C.append((base+a,b))
    x=bytearray(q); struct.pack_into('<I',x,28,base); put(base,x); y=bytearray(v.d.read((ln-1)*SS,SS)); assert y[3:7]==b'NTFS'; struct.pack_into('<I',y,28,base); put(base+ln-1,y); C.append((base+ln-1,1))
ntfs('hybrid/main.ntfs',MAIN,ML); ntfs('data81.ntfs',DATA,DL); f.close()
C.sort(key=lambda x:(x[0]==0,x[0]))              # primary GPT is written last
A=[(0,34),(2048,512),(3072,512),(EFI,EL),(MAIN,ML),(DATA,DL),(D-33,33)]
assert all(any(a<=s and s+k<=a+b for a,b in A) for s,k in C)
with open('flash/rawprogram0.xml','w') as x:
    x.write('<?xml version="1.0" ?>\n<data>\n')
    for i,(s,k) in enumerate(C): x.write(f'<program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="{s}" filename="wp81mi4.img" label="wp81_{i}" num_partition_sectors="{k}" physical_partition_number="0" size_in_KB="{k/2}" sparse="false" start_byte_hex="{hex(s*512)}" start_sector="{s}"/>\n')
    x.write('</data>\n')
print('segments',len(C),'MB to write',sum(k for _,k in C)//2048)
