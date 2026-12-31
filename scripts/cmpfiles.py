# cmpfiles.py <hybrid MainOS>: every file must equal its source, every driver must be in a signed catalog
import importlib.util,os,sys,hashlib,struct
def L(n):
    sp=importlib.util.spec_from_file_location(n,os.path.join(os.path.dirname(os.path.abspath(__file__)),n+'.py')); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
T=L('tree'); R=T.R
class Raw:
    def __init__(s,p): s.f=open(p,'rb')
    def read(s,o,n): s.f.seek(o); return s.f.read(n)
v=R.NTFS(Raw(sys.argv[1]),0); F,bad,_=T.walk(v); src=lambda t,n: open(t+n,'rb').read() if os.path.exists(t+n) else None
import collections; c=collections.Counter(); X=[]; D={}
camera = L('camera').profiles()
for r,n in F:
    b=v.file(r); D[n]=b; o,w=src('t81',n),src('t10',n)
    if n.endswith('/config/system') or n.endswith('/config/software'): k='hybrid hive' if b==open('hybrid/'+n.split('/')[-1],'rb').read() else 'BAD'
    elif n in camera: k='camera' if b == camera[n] else 'BAD'
    elif b==o: k='8.1'
    elif b==w: k='Mi4'
    else: k='BAD'
    c[k]+=1; k=='BAD' and X.append(n)
old={l.split('\t')[1].strip() for l in open('t81.idx')}
missing = old - D.keys()
required = {'/windows/system32/config/software', '/windows/system32/config/system'}
missing_hives = required - D.keys()
print(dict(c),'missing from 8.1:',len(missing),'bad:',X[:5])
if missing_hives:
    print('Missing registry hives:', sorted(missing_hives))
K=L('catalog'); ah=K.ah; J=b''.join(b for n,b in D.items() if n.endswith('.cat')); no=[]
dr=[n for n in D if '/drivers/' in n and n.endswith('.sys') or n.split('/')[-1].startswith('halext')]
for n in dr:
    if ah(D[n],hashlib.sha256)[0] not in J: no.append(n)
print('driver',len(dr),'not in any catalog:',no)
missing_camera = camera.keys() - D.keys()
if missing_camera:
    print('Missing camera profiles:', sorted(missing_camera))
sys.exit(bool(no or X or missing_hives or missing_camera))
