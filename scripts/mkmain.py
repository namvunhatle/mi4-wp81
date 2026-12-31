# run inside a user namespace: mkmain.py <W10 MainOS mount> <hybrid MainOS mount>
import os,sys,shutil,filecmp
A,B=sys.argv[1:]; NEW=[]
def rs(root,p,mk=False):
    q=root
    for x in p.strip('/').split('/'):
        try: m=[n for n in os.listdir(q) if n.lower()==x.lower()]
        except NotADirectoryError: return None
        if not m:
            if not mk: return None
            return ('new',q,p)
        q+='/'+m[0]
    return q
def put(p,srcfile=None):
    s=rs(A,p); parts=p.strip('/').split('/'); q=B; src=A
    for x in parts[:-1]:
        m=[n for n in os.listdir(q) if n.lower()==x.lower()]; ms=[n for n in os.listdir(src) if n.lower()==x.lower()]; src+='/'+ms[0]
        if m: q+='/'+m[0]
        else: q+='/'+ms[0]; os.mkdir(q); print('new folder',q[len(B):])
    m=[n for n in os.listdir(q) if n.lower()==parts[-1].lower()]; new=not m; d=q+'/'+(m[0] if m else os.path.basename(s))
    if m and os.stat(d).st_nlink>1: print('WARNING hardlink',d[len(B):],os.stat(d).st_nlink)
    b=open(srcfile or s,'rb').read()
    with open(d,'wb') as f: f.write(b)
    if new: NEW.append(d[len(B):])
    assert open(d,'rb').read()==b; return new
SK=('/programs/','/programdata/','/windows/imageupdate/'); SKF={'provisionservice.exe','qcimsdatadaemon8974.dll','qcimsqmidaemon8974.dll','qcimsrtpsvc8974.dll','qcimsvt8974.dll','qcimsvtmf8974.dll','qcimsvtwnisvc8974.dll','qcrcspressvc8974.dll','rcs.dll','vcel8974.dll','vibratekeyservice.exe'}
n=r=0
for l in open('owner.tsv'):
    k,p=l.split('\t')[:2]
    if k!='OEM' or p.startswith(SK) or p.split('/')[-1] in SKF: continue
    x=put(p); n+=x; r+=not x
print('files added',n,'replaced',r); c=0
cr=[d for d,_,f in os.walk(A+'/Windows') if d.lower().endswith('{f750e6c3-38ee-11d1-85e5-00c04fc295ee}') and '/catroot/' in d.lower()][0]
for f in os.listdir(cr):
    if not f.lower().startswith('microsoft'): put(cr[len(A):]+'/'+f); c+=1
print('Mi 4 catalogs',c)
from camera import profiles
for name, data in profiles().items():
    with open(rs(B, name), 'r+b') as target:
        if len(target.read()) != len(data):
            raise ValueError(name)
        target.seek(0)
        target.write(data)
for h in('system','software'): put('/windows/system32/config/'+h,'hybrid/'+h)
os.sync()
