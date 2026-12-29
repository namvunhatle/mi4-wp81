# unlock.py <folder with the two .reg files>: developer + interop unlock of hybrid/{system,software}, in place.
# Capability classes already on a rule are kept; the third-party class is added.
import sys,re,hashlib,hivex
SHA={'Developer Unlock.reg':'5026caa3ca8886f275ca74ea82896122621d8d8bd0c905e8cf5df7e09591fbe6','Interop Unlock.reg':'42e6956cf28e46f9e9d75885f5b2bf06e03d47c9ba3f09e55d7118beb384b78e'}
def reg(b):
    t=re.sub(r'\\\n\s*','',b.decode('utf-16').replace('\r','')); k=None; o=[]
    for l in t.split('\n'):
        if l.startswith('['): k=l[1:-1].replace('HKEY_LOCAL_MACHINE\\','',1)
        elif l.startswith(('"','@')):
            m=re.match(r'(?:"((?:[^"\\]|\\.)*)"|@)=(.*)$',l); n,v=m.group(1) or '',m.group(2)
            if v.startswith('dword:'): x=(4,int(v[6:],16).to_bytes(4,'little'))
            elif v.startswith('hex(7):'): x=(7,bytes(int(c,16) for c in v[7:].split(',') if c.strip()))
            elif v.startswith('"'): x=(1,(v[1:-1].replace('\\\\','\\')+'\0').encode('utf-16le'))
            else: sys.exit('unknown value type: '+v[:40])
            o.append((k,n,x))
        elif l.strip() and not l.startswith('Windows Reg'): sys.exit('unknown line: '+l[:80])
    return o
ms=lambda b:[s for s in b.decode('utf-16le').split('\0') if s]
want={}
for f,s in SHA.items():
    b=open(sys.argv[1]+'/'+f,'rb').read()
    if hashlib.sha256(b).hexdigest()!=s: sys.exit(f+': not the tested version')
    if len(sys.argv)>2: continue                  # --check: only verify the files
    for k,n,x in reg(b):
        if 'Debugger' in k: continue              # would make Silverlight apps wait for a debugger
        want.setdefault(k,{})[n]=x
if len(sys.argv)>2: sys.exit()
H={'LSoftware':hivex.Hivex('hybrid/software',write=True),'LSystem':hivex.Hivex('hybrid/system',write=True)}; c=0
for k,vs in want.items():
    r,p=k.split('\\',1); h=H[r]; n=h.root()
    for q in p.split('\\'): n=h.node_get_child(n,q) or h.node_add_child(n,q)
    d={h.value_key(v):h.value_value(v) for v in h.node_values(n)}; low={a.lower():a for a in d}
    for a,(t,b) in vs.items():
        a0=low.get(a.lower(),a)
        if a.startswith('ID_CAP') and a0 in d: b=('\0'.join(dict.fromkeys(ms(d[a0][1])+ms(b)))+'\0\0').encode('utf-16le')
        if d.get(a0)!=(t,b): d[a0]=(t,b); c+=1
    h.node_set_values(n,[{'key':a,'t':t,'value':b} for a,(t,b) in d.items()])
for h in H.values(): h.commit(None)
print('unlock values set',c)
