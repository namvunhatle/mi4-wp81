# owner.py: assign every file of t10 to its package by its hash in the signed catalogs -> owner.tsv
import os,hashlib,importlib.util,collections,re
def L(n):
    sp=importlib.util.spec_from_file_location(n,os.path.join(os.path.dirname(os.path.abspath(__file__)),n+'.py')); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
K=L('catalog'); ah,cats=K.ah,K.cats
C=cats('t10'); idx=collections.defaultdict(set)
for n,b in C.items():
    p=n.split('~')[0]
    for m in re.finditer(rb'\x04\x20',b): idx[b[m.end():m.end()+32]].add(p)
    for m in re.finditer(rb'\x04\x14',b): idx[b[m.end():m.end()+20]].add(p)
W=set()
for d,_,f in os.walk('t81'):
    for n in f: W.add((d[3:]+'/'+n))
out=open('owner.tsv','w'); un=collections.Counter(); U=[]; cnt=collections.Counter()
for d,_,f in os.walk('t10'):
    for n in f:
        p=d+'/'+n; r=p[3:]
        if r.startswith(('/windows/winsxs','/windows/servicing','/windows/system32/catroot','/windows/system32/config')): continue
        b=open(p,'rb').read(); hs=[hashlib.sha256(b).digest(),hashlib.sha1(b).digest()]
        if b[:2]==b'MZ':
            try: hs+=[ah(b,hashlib.sha256)[0],ah(b,hashlib.sha1)[0]]
            except Exception: pass
        o=set().union(*[idx.get(h,set()) for h in hs]); oem={x for x in o if not x.startswith('microsoft')}
        k='OEM' if oem else 'MS' if o else '?'; cnt[k]+=1
        out.write(f'{k}\t{r}\t{len(b)}\t{"in81" if r in W else "-"}\t{",".join(sorted(oem or o))[:120]}\n')
        if k=='?': U.append((r,len(b),r in W))
print(dict(cnt),'unowned:',[x[0] for x in U][:5])
