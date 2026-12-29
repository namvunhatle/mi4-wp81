# tree.py <disk.img|rom.ffu> <outdir>: copy the MainOS tree, names in lower case; <outdir>.idx lists the files
import sys,os,struct,importlib.util,concurrent.futures as cf
sp=importlib.util.spec_from_file_location('extract',os.path.join(os.path.dirname(os.path.abspath(__file__)),'extract.py')); E=importlib.util.module_from_spec(sp); sp.loader.exec_module(E); R=E.R
SKIP={'system volume information'}
def walk(v):
    dirs=[(5,'')]; files=[]; bad=[]; seen={5}
    while dirs:
        ref,p=dirs.pop()
        try: L=v.ls(ref)
        except Exception as e: bad.append((p,repr(e))); continue
        for n,r in L.items():
            if n=='.' or (ref==5 and (n.startswith('$') or n in SKIP)) or '~' in n and len(n)<=12 and n.split('.')[0][-2:-1]=='~': continue
            fl=struct.unpack_from('<H',v.rec(r),22)[0]; a=v.attrs(v.rec(r),r)
            if (0xc0,'') in a: bad.append((p+'/'+n,'reparse '+v.val(a[0xc0,''])[:4].hex())); 
            if fl&2:
                if r not in seen and (0xc0,'') not in a: seen.add(r); dirs.append((r,p+'/'+n))
            else: files.append((r,p+'/'+n))
    return files,bad,seen
def work(a):
    p,out,it=a; v=E.vol(p); bad=[]
    for r,n in it:
        q=out+n
        try: os.makedirs(os.path.dirname(q),exist_ok=True); b=v.file(r); open(q,'wb').write(b)
        except Exception as e: bad.append((n,repr(e)[:150]))
    return bad
if __name__=='__main__':
    p,out=sys.argv[1:]; v=E.vol(p); f,bad,_=walk(v); open(out+'.idx','w').write(''.join(f'{r}\t{n}\n' for r,n in f))
    with cf.ProcessPoolExecutor(6) as x: 
        for b in x.map(work,[(p,out,f[i::6]) for i in range(6)]): bad+=b
    print(p,'file',len(f),'issues',len(bad)); [print('  ',*b) for b in bad[:25]]
