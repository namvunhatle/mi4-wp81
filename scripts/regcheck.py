# regcheck.py: every hardware id, service, file and dependency of the hybrid SYSTEM hive must resolve
import importlib.util,os,re,sys
def L(n):
    sp=importlib.util.spec_from_file_location(n,os.path.join(os.path.dirname(os.path.abspath(__file__)),n+'.py')); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
hv=L('hv'); s=lambda x:x[1].decode('utf-16le').rstrip('\0') if x else None; ml=lambda x:[y for y in x[1].decode('utf-16le').split('\0') if y]
oem=[l.split('\t')[1] for l in open('owner.tsv') if l.startswith('OEM')]
def files(t): return {('/windows'+d[len(t+'/windows'):]+'/'+f).lower() for d,_,x in os.walk(t+'/windows/system32') for f in x}
def chk(hive,F,tag):
    T={p.lower():{k.lower():z for k,z in v.items()} for p,k,v in hv.Hive(hive).walk()}
    D='\\driverdatabase\\'; P={s(v['']).lower():p for p,v in T.items() if p.startswith(D+'driverpackages\\') and p.count('\\')==3 and '' in v}
    S={p.split('\\')[3]:v for p,v in T.items() if p.startswith('\\controlset001\\services\\') and p.count('\\')==3}
    r=[]
    for p,v in T.items():
        if p.startswith(D+'deviceids'): r+=[('id without package',p,k) for k in v if k and k not in P]
        if p.startswith(D+'driverpackages\\') and '\\configurations\\' in p:
            if s(v.get('service')) and s(v['service']).lower() not in S: r.append(('package without service',p.split('\\')[3],s(v['service'])))
            for k in('includedinfs',): r+=[('missing IncludedInfs',p.split('\\')[3],i) for i in (ml(v[k]) if k in v else []) if i.lower() not in P]
            for k in('upperfilters','lowerfilters'): r+=[('missing filter',p.split('\\')[3],i) for i in (ml(v[k]) if k in v else []) if i.lower() not in S]
    for n,v in S.items():
        for k in('imagepath',):
            if k in v and v[k][1]:
                f=s(v[k]).lower().replace('%systemroot%','\\windows').replace('\\systemroot','\\windows').replace('c:','').replace('\\??\\','').split(' ')[0].strip('"').replace('\\','/')
                f=f if f.startswith('/') else '/windows/'+f
                if f not in F: r.append(('missing file',n,f))
        for d in (ml(v['dependonservice']) if 'dependonservice' in v and v['dependonservice'][0]==7 else []):
            if d.lower() not in S: r.append(('missing dependency',n,d))
    print('==',tag,'packages',len(P),'services',len(S),'issues',len(r)); return set(r)
a=chk('t81/windows/system32/config/system',files('t81'),'WP8.1 original'); b=chk('t10/windows/system32/config/system',files('t10'),'W10M original'); c=chk('hybrid/system',files('t81')|set(oem),'HYBRID')
new=sorted(c-a); [print('  ',x,'(same in the W10M original)' if x in b else 'NEW') for x in new]
sys.exit(any(x not in b for x in new))
