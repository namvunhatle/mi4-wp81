# mkreg.py: hybrid SYSTEM/SOFTWARE hives = WP8.1, minus the Lumia OEM driver packages, plus the Mi 4 ones -> hybrid/{system,software}
import hivex,os,shutil,struct,sys
C='/windows/system32/config/'
def op(p,w=False): return hivex.Hivex(p,write=w)
shutil.copy('t81'+C+'system','hybrid/system'); shutil.copy('t81'+C+'software','hybrid/software')
A,B=op('t10'+C+'system'),op('hybrid/system',True)
def kid(h,n,name):
    for c in h.node_children(n):
        if h.node_name(c).lower()==name.lower(): return c
def at(h,path,mk=False):
    n=h.root()
    for x in path.split('\\'):
        c=kid(h,n,x)
        if c is None:
            if not mk: return None
            c=h.node_add_child(n,x)
        n=c
    return n
def vals(h,n): return {h.value_key(v):h.value_value(v) for v in h.node_values(n)}
def setv(h,n,d): h.node_set_values(n,[{'key':k,'t':t,'value':b} for k,(t,b) in d.items()])
def copy(a,na,b,nb,name):
    o=kid(b,nb,name)
    if o is not None: b.node_delete_child(o)
    m=b.node_add_child(nb,name); setv(b,m,vals(a,na))
    for c in a.node_children(na): copy(a,c,b,m,a.node_name(c))
def st(v): return v[1].decode('utf-16le').rstrip('\0') if v else None
DB='DriverDatabase'
def allk(h,n):
    yield n
    for c in h.node_children(n): yield from allk(h,c)
def pk(h):
    r={}
    for n in h.node_children(at(h,DB+'\\DriverPackages')):
        v=vals(h,n); sv={st(w['Service']) for k in allk(h,n) for w in [vals(h,k)] if 'Service' in w and st(w['Service'])}
        r[st(v['']).lower()]=(h.node_name(n),st(v.get('Provider')) or '',sv)
    return r
ms=lambda x:x[1].startswith('Microsoft')
a,b=pk(A),pk(B); oa={i for i in a if not ms(a[i])}; ob={i for i in b if not ms(b[i])}
print('Lumia OEM packages removed',len(ob),'| Mi 4 OEM packages added',len(oa))
msv={s.lower() for i in b if ms(b[i]) for s in b[i][2]}|{'wudfrd','mshidkmdf','mshidumdf'}
# 1. remove from DeviceIds, DriverInfFiles, DriverFiles, DriverPackages
def strip(h,n,infs):
    for c in h.node_children(n): strip(h,c,infs)
    v=vals(h,n); w={k:x for k,x in v.items() if k.lower() not in infs}
    if len(w)!=len(v): setv(h,n,w)
strip(B,at(B,DB+'\\DeviceIds'),ob|oa)
for i in ob:
    B.node_delete_child(kid(B,at(B,DB+'\\DriverPackages'),b[i][0]))
    c=kid(B,at(B,DB+'\\DriverInfFiles'),i); c is not None and B.node_delete_child(c)
f=at(B,DB+'\\DriverFiles')
for c in list(B.node_children(f)):
    if (st(vals(B,c).get('')) or '').lower() in ob: B.node_delete_child(c)
S=at(B,'ControlSet001\\Services'); SA=at(A,'ControlSet001\\Services'); gone=[]
for s in sorted({s for i in ob for s in b[i][2]}):
    if s.lower() in msv: continue
    c=kid(B,S,s)
    if c is not None: B.node_delete_child(c); gone.append(s)
for s in ('ngpsvc','nokiarcsesvc','nokiasecnvupd'): 
    c=kid(B,S,s); c is not None and (B.node_delete_child(c),gone.append(s))
# 2. add the Mi 4 packages
def ids(na,path):
    v={k:x for k,x in vals(A,na).items() if k.lower() in oa}
    if v:
        nb=at(B,path,True); w=vals(B,nb); w.update(v); setv(B,nb,w)
    for c in A.node_children(na): ids(c,path+'\\'+A.node_name(c))
ids(at(A,DB+'\\DeviceIds'),DB+'\\DeviceIds'); addS=set()
for i in sorted(oa):
    copy(A,at(A,DB+'\\DriverPackages\\'+a[i][0]),B,at(B,DB+'\\DriverPackages'),a[i][0])
    c=kid(A,at(A,DB+'\\DriverInfFiles'),i)
    if c is None: print('no DriverInfFiles entry',i)
    else: copy(A,c,B,at(B,DB+'\\DriverInfFiles'),i)
    addS|={s for s in a[i][2] if s.lower() not in msv}
f=at(A,DB+'\\DriverFiles')
for c in A.node_children(f):
    if (st(vals(A,c).get('')) or '').lower() in oa: copy(A,c,B,at(B,DB+'\\DriverFiles',True),A.node_name(c))
for s in sorted(addS|{'QcGnssSvc','QcGsiffSvc','qcfmtransport'}):
    c=kid(A,SA,s)
    if c is None: print('Mi 4 ROM has no service',s); continue
    copy(A,c,B,S,A.node_name(c))
print('services removed',len(gone),'added',len(addS))
# 3. disable Nokia user-mode services that depend on Nokia hardware
off=[]
for s in ('SarAgentSvc','DisplayProxySvc','AudioEnhancemSvc','CamOriSvc1','NcsdPluginSvc','NdtkSvc','BatteryHelperSvc','LifeTimerSvc','SenseService','F2SHosted'):
    c=kid(B,S,s)
    if c is not None: v=vals(B,c); v[next((k for k in v if k.lower()=='start'),'Start')]=(4,struct.pack('<I',4)); setv(B,c,v); off.append(s)
print('services disabled',off)
# The Lumia USB configuration waits for the Nokia Care interface (NCSd), whose service is off: without this, USB never connects
c=at(B,'ControlSet001\\Control\\USBFN'); v=vals(B,c); assert v.pop('CurrentConfiguration',None); setv(B,c,v)
q=at(A,'ControlSet001\\QCCameraTuningData')
copy(A,q,B,at(B,'ControlSet001'),'QCCameraTuningData')
mi4_fhd = os.environ.get('MI4_FHD') == '1'
if mi4_fhd:
    for path, names in [
        (r'Touch\Buttons', ('Duration', 'Intensity')),
        (r'Touch\Buttons\Backlight', ('LedCount', 'LedIndexList', 'InactivityTimeout')),
    ]:
        donor = vals(A, at(A, path))
        target = at(B, path)
        for name in names:
            kind, data = donor[name]
            B.node_set_value(target, {'key': name, 't': kind, 'value': data})
B.commit(None)
# 4. SOFTWARE: UMDF driver registration
X,Y=op('t10'+C+'software'),op('hybrid/software',True); W='Microsoft\\Windows NT\\CurrentVersion\\WUDF\\Services'
for s in ('AlsPrxAlphamon','GyrKarma','NokiaActivity','NokiaGesture','NokiaStep'): Y.node_delete_child(kid(Y,at(Y,W),s))
for s in ('AccLSM330','AKM8963','AlsPrxTMD27723','GyroLsm330','MagAKM8963','QNFC','qcSensors'): copy(X,at(X,W+'\\'+s),Y,at(Y,W),s)
blacklist = at(Y, r'Microsoft\PackageManager\Blacklist')
camera_id = '{5B04B775-356B-4AA0-AAF8-6491FFEA5631}'
Y.node_set_value(blacklist, {'key': camera_id, 't': 4, 'value': bytes(4)})
if mi4_fhd:
    display = at(Y, r'QCOM\Drivers\DxKMD\Miniport\DISPLAY')
    settings = vals(Y, display)
    settings['BackupD1CoreScale'] = settings.pop('EngineD1CoreScale')
    setv(Y, display, settings)
Y.commit(None); print('done')
