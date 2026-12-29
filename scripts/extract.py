# Open MainOS from a raw disk image or an FFU
import sys,os,importlib.util,concurrent.futures as cf
sp=importlib.util.spec_from_file_location('rntfs',os.path.join(os.path.dirname(os.path.abspath(__file__)),'rntfs.py')); R=importlib.util.module_from_spec(sp); sp.loader.exec_module(R)
class Raw:
    def __init__(s,p): s.f=open(p,'rb')
    def read(s,o,n): s.f.seek(o); return s.f.read(n)
def vol(p):
    d=R.FFU(R.Src(p)) if p.lower().endswith('.ffu') else Raw(p)
    return R.NTFS(d,R.gpt(d)['MainOS'][0]*512)
