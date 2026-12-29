# Authenticode hashes and catalog files
import struct,hashlib,os
def ah(b,h):
    o=struct.unpack_from('<I',b,60)[0]; ck=o+88; sd=o+24+96+32; so,ss=struct.unpack_from('<II',b,sd); e=so if so else len(b)
    x=h(b[:ck]+b[ck+4:sd]+b[sd+8:e]); 
    if e%8 and not so: x.update(bytes(8-e%8))
    return x.digest(),bool(so)
def cats(t):
    r={}
    for d,_,f in os.walk(t+'/windows/system32/catroot'):
        for n in f:
            if n.endswith('.cat'): r[n]=open(d+'/'+n,'rb').read()
    return r
