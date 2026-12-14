"""Read sizes directly from the compiled Circom R1CS files (no test secrets)."""
import os,json,hashlib,math,struct,sys
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def get(p):return json.loads(p.read_bytes())
def u32(f):return int.from_bytes(f.read(4),'little')
assert __debug__
out={}
for N in (256,1024):
 for k in ['pure','ckpt','freeze','lock','fc','lc','replace']:
  root=os.environ['ACL_CKPT'] if k=='ckpt' else os.environ['ACL_CAP'] if k in ['pure','lock','freeze'] else os.environ.get('ACL_CERT1024','.') if N==1024 else os.environ.get('ACL_CERT256','.')
  job=f'{k}_{N}'+('_28' if k in ['lock','freeze'] else '')
  d=Path(root)/'build'/job
  meta=get(d/'compiled.json')
  name=meta['name']
  circuit=d/(name+'.r1cs')
  with circuit.open('rb') as f:
   assert f.read(4)==b'r1cs' and u32(f)==1
   sections=u32(f)
   for i in range(sections):
    tag=u32(f);count=struct.unpack('<Q',f.read(8))[0]
    if tag==1:break
    f.seek(count,1)
   assert tag==1
   header=f.read(count)
   sz=int.from_bytes(header[:4],'little')
   wires,outputs,public,hidden,labels,rows=struct.unpack_from('<IIIIQI',header,4+sz)
   assert outputs==0 and public==meta['public'] and wires==meta['wires'] and rows==meta['constraints']
   dom=2**math.ceil(math.log2(rows+public+1))
   assert dom==2**meta['power']
  wasm=sha((d/(name+'_js')/(name+'.wasm')).read_bytes())
  vk=get(d/'benchvk.json')
  assert len(vk['IC'])==public+1 and all(int(q[2]) for q in vk['IC'])
  out[f'{k}_{N}']=dict(name=name,capacity=N,constraints=rows,public=public,wires=wires,domain=dom,header_sha256=sha(header),wasm_sha256=wasm)
path=Path('profiles.json')
if '--write' in sys.argv:path.write_bytes((json.dumps(out,indent=2)+'\n').encode())
else:assert get(path)==out
print('R1CS headers checked:',len(out))
