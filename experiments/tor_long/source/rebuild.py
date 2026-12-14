# Optional, in a separate reproduction folder with the five reference circuits.
# R1CS digests must match the reference build. Test keys are generated afresh.
import os,shutil,json,hashlib,subprocess
from pathlib import Path
assert __debug__
repo=Path(os.environ['ZKFW_SOURCE']).resolve().parent
node=Path(os.environ['ZKFW_NODE_MODULES']).resolve()
circom=os.environ['CIRCOM_NATIVE']
assert '2.2.3' in subprocess.check_output([circom,'--version'],text=True)
root=Path.cwd()
assert not (root/'build').exists(), 'Choose a clean working directory for fresh keys'
meta=json.loads(Path('data/build_digests.json').read_text())
for sub in ('circomlib','circuits'):shutil.copytree(repo/'circom'/sub,root/sub)
shutil.copytree(repo/'experiments/moj/circuits',root/'circuits',dirs_exist_ok=True)
for app,sub in [('prove.exe','./native'),('benchkey.exe','.'),('verify.exe','./verify')]:
 subprocess.run(['go','build','-o',str(root/app),sub],cwd=repo/'experiments/moj/srs',check=True)
for nm in ['pure','ckpt','freeze','replace','lock']:
 b=root/'build'/nm;b.mkdir(parents=True)
 r=b/(nm+'.r1cs')
 subprocess.run([circom,root/'circuits'/(nm+'.circom'),'-l','circuits','-l','circomlib','--r1cs','--wasm','--O2','-o',b],check=True)
 assert hashlib.sha256(r.read_bytes()).hexdigest()==meta[nm][r.name]
 subprocess.run([root/'benchkey.exe','setup',r,b/'bench.zkey'],check=True)
 subprocess.run(['node','-r','./threads.cjs',node/'snarkjs/build/cli.cjs','zkey','export','verificationkey',b/'bench.zkey',b/'vk.json'],check=True)
print('Local test keys only. Use node run.cjs fresh and keep evidence/ unchanged.')
