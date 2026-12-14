'use strict';
// This measurement needs only files, WASM, worker threads and local process pipes.
// Disable all JS network APIs, also in workers. Refuse unplanned subprocesses.
const blocked=()=>{throw Error('Offline run: networking disabled')};
for(const [name,apis] of Object.entries({
 net:['connect','createConnection','createServer'],tls:['connect','createServer'],
 http:['request','get','createServer'], https:['request','get','createServer'],
 http2:['connect','createServer'], dgram:['createSocket'],
 dns:['lookup','lookupService','resolve','resolve4','resolve6','reverse'],
 'dns/promises':['lookup','lookupService','resolve','resolve4','resolve6','reverse']})){
 const mod=require('node:'+name);for(const f of apis)mod[f]=blocked;
}
require('node:net').Socket.prototype.connect=blocked;
for(const key of ['fetch','WebSocket','EventSource'])globalThis[key]=blocked;
const child=require('node:child_process'),spawn=child.spawn;
for(const key of ['exec','execFile','execFileSync','execSync','fork','spawnSync']) child[key]=blocked;
child.spawn=(bin,args,opts)=>{
 if(!process.env.ACL_PROVE||bin!==process.env.ACL_PROVE||args.length!==2||!args[0].endsWith('bench.zkey')||!args[1].endsWith('.r1cs'))throw Error('Unexpected local executable');
 return spawn(bin,args,{...opts,env:{SystemRoot:process.env.SystemRoot,GOMAXPROCS:'16',GOMEMLIMIT:'12GiB',GOTELEMETRY:'off',GOPROXY:'off'}});
};
require('node:module').syncBuiltinESMExports();

