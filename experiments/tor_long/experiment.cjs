'use strict';
const {data,config,read,fs,assert,hash}=require('./core.cjs');
const meta=read('design_long.json');
assert.equal(hash(fs.readFileSync('data/cases.json')).toString('hex'),meta.cases_sha256);
const cases=data.cases,byId=Object.fromEntries(cases.map(c=>[c.id,c]));
const methods=meta.methods,variants=methods.map(()=>'stable');
const cfg=(c,j)=>config({id:c.id+30000});
const total=cases.reduce((a,c)=>a+c.stages.length,0);
assert.equal(total,198);assert.equal(cases.length,6);assert.equal(methods.length,5);
assert.equal(new Set(cases.map(c=>c.identity)).size,6);
const scheduled=total*5*meta.rounds;
const expected=(method,c,v)=>{
 const k=methods.indexOf(method);
 if(!v)return k>=3?'ckpt':'pure';
 return {A:['pure','pure','pure','lock','lock'],L:['pure','freeze','freeze','lock','freeze'],F:['pure','pure','pure','ckpt','ckpt'],R:['pure','pure','replace','ckpt','ckpt']}[c.code[v-1]][k];
};
module.exports={cases,byId,methods,variants,cfg,scheduled,total,expected};
