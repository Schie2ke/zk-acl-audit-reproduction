'use strict';
const {data,config,read,fs,assert,hash}=require('./core.cjs');
const meta=read('data/input_check.json');
assert.equal(hash(fs.readFileSync('data/cases.json')).toString('hex'),meta.cases_sha256);
assert.equal(hash(fs.readFileSync('plan.json')).toString('hex'),'a0de4303796756c1488c89f63d534dba3bdf6f59c4fcf469867637b9f16e5c20');
const cases=data.cases.filter(c=>c.cohorts.includes('first')||c.cohorts.includes('four')).map(c=>{
 const k=c.cohorts.includes('four')?4:1;
 return {...c,events:c.events.slice(0,k),stages:c.stages.slice(0,k+1)};
});
const byId=Object.fromEntries(cases.map(c=>[c.id,c]));
const methods=['Freeze','Lock','Freeze','Lock'];
const variants=['ordinal','ordinal','stable','stable'];
const cfg=(c,j)=>config({id:c.id+(j<2?10000:20000)});
const total=cases.reduce((a,c)=>a+c.stages.length,0);
assert.equal(total,528);assert.equal(cases.length,129);
for(const key of ['first','four'])assert.equal(cases.filter(c=>c.cohorts.includes(key)).length,90);
const scheduled=total*4*3;
module.exports={cases,byId,methods,variants,cfg,scheduled,total};
