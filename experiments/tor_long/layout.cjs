'use strict';
// Policy-blind online export for ordered lists with no native rule identifiers.
// The only state is the previous physical table. Rules arrive in matching order.
const N=32, END=2**32;
function body(x){return x.action+'|'+x.box.join(',')}
function alignment(a,b){
 const n=a.length,m=b.length;
 const dp=Array.from({length:n+1},()=>new Uint8Array(m+1));
 for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--)
    dp[i][j]=a[i]===b[j]?1+dp[i+1][j+1]:Math.max(dp[i+1][j],dp[i][j+1]);
 const pairs=[];let i=0,j=0;
 while(i<n&&j<m){
   if(a[i]===b[j]){pairs.push([i++,j++]);continue}
   if(dp[i+1][j]>=dp[i][j+1])i++;else j++;
 }
 return pairs;
}
function logical(rows){
 return rows.map((r,s)=>({s,p:r.prio,r})).filter(x=>x.r.action!=='DUMMY').sort((x,y)=>x.p-y.p||x.s-y.s);
}
function spread(arr,first,last,lo,hi){
 const n=last-first;
 if(n<=0)return true;
 if(hi-lo<=n)return false;
 for(let t=0;t<n;t++)arr[first+t]=lo+Math.floor((t+1)*(hi-lo)/(n+1));
 return true;
}
function layout(raw,previous,mode='stable'){
 const n=raw.length;
 if(n>N||!n||raw.some(x=>x.action==='DUMMY'))throw Error('invalid ordered input');
 if(mode==='ordinal')return {rows:raw.map((x,i)=>({...x,prio:i+1}))};
 const old=previous?logical(previous):[],m=old.length;
 const anchors=alignment(old.map(x=>body(x.r)),raw.map(body));
 const slot=Array(n).fill(-1),prio=Array(n).fill(0),taken=new Set();
 let a=0,b=0,lo=0,relabel=false;
 for(const [i,j] of anchors.concat([[m,n]])){
    const count=Math.min(i-a,j-b);
    for(let t=0;t<count;t++){
       slot[b+t]=old[a+t].s;taken.add(slot[b+t]);prio[b+t]=old[a+t].p;
    }
    const hi=i<m?old[i].p:END;
    const last=count?old[a+count-1].p:lo;
    if(!spread(prio,b+count,j,last,hi))relabel=true;
    if(i<m){
      slot[j]=old[i].s;prio[j]=old[i].p;taken.add(slot[j]);
    }
    a=i+1;b=j+1;lo=hi;
 }
 if(relabel)spread(prio,0,n,0,END);
 const occupied=new Set(old.map(o=>o.s)),pool=[];
 for(const used of [true,false])for(let s=0;s<N;s++)
   if(occupied.has(s)===used&&!taken.has(s))pool.push(s);
 let k=0;
 const rows=Array.from({length:N},()=>({action:'DUMMY'}));
 for(let j=0;j<n;j++){
    if(slot[j]<0)slot[j]=pool[k++];
    const s=mode==='labels'?j:slot[j];
    rows[s]={...raw[j],prio:mode==='slots'?j+1:prio[j]};
 }
 return {rows,relabel,lcs:anchors.length};
}
function check(raw,rows){
 const list=logical(rows);
 if(raw.length!==list.length||rows.length>N)throw Error('length');
 for(let j=0;j<list.length;j++){
   const {p,r}=list[j];
   if(!Number.isInteger(p)||p<=0||p>=END||j&&list[j-1].p>=p||body(raw[j])!==body(r))
       throw Error('ordered rule mismatch');
 }
 return list.map(e=>[e.s,e.p]);
}
module.exports={layout,check,alignment,logical};
