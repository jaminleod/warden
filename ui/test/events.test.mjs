import { collapse, seqGap, matchesFilter, salient } from '../src/lib/events.js';
let f=0; const eq=(a,b,m)=>{const A=JSON.stringify(a),B=JSON.stringify(b);
  if(A!==B){console.log('FAIL',m,A,'!=',B);f++;}else console.log('ok  ',m);};

// noise merges
eq(collapse([
 {seq:1,type:'open',detail:{path:'/a'}},
 {seq:2,type:'open',detail:{path:'/a'}},
 {seq:3,type:'open',detail:{path:'/a'}}]).map(e=>e.count),[3],'3 identical opens -> count 3');

// different paths do not merge
eq(collapse([
 {seq:1,type:'open',detail:{path:'/a'}},
 {seq:2,type:'open',detail:{path:'/app/.env'}}]).length,2,'distinct paths stay separate');

// the dangerous one never hides
eq(collapse([
 {seq:1,type:'open',detail:{path:'/a'}},
 {seq:2,type:'open',detail:{path:'/a'}},
 {seq:3,type:'open',detail:{path:'/app/.env'}},
 {seq:4,type:'open',detail:{path:'/a'}}]).map(e=>salient(e)),
 ['/a','/app/.env','/a'],'.env survives collapse');

// connects never merge even when identical
eq(collapse([
 {seq:1,type:'connect',detail:{host:'x'}},
 {seq:2,type:'connect',detail:{host:'x'}}]).length,2,'connects never collapse');

// halts never merge
eq(collapse([
 {seq:1,type:'halt',detail:{syscall:'connect'}},
 {seq:2,type:'halt',detail:{syscall:'connect'}}]).length,2,'halts never collapse');

eq(seqGap(null,{seq:5}),0,'first event no gap');
eq(seqGap(4,{seq:5}),0,'contiguous no gap');
eq(seqGap(4,{seq:9}),4,'gap of 4 detected');

eq(matchesFilter({type:'open',detail:{path:'/app/.env'}},new Set(['open']),'env'),true,'search matches path');
eq(matchesFilter({type:'open',detail:{path:'/a'}},new Set(['halt']),''),false,'type filter excludes');
console.log(f?`\n${f} FAILED`:'\nall passed');
