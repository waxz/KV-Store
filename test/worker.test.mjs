// Regression tests: the real handler against an in-memory stand-in for KV.
import assert from 'node:assert/strict';
const {handleRequest}=await import('../dist/jsonbin.js');
const H=await import('../dist/helpers.js');
console.log=()=>{}; const store=new Map(); 
const conv=(v,t)=>t==='arrayBuffer'?(typeof v==='string'?new TextEncoder().encode(v):new Uint8Array(v)).slice().buffer:(typeof v==='string'?v:new TextDecoder().decode(v));
const KV={async get(k){return store.has(k)?conv(store.get(k).v):null},
 async getWithMetadata(k,t){const e=store.get(k);return e?{value:conv(e.v,t),metadata:e.m?JSON.parse(e.m):null}:{value:null,metadata:null}},
 async put(k,v,o){store.set(k,{v:typeof v==='string'?v:new Uint8Array(v).slice(),m:o?.metadata?JSON.stringify(o.metadata):null})},
 async delete(k){store.delete(k)},async list(o={}){const a=[...store],i=+(o.cursor||0),done=i+1000>=a.length;return{keys:a.slice(i,i+1000).map(([name,e])=>({name,metadata:JSON.parse(e.m)})),list_complete:done,cursor:done?undefined:String(i+1000)}}};
const env={JSONBIN:KV,APIKEYSECRET:'k'};
let n=0; const call=(p,init={},ip)=>handleRequest(new Request('https://w.test'+p,{...init,headers:{'cf-connecting-ip':ip||'ip'+(n++),...init.headers}}),env);
const val=k=>store.has(k)?JSON.stringify(conv(store.get(k).v)):'(gone)';
const put=(p,b,ct='application/json')=>call(p+(p.includes('?')?'&':'?')+'key=k',{method:'POST',body:b,headers:{'content-type':ct}});
const forge=async(p,code='x')=>encodeURIComponent(await H.encryptData('/_s'+encodeURIComponent(p),code));

const meta=k=>JSON.parse(store.get(k).m);
const share=async(p,q='expires=1&code=c')=>(await (await call(`${p}?key=k&download=1&${q}&json_response=1`)).json()).url;
const ok=m=>process.stdout.write('ok '+m+'\n');
let seen=[];globalThis.fetch=async r=>{seen.push(r);return new Response('up')};

await put('/secret','{"a":1}');
for(const p of ['/_s/AAAAAAAAAAAAAAAA','/_s/secret','/_s/','/_download/x'])
 for(const m of ['GET','POST']){const r=await call(p,{method:m});assert.ok([401,404].includes(r.status),p)}
assert.equal(val('/secret'),'"{\\"a\\":1}"');ok('guessed links rejected');
const real=await share('/secret');
assert.equal((await call(real)).status,200);
assert.match(real,/^\/_s\/[\w-]{16}\.c$/);
assert.equal((await call(real.replace(/\.c$/,'.d'))).status,404);
for(const q of ['','?rename_to=/x&force=1','?set_type=text/html','?update_meta=1'])
 assert.equal((await call(real+q,{method:'POST',body:'z'})).status,405);
assert.equal((await call(real,{method:'DELETE'})).status,405);
assert.ok(store.has('/secret')&&!store.has('/x'));ok('share links read-only');
for(const code of ['',"a b'\"#?/é"]){const u=await share('/secret','expires=60&code='+encodeURIComponent(code));assert.equal((await call(u)).status,200,u)}
assert.equal((await call(await share('/secret','expires=0&code=c'))).status,404);
const exp=await share('/secret','expires=5&code=c');const m=meta('/secret');m.shareActivateStamp-=6000;store.get('/secret').m=JSON.stringify(m);
assert.equal((await call(exp)).status,404);ok('codes, disabled and expiry');

const records=()=>[...store.keys()].filter(k=>k.startsWith('share:'));
await put('/rv','data','text/plain');
const a1=await share('/rv','expires=1');const a2=await share('/rv','expires=1');
assert.equal((await call(a1)).status,404);assert.equal((await call(a2)).status,200);
await call('/rv?key=k&rename_to=/rv2',{method:'POST'});assert.equal((await call(a2)).status,404);
await put('/rv','new','text/plain');assert.equal((await call(a2)).status,404);
const a3=await share('/rv2','expires=1');const nrec=records().length;
await call('/rv2?key=k',{method:'DELETE'});assert.equal((await call(a3)).status,404);assert.equal(records().length,nrec-1);
await put('/rv2','again','text/plain');assert.equal((await call(a3)).status,404);
const listed=await (await call('/_q/?list&json_response=1&key=k')).json();
assert.ok(listed.every(i=>i.name.startsWith('/')));ok('revocation and listing');

await put('/n.txt','body','text/plain');await share('/n.txt');
const before=meta('/n.txt').shareLink;
let r=await call('/n.txt?key=k&dl=1');assert.equal(r.status,200);assert.equal(await r.text(),'body');
assert.match(r.headers.get('content-disposition'),/attachment/);assert.equal(meta('/n.txt').shareLink,before);
r=await call('/secret?key=k&s=json&dl=1');assert.match(r.headers.get('content-disposition'),/attachment/);
r=await call('/n.txt?key=k&download&expires=1');assert.match(r.headers.get('location'),/^\/_s\//);ok('download and redirect');

await call('/n.txt?key=k&set_name=shown.txt',{method:'POST'});
await call('/n.txt?key=k&rename_to=/m.txt',{method:'POST'});
assert.equal(meta('/m.txt').filename,'shown.txt');assert.equal(val('/m.txt'),'"body"');
assert.equal((await call('/m.txt?key=k&rename_to=//evil',{method:'POST'})).status,400);ok('rename');

await put('/enc?c=right','{"a":"1","b":"2"}');const c0=val('/enc');
assert.equal((await put('/enc?c=wrong&q=a','9')).status,401);assert.equal((await put('/enc?q=a','9')).status,403);assert.equal(val('/enc'),c0);
assert.equal((await put('/enc?c=right&q=a','9')).status,200);
assert.deepEqual(await (await call('/enc?key=k&c=right&s=json')).json(),{a:'9',b:'2'});
await put('/rawenc?c=p&s=raw','{"x":"1"}','text/plain');assert.equal((await put('/rawenc?c=p&q=y','2')).status,200);
assert.deepEqual(await (await call('/rawenc?key=k&c=p&s=json')).json(),{x:'1',y:'2'});
await put('/plain','hello','text/plain');assert.equal((await put('/plain?q=a','9')).status,400);assert.equal(val('/plain'),'"hello"');
assert.equal((await put('/new?q=a','9')).status,200);ok('field updates');

await put('/api','{"url":"https://upstream.test"}');const s=await share('/api');
for(const p of ['//evil.test/x','/\\evil.test/x','///evil.test','/%2F%2Fevil.test'])
 {await call(s+p);assert.equal(new URL(seen.at(-1).url).host,'upstream.test',p)}
await call('/_forward/k/api/urlsplit//evil.test/y?key=k&z=1',{headers:{authorization:'Bearer k',referer:'https://w.test/_forward/k/'}});
let q=seen.at(-1);assert.equal(q.url,'https://upstream.test/evil.test/y?z=1');assert.equal(q.headers.get('authorization'),null);assert.equal(q.headers.get('referer'),null);
await call(s+'/a?key=theirs',{headers:{authorization:'Bearer theirs'}});q=seen.at(-1);
assert.equal(q.url,'https://upstream.test/a?key=theirs');assert.equal(q.headers.get('authorization'),'Bearer theirs');
for(const p of [s,s+'/submit']){const n=seen.length;await call(p,{method:'POST',body:'{}',headers:{'content-type':'application/json','content-length':'2'}});assert.equal(seen.length,n+1);assert.equal(seen.at(-1).method,'POST')}
assert.match(val('/api'),/upstream/);ok('forwarding');

for(const size of [0,3,100000]){const b=new Uint8Array(size).map((_,i)=>i*7);
 await put('/bin?c=p',b,'application/octet-stream');assert.equal(store.get('/bin').v.length,size+49);
 const g=await call('/bin?key=k&c=p');assert.deepEqual(new Uint8Array(await g.arrayBuffer()),b);
 assert.equal((await call('/bin?key=k&c=no')).status,401);
 // data written by the previous code
 store.set('/old',{v:await H.encryptBinary(b.buffer,'p'),m:'{"crypt":true}'});
 assert.deepEqual(new Uint8Array(await (await call('/old?key=k&c=p')).arrayBuffer()),b);}
await put('/j.json?c=p','{"a":1}');
assert.equal(await (await call('/j.json?key=k&c=p&s=raw')).text(),'{"a":1}');
await put('/t?c=p&s=raw','{"z":"1"}','text/plain');assert.deepEqual(await (await call('/t?key=k&c=p&s=json')).json(),{z:'1'});ok('encrypted formats');
assert.equal((await put('/big',new Uint8Array(26*1048576),'application/octet-stream')).status,413);
assert.equal((await call('/n2?key=k&update_meta=1',{method:'POST',body:'x'})).status,404);
assert.equal((await call('/bin?key=k&update_meta=1',{method:'POST',body:'x'.repeat(1100)})).status,413);
for(let i=0;i<2100;i++)store.set('/p'+i,{v:'x',m:null});
store.forEach(e=>{if(!e.m)e.m='null'});
assert.equal((await (await call('/_q/?list&json_response=1&key=k')).json()).length,[...store.keys()].filter(k=>k.startsWith('/')).length);ok('limits and pagination');
let c=[];for(let i=0;i<121;i++)c.push((await call('/p1?key=k',{},'same')).status);assert.ok(c.slice(0,120).every(x=>x===200)&&c[120]===429);
c=[];for(let i=0;i<5;i++)c.push((await call(s.replace(/\.c$/,'.zz'),{},'bf')).status);assert.deepEqual(c,[404,404,404,403,403]);
c=[];for(let i=0;i<5;i++)c.push((await call('/p1?key=bad',{},'bf2')).status);assert.deepEqual(c,[401,401,401,403,403]);ok('rate limit and bans');

const MAX=25*1048576, F=MAX-49, J=Math.floor((MAX-42)/4)*3-16;
let encrypts=0;const real_enc=crypto.subtle.encrypt.bind(crypto.subtle);crypto.subtle.encrypt=(...a)=>{encrypts++;return real_enc(...a)};
const big=(n)=>new Uint8Array(n);
assert.equal((await put('/l?c=p',big(F),'application/octet-stream')).status,200);assert.equal(store.get('/l').v.length,MAX);
const str=n=>'"'+'a'.repeat(n-2)+'"';
assert.equal((await put('/lj?c=p',str(J))).status,200);assert.ok(store.get('/lj').v.length<=MAX&&store.get('/lj').v.length>MAX-4);
encrypts=0;
assert.equal((await put('/l?c=p',big(F+1),'application/octet-stream')).status,413);
assert.equal((await put('/lj?c=p',str(J+1))).status,413);
// no Content-Length, and a declared length with the body never read
const stream=new ReadableStream({start(c){c.enqueue(big(F+1));c.close()}});
assert.equal((await call('/l?key=k&c=p',{method:'POST',body:stream,duplex:'half',headers:{'content-type':'text/plain'}})).status,413);
assert.equal((await call('/l?key=k&c=p',{method:'POST',body:'x',headers:{'content-length':String(F+1)}})).status,413);
await put('/g.json?c=p',str(10).replace(/.*/,'{"a":"1"}'));encrypts=0;
assert.equal((await put('/g.json?c=p&q=b','a'.repeat(J-5))).status,413);
assert.equal(encrypts,0);ok('size checked before encryption');

env.MAX_ENCRYPTED_BYTES='100';
assert.equal((await call('/cap?key=k&c=p',{method:'POST',body:'a'.repeat(101),headers:{'content-type':'text/plain'}},'cap')).status,413);
assert.equal((await call('/cap?key=k&c=p',{method:'POST',body:'a'.repeat(100),headers:{'content-type':'text/plain'}},'cap')).status,200);
assert.equal((await call('/cap?key=k',{method:'POST',body:'a'.repeat(101),headers:{'content-type':'text/plain'}},'cap')).status,200);
delete env.MAX_ENCRYPTED_BYTES;ok('configurable encrypted limit');
