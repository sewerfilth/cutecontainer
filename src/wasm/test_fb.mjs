import fs from 'node:fs'; import CCReader from './ccreader.js'
const m=await CCReader()
const cw=(n,r,a)=>m.cwrap(n,r,a)
const open=cw('ccr_open','number',['number','number']),locked=cw('ccr_is_locked','number',['number']),
 unlock=cw('ccr_unlock','number',['number','number','number']),count=cw('ccr_count','number',['number']),
 nameF=cw('ccr_name','number',['number','number']),extract=cw('ccr_extract','number',['number','number','number']),freeP=cw('ccr_free',null,['number'])
const b=new Uint8Array(fs.readFileSync('/tmp/ccfix/enc_fb.cute')); const p=m._malloc(b.length); m.HEAPU8.set(b,p)
const h=open(p,b.length); console.log('locked',locked(h))
const bad=m._malloc(5);m.HEAPU8.set(new TextEncoder().encode('wrong'),bad);console.log('unlock(wrong)=',unlock(h,bad,5))
const pw='s3cret';const g=m._malloc(6);m.HEAPU8.set(new TextEncoder().encode(pw),g);const rc=unlock(h,g,6)
console.log('unlock(s3cret)=',rc,'(0=ok)')
if(rc===0){const lp=m._malloc(4);const dp=extract(h,0,lp);const ln=m.getValue(lp,'i32');const by=m.HEAPU8.slice(dp,dp+ln);console.log('count',count(h),'extract=',JSON.stringify(Buffer.from(by).toString('utf8')))}
