import fs from 'node:fs'
import CCReader from './ccreader.js'

const mod = await CCReader()
const open   = mod.cwrap('ccr_open','number',['number','number'])
const locked = mod.cwrap('ccr_is_locked','number',['number'])
const unlock = mod.cwrap('ccr_unlock','number',['number','number','number'])
const count  = mod.cwrap('ccr_count','number',['number'])
const nameF  = mod.cwrap('ccr_name','number',['number','number'])
const sizeF  = mod.cwrap('ccr_size','number',['number','number'])
const extract= mod.cwrap('ccr_extract','number',['number','number','number'])
const freeP  = mod.cwrap('ccr_free',null,['number'])

function load(path){ const b=new Uint8Array(fs.readFileSync(path)); const p=mod._malloc(b.length); mod.HEAPU8.set(b,p); return {p,len:b.length} }
function readEntry(h,i){
  const nm = mod.UTF8ToString(nameF(h,i))
  const sz = sizeF(h,i)
  const lp = mod._malloc(4)
  const dp = extract(h,i,lp)
  const ln = mod.getValue(lp,'i32')
  const bytes = mod.HEAPU8.slice(dp,dp+ln)
  freeP(dp); mod._free(lp)
  return {nm,sz,text:Buffer.from(bytes).toString('utf8')}
}

console.log('=== plain.cute ===')
{ const {p,len}=load('/tmp/ccfix/plain.cute'); const h=open(p,len)
  console.log('handle',h,'locked',locked(h),'count',count(h))
  if(h){ const e=readEntry(h,0); console.log('entry0', JSON.stringify(e)) }
}
console.log('=== enc.cute ===')
{ const {p,len}=load('/tmp/ccfix/enc.cute'); const h=open(p,len)
  console.log('handle',h,'locked',locked(h))
  const w = mod._malloc(5); mod.HEAPU8.set(new TextEncoder().encode('wrong'),w)
  console.log('unlock(wrong) rc=', unlock(h,w,5)); mod._free(w)
  const pw='s3cret'; const g=mod._malloc(pw.length); mod.HEAPU8.set(new TextEncoder().encode(pw),g)
  const rc=unlock(h,g,pw.length); mod._free(g)
  console.log('unlock(s3cret) rc=', rc, '(0=ok)')
  if(rc===0){ console.log('count',count(h)); const e=readEntry(h,0); console.log('entry0', JSON.stringify(e)) }
}
