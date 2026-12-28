const test=require('node:test')
const assert=require('node:assert/strict')
const {createHash}=require('node:crypto')
const {review}=require('../web/lift')
const {read}=require('../web/karyo')
const {highlight}=require('../web/syntax')
const hash=bytes=>createHash('sha256').update(bytes).digest('hex')

function fixture(hex,{wide=true,flags=0x60000000,overlap=false,machine,base}={}){
  const code=Buffer.from(hex.replaceAll(' ',''),'hex')
  const b=Buffer.alloc(512+code.length)
  b.write('MZ');b.writeUInt32LE(64,60);b.write('PE',64)
  b.writeUInt16LE(machine??(wide?0x8664:332),68)
  b.writeUInt16LE(overlap?2:1,70);b.writeUInt16LE(240,84)
  b.writeUInt16LE(wide?0x20b:0x10b,88)
  b.writeUInt32LE(4096,104);b.writeUInt32LE(512,148)
  if(wide)b.writeBigUInt64LE(base??0x140000000n,112)
  else b.writeUInt32LE(0x400000,116)
  b.write('.text',328);b.writeUInt32LE(4096,336);b.writeUInt32LE(4096,340)
  b.writeUInt32LE(code.length,344);b.writeUInt32LE(512,348);b.writeUInt32LE(flags,364)
  if(overlap)b.copy(b,368,328,368)
  code.copy(b,512)
  return [new Blob([b]),hash(b)]
}
const lift=(code,options)=>review(...fixture(code,options))

test('folds width-limited arithmetic, records the excluded arm and keeps the original bytes out',async()=>{
  for(const wide of [false,true]){
    const r=await lift('b8ffffffff 83c001 7501 c3 cc',{wide})
    assert.equal(r.rows[1].after,'eax := 0x0, zf := 1')
    assert.equal(r.rows[2].taken,false)
    assert.equal(r.rows[2].offset,'0x208')
    assert.equal(r.before.branches,1)
    assert.equal(r.after.branches,0)
    assert.equal(r.gaps[0].active,false)
    assert.equal(r.after.stops,0)
    assert.equal(r.before.stops,1)
    assert.doesNotMatch(JSON.stringify(r),/b8ffffffff/i)
  }
})
test('x64 high addresses, REX extensions, signed imm8 and zero extension on 32-bit writes',async()=>{
  const r=await lift('49b8ffffffffffffffff 4183c001 4d85c0 7401 90 c3',{base:0xffff800000000000n})
  assert.equal(r.start,'0xFFFF800000001000')
  assert.equal(r.rows[0].asm,'mov r8, 0xFFFFFFFFFFFFFFFF')
  assert.equal(r.rows[3].taken,true)
  assert.equal(r.rows[4].active,false)
  assert.equal(r.after.instructions,5)
  const signed=await lift('4831c0 4883c0ff 4883f8ff 7500 c3')
  assert.match(signed.rows[1].after,/0xFFFFFFFFFFFFFFFF/)
  assert.equal(signed.rows[3].taken,false)
})
test('join loses disagreeing values and retains identical constants',async()=>{
  for(const rhs of ['00','01']){
    const r=await lift('7404 31c0 eb05 b8'+rhs+'000000 85c0 7501 90 c3')
    assert.equal(r.rows[0].taken,null)
    assert.equal(r.rows.find(row=>row.asm.startsWith('jne')).taken,rhs==='00'?false:null)
  }
})
test('back edge invalidates an earlier branch decision and the worklist converges',async()=>{
  const r=await lift('31c0 85c0 7505 83c001 ebf7 c3')
  assert.equal(r.rows[2].taken,null)
  assert.equal(r.after.instructions,6)
  assert.equal((await lift('ebfe')).rows.length,1)
})
test('memory loads, unmodeled conditions and undefined flags do not justify pruning',async()=>{
  for(const code of ['31c0 8b442408 85c0 7401 90 c3','31c0 7201 90 c3','31c0 0fafc0 7401 90 c3']){
    const r=await lift(code)
    assert.equal(r.after.branches,1)
    assert.equal(r.after.instructions,r.before.instructions)
  }
  const r=await lift('488b448b10 ff1510000000 c3')
  assert.match(r.rows[0].ir,/load64\(\[rbx \+ rcx\*4 \+ 0x10\]\)/)
  assert.equal(r.rows[1].stop,'Indirect transfer')
  assert.equal(r.rows.length,2)
})
test('calls, decode errors, branch targets and budgets have explicit boundaries',async()=>{
  const r=await lift('e801000000 90 c3')
  assert.equal(r.rows[0].target,'0x140001006')
  assert.equal(r.rows[0].stop,'Call boundary')
  assert.equal(r.rows.length,1)
  assert.match((await lift('90 0f0b')).gaps[0].reason,/Unsupported/)
  assert.match((await lift('90 488b')).gaps[0].reason,/No file bytes/)
  assert.match((await lift('e9ffffff00')).gaps[0].reason,/Outside/)
  const limited=await review(...fixture('9090c3'),undefined,1)
  assert.equal(limited.rows.length,1)
  assert.match(limited.gaps[0].reason,/budget/)
  await assert.rejects(review(...fixture('90'),undefined,257),/budget/)
})
test('rejects mismatched, non-executable, ambiguous and unsupported input',async()=>{
  await assert.rejects(review(fixture('90')[0],'a'.repeat(64)),/hash differs/)
  await assert.rejects(review(...fixture('90'),'bad-value'),/hexadecimal/)
  await assert.rejects(lift('90',{flags:0x40000000}),/executable/)
  await assert.rejects(lift('90',{overlap:true}),/Overlapping/)
  await assert.rejects(lift('90',{machine:43620}),/x86/)
  await assert.rejects(lift('488b'),/No file bytes/)
  await assert.rejects(lift('cc'),/Unsupported/)
})

function report(){
  const text='define i32 @demo() { ret i32 1 } ; <img src=x>'
  const stage={text,partial:false,ir_sha256:hash(text),metrics:{
    insn_count:1,block_count:1,load_count:0,store_count:0,indirect_br_count:0}}
  return {schema:'opendefend.karyo.v1',sha256:'f'.repeat(64),start:'0x401000',base:'0x400000',
    at:'2026-12-01T10:00:00+00:00',arch:'x86',build:'test',before:stage,after:structuredClone(stage)}
}
test('Karyo report hashes, untrusted LLVM markup and truncated excerpts',async()=>{
  const r=report(),blob=()=>new Blob([JSON.stringify(r)])
  const result=await read(blob(),r.sha256)
  assert.equal(result.report_sha256,hash(JSON.stringify(r)))
  const html=highlight(result.before.text,'llvm')
  assert.match(html,/syn-kw">define/)
  assert.doesNotMatch(html,/<img/)
  await assert.rejects(read(blob(),'b'.repeat(64)),/differs/)
  r.before.text+='x'
  await assert.rejects(read(blob(),r.sha256),/digest mismatch/)
  r.before.partial=true
  assert.ok((await read(blob(),r.sha256)).before.partial)
  r.after.metrics.insn_count=-1
  await assert.rejects(read(blob(),r.sha256),/Invalid/)
  await assert.rejects(read(new Blob([Buffer.alloc(1024*1024+1)]),r.sha256),/1 MiB/)
})

test('entry markers, wide stack frames and immediate return sizes',async()=>{
  const r=await lift('f30f1efa 55 4889e5 4883ec28 c20080')
  assert.equal(r.rows.length,5)
  assert.equal(r.rows[0].asm,'endbr64')
  assert.equal(r.rows[4].asm,'ret 0x8000')
  assert.equal(r.after.stops,0)
})

test('temporary view compares, rolls back, exports and drafts a case journal',async()=>{
  const fs=require('node:fs'),vm=require('node:vm')
  const context=vm.createContext({crypto:globalThis.crypto,TextEncoder,TextDecoder,esc:s=>s})
  const html=fs.readFileSync(__dirname+'/../web/index.html','utf8')
  for(const [,script] of html.matchAll(/<script src="([^"]+)"/g)){
    if(!['syntax.js','binary.js','x86.js','lift.js','lift-view.js','karyo.js','reversing.js'].includes(script))continue
    vm.runInContext(fs.readFileSync(__dirname+'/../web/'+script,'utf8'),context)
  }
  const [file,sha256]=fixture('31c0 7501 c3 cc')
  const elements={}
  const get=selector=>elements[selector]??={isConnected:true,replaceChildren(){this.innerHTML=''}}
  const root={querySelector:get}
  const view=vm.runInContext('liftView',context)
  let journal,download
  const c={sha256}
  const opts={entries:[],file:{files:[file]},table:(h,rows)=>rows.join(''),
    journal:j=>journal=j,download:(name,text)=>download=JSON.parse(text)}
  const map=await require('../web/binary').read(file,sha256)
  view.mount(root,c,map,opts)
  get('#liftVA').value=map.entry
  get('#liftBudget').valueAsNumber=128
  await get('#liftForm').onsubmit({preventDefault(){}})
  const result=get('#liftResult')
  assert.match(result.innerHTML,/Preview/)
  get('#liftUndo').onclick()
  assert.match(result.innerHTML,/Baseline/)
  get('#liftPreview').onclick()
  get('#liftAccept').onclick()
  view.mount(root,c,map,opts)
  assert.match(result.innerHTML,/Accepted simplification/)
  get('#liftDownload').onclick()
  assert.equal(download.selection,'accepted')
  assert.equal(download.sha256,sha256)
  assert.equal(download.resolved,1)
  get('#liftJournal').onclick()
  assert.match(journal.observation,/Resolved 1/)
  assert.match(journal.location,/0x140001000/)
  opts.file.files=[fixture('cc')[0]]
  await get('#liftForm').onsubmit({preventDefault(){}})
  assert.match(get('#liftStatus').textContent,/hash differs/)
  assert.equal(result.innerHTML,'')
})
