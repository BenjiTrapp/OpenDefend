const test=require('node:test')
const assert=require('node:assert/strict')
const {inspect,translate,read,entropy}=require('../web/binary')
const {analyze}=require('../web/lab')
const {merge}=require('../web/workspace')

function pe(){
  const data=new ArrayBuffer(1536),v=new DataView(data)
  const word=(i,n)=>v.setUint16(i,n,true),dword=(i,n)=>v.setUint32(i,n,true)
  word(0,0x5a4d);dword(60,64);dword(64,0x4550)
  word(68,0x8664);word(70,1);word(84,240)
  word(88,0x20b);dword(104,0x1010);v.setBigUint64(112,0x140000000n,true);dword(148,512)
  const i=328
  new Uint8Array(data,i,5).set(new TextEncoder().encode('.test'))
  dword(i+8,2048);dword(i+12,4096);dword(i+16,1024);dword(i+20,512);dword(i+36,0xe0000000)
  for(let j=512;j<data.byteLength;j++)v.setUint8(j,j%256)
  return data
}
test('PE file, RVA, preferred VA and memory-only ranges',()=>{
  const report=inspect(pe())
  assert.equal(report.entry,'0x140001010')
  assert.equal(report.regions[1].entry,true)
  assert.equal(report.regions[1].entropy,8)
  assert.deepEqual(report.regions[1].notes,['Writable + executable','High byte entropy'])
  const expected=[{region:'.test',va:report.entry,rva:'0x1010',offset:'0x210'}]
  for(const [mode,address] of Object.entries(expected[0]).slice(1))assert.deepEqual(translate(report,mode,address),expected)
  assert.equal(translate(report,'rva','1400')[0].offset,null)
  assert.deepEqual(translate(report,'offset','600'),[])
  assert.throws(()=>translate(report,'va','-1'))
})
test('overlapping mappings are returned without guessing',()=>{
  const report=inspect(pe())
  report.regions.push({...report.regions[1],name:'clone'})
  assert.equal(translate(report,'offset','210').length,2)
})
test('ELF64 handles high addresses and both byte orders without precision loss',()=>{
  for(const le of [false,true]){
    const data=new ArrayBuffer(256),v=new DataView(data)
    new Uint8Array(data).set([127,69,76,70,2,le?1:2])
    v.setUint16(18,62,le);v.setBigUint64(24,0xffff800000001001n,le)
    v.setBigUint64(32,64n,le);v.setUint16(54,56,le);v.setUint16(56,1,le)
    v.setUint32(64,1,le);v.setUint32(68,5,le);v.setBigUint64(72,128n,le)
    v.setBigUint64(80,0xffff800000001000n,le)
    v.setBigUint64(96,64n,le);v.setBigUint64(104,128n,le)
    const report=inspect(data)
    assert.equal(report.regions[0].flags,'R-X')
    assert.equal(translate(report,'va',report.entry)[0].offset,'0x81')
  }
})
test('truncated headers and mismatched SHA-256 cannot yield trustworthy regions',async()=>{
  for(const len of [2,60,130,512,1535]){
    const report=inspect(pe().slice(0,len))
    assert.ok(report.warnings.length)
    assert.equal(report.regions.length,0)
  }
  assert.equal(entropy(new Uint8Array(512)),0)
  assert.equal(entropy(new Uint8Array()),null)
  await assert.rejects(read(new Blob([pe()]),'a'.repeat(64)),/hash differs/)
})
test('Ghidra index is bounded and round-trips through case validation',()=>{
  const sha256='a'.repeat(64)
  const analysis=analyze('ghidra',{sha256,location:'base',observation:'test',limitations:'static',
    functionIndex:[{entry:'0010',name:'test',callSites:Array(12).fill('0020'),unwanted:'EXCLUDE'}]},sha256)
  assert.equal(analysis.functionIndex[0].callSites.length,8)
  assert.equal(analysis.functionIndex[0].partial,true)
  assert.ok(!JSON.stringify(analysis).includes('EXCLUDE'))
  const report={type:'ghidra',sha256,report_sha256:sha256,source:'test',at:'test',analysis}
  const data=[{case_id:'test',sha256,lab_reports:[report]}]
  assert.deepEqual(merge([],data)[0].lab_reports,[report])
  analysis.functionIndex[0].callSites=[null]
  assert.throws(()=>merge([],data))
})
