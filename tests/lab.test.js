const test=require('node:test')
const assert=require('node:assert/strict')
const {analyze,fingerprint}=require('../web/lab')
const {merge}=require('../web/workspace')
const sha='b'.repeat(64)
const group=(dest,ts,extra={})=>ts.map(t=>({type:'conn',ts:t,dest,port:443,process:'fixture',pid:42,in_tree:true,...extra}))
const network=events=>analyze('tdc',{sample_sha256:sha,id:'run',events},sha)
test('isolates simulated, duplicate, noisy and unattributed events',()=>{
  const output=network([...group('example.invalid',[60,0,180,120,240,240]),...group('198.19.1.1',[0,30,60,90,120]),
    ...group('example.invalid',[5,8,90,200,900],{in_tree:false}),...group('other.invalid',[10,20,30,40]),
    {type:'beacon',dest:'sample.invalid',periodic:false,ts:0},{type:'retry',dest:'example.invalid',ts:42}])
  assert.equal(output.candidates,1)
  assert.equal(output.synthetic,5)
  assert.equal(output.signals[0].interval,60)
  assert.equal(output.signals[0].cv,0)
  assert.deepEqual(output.signals[0].refs,[1,0,3,2,4])
  assert.equal(output.signals[1].signal,'TDC · repeated contact')
  assert.equal(output.signals[2].signal,'TDC · retry')
})
test('unrelated PIDs, sources, ports and protocols cannot form a group',()=>{
  const base=group('test.invalid',[1,2,3,4])
  for(const field of [{pid:1},{port:53},{type:'dns'},{src:'b'},{in_tree:false},{synthetic:true}]){
    assert.equal(network([...base,...group('test.invalid',[5],field)]).candidates,0)
  }
  assert.equal(network([...base,...group('test.invalid',[5],{pid:42})]).candidates,1)
  assert.equal(network([]).sufficient,0)
})
test('analysis preserves report attribution without retaining payloads',()=>{
  const a=analyze('tdc',{sample_sha256:sha,incomplete:true,events:[{type:'upload',ts:1,body:'EXCLUDE'}]},sha)
  assert.equal(a.incomplete,true)
  assert.ok(!JSON.stringify(a).includes('EXCLUDE'))
  for(const type of ['ghidra','tdc','rea']){
    assert.throws(()=>analyze(type,{sample_sha256:sha,sha256:sha},'a'.repeat(64)))
    assert.throws(()=>analyze(type,{},sha))
  }
  const g=analyze('ghidra',{sha256:sha,location:'test',observation:'x',limitations:'static',imports:['WINHTTP::WinHttpOpen','Other']},sha)
  assert.deepEqual(g.networkImports,['WINHTTP::WinHttpOpen'])
  const reports=[{type:'ghidra',analysis:g,source:'local',sha256:sha,report_sha256:sha,at:'test'}]
  assert.deepEqual(merge([],[{case_id:'1',sha256:sha,lab_reports:reports}])[0].lab_reports,reports)
})
test('fingerprinting only inspects headers',async()=>{
  assert.equal((await fingerprint(new Blob(['MZ']))).format,'MZ header')
  assert.equal((await fingerprint(new Blob(['%PDF']))).format,'PDF')
})
const telemetry=require('../web/telemetry')
test('CSV lines are preserved across quoted fields and mixed production sources',()=>{
  const a=telemetry.parse('epoch,host,sha256,kind\r\n100,"name,one",'+sha+',file_write\n','splunk',sha)
  const b=telemetry.parse('Timestamp,DeviceName,SHA256,ActionType\n2026-03-01T02:00:00+02:00,"lab\nhost",'+sha+',ProcessCreated\n2025-02-01T12:00:00Z,b,,ProcessCreated','mde',sha)
  assert.equal(a.events[0].host,'name,one')
  assert.equal(b.events[0].line,3)
  assert.equal(b.events[0].utc,'2026-03-01T00:00:00.000Z')
  assert.equal(b.missing_hash,1)
  const first=telemetry.append(null,'mde',b,'f'.repeat(64),sha)
  const combined=telemetry.append(first,'splunk',a,'a'.repeat(64),sha)
  assert.equal(combined.events[0].source,'splunk')
  assert.equal(combined.events[1].kind,'process_start')
  assert.throws(()=>telemetry.append(combined,'splunk',a,sha,sha))
  assert.throws(()=>telemetry.parse('epoch,host,sha256,kind\n1,"bad,'+sha+',process_start','splunk',sha))
})
test('Elastic and CrowdStrike exports distinguish process starts',()=>{
  const a=telemetry.parse('@timestamp,host.name,process.hash.sha256,event.type,event.category\n1700000000000,lab,'+sha+',start,network','elastic',sha)
  assert.equal(a.events[0].kind,'observation')
  const b=telemetry.parse('@timestamp,ComputerName,SHA256HashData,event_simpleName\n1700000000000,lab,'+sha+',ProcessRollup2','crowdstrike',sha)
  assert.equal(b.events[0].kind,'process_start')
  assert.throws(()=>telemetry.parse('TimeGenerated,DeviceName,SHA256,ActionType\n2026-01-01T00:00:00,lab,'+sha+',ProcessCreated','sentinel',sha))
})
