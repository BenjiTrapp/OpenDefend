const test = require('node:test')
const assert = require('node:assert/strict')
const {merge, hunt, rule, handoff} = require('../web/workspace')
const sha256 = 'a'.repeat(64)
const base = {case_id:'INC-1',sha256}

test('CLI case enrichment and backup restore',()=>{
  const report=require('./fixtures/case.json')
  const old=merge([],[{...base,priority:'High',notes:[{text:'check',at:'2026'}]}])
  const next=merge(old,[report])
  assert.equal(next[0].production.events[0].host,'pc1')
  assert.equal(next[0].priority,'High')
  assert.equal(next[0].notes.length,1)
  assert.deepEqual(merge([],JSON.parse(JSON.stringify(next))),next)
  assert.throws(()=>merge(next,[report]))
  assert.match(handoff(next[0]),/^\$opendefend/)

})
test('Import conflicts and malformed records',()=>{
  const old=merge([],[base])
  assert.throws(()=>merge(old,[{...base,sha256:'b'.repeat(64)}]))
  assert.throws(()=>merge([],[base,base]))
  assert.throws(()=>merge([],[{...base,production:{sha256,events:[{}]}}]))
  assert.equal(old[0].production,null)
})
test('Validate hashes before drafting',()=>{
  for(const generate of [hunt,rule]){
    assert.ok(generate(sha256).includes(sha256))
    assert.throws(()=>generate('invalid'))
  }
})
const kb=require('../web/knowledge')
test('Knowledge entries survive backup and handoff',()=>{
  const assessments=[kb.record('AML.T0012','Hypothesis','E1'),kb.record('BH-QA','Open','IAM')]
  const [c]=merge([],[{...base,assessments}])
  assert.deepEqual(merge([],JSON.parse(JSON.stringify([c])))[0].assessments,assessments)
  assert.match(handoff(c),/D3-UAP/)
  assert.throws(()=>kb.record('T1078','Supported',' '))
  assert.throws(()=>kb.record('OD-DF-01','Supported','x'))
  assert.throws(()=>kb.entry('unknown'))
  for(const item of [...kb.catalog,...kb.plans]) assert.doesNotMatch(kb.entry(item.id).defense,/undefined/)
})
test('Filter sources and reject invalid manifests',()=>{
  const {validateFeed,searchCatalog}=require('../web/workspace')
  const rows=[{id:'T1078',title:'Valid Accounts',domain:'enterprise'}]
  const data=validateFeed({kind:'mitre',created:'test',rows,mappings:[{id:'D3-UAP'}]})
  assert.equal(searchCatalog(data,'accounts').length,1)
  assert.equal(searchCatalog(data,'D3-UAP',true).length,1)
  assert.throws(()=>validateFeed({kind:'decoy',created:'test',file:'x'}))
})
test('Demo never touches local storage',()=>{
  const vm=require('node:vm')
  const fs=require('node:fs')
  const elements={}
  const document={querySelectorAll:()=>[],querySelector:s=>elements[s]??={
    value:'',click(){this.onclick()}
  }}
  let access=0
  const context=vm.createContext({document,location:{hash:'#demo'},
    localStorage:{getItem(){access++},setItem(){access++}}})
  for(const name of ['syntax','knowledge','workflows','workflow-view','workspace']){
    vm.runInContext(fs.readFileSync(__dirname+'/../web/'+name+'.js','utf8'),context)
  }
  assert.equal(access,0)
  assert.match(elements['#content'].innerHTML,/DEMO-42/)
  assert.match(elements['#content'].innerHTML,/T1078/)
})
test('Hunt queries validate all providers',()=>{
  const {platforms}=require('../web/workspace')
  for(const name of Object.keys(platforms)){
    assert.ok(hunt(sha256,name).includes(sha256))
    assert.throws(()=>hunt('invalid',name))
  }
  assert.match(hunt(sha256,'sentinel'),/TimeGenerated/)
  assert.match(hunt(sha256,'mde'),/Timestamp/)
  assert.match(hunt(sha256,'crowdstrike'),/SHA256HashData/)
  assert.match(hunt(sha256,'elastic'),/process.hash.sha256/)
})
test('Chat distinguishes observation from execution',()=>{
  const {answer}=require('../web/workspace')
  const c={production:{events:[
    {host:'LAB-01',source:'mde',kind:'process_start',utc:'t',line:9},
    {host:'LAB-02',source:'splunk',kind:'file_write',utc:'t',line:3}]}}
  assert.match(answer(c,'Process starts on LAB-01?'),/mde:9/)
  assert.doesNotMatch(answer(c,'Process starts host:LAB-02'),/LAB-01|splunk:3/)
  assert.doesNotMatch(answer(c,'Process starts on LAB-03?'),/mde:9/)
  assert.match(answer(c,'Which hosts?'),/splunk:3/)
})
test('Synthetic graph and chat load',()=>{
  const vm=require('node:vm')
  const fs=require('node:fs')
  for(const view of ['graph','chat']){
    const elements={}
    const document={querySelectorAll:()=>[],querySelector:s=>elements[s]??={
      value:'',click(){this.onclick()}
    }}
    const context=vm.createContext({document,location:{hash:'#demo-'+view}})
    for(const name of ['syntax','knowledge','workflows','workflow-view','workspace']){
      vm.runInContext(fs.readFileSync(__dirname+'/../web/'+name+'.js','utf8'),context)
    }
    if(view==='graph'){
      assert.match(elements['#network'].innerHTML,/crowdstrike/)
      assert.match(elements['#references'].innerHTML,/LAB-02/)
    }else{
      assert.match(elements['#content'].innerHTML,/data-layout="Console"/)
      for(const layout of ['Focus','Evidence','Console'])
        assert.ok(elements['#content'].innerHTML.includes('data-layout-choice="'+layout+'"'))
      elements['#ask input']={value:'Process starts'}
      elements['#ask'].onsubmit({preventDefault(){},target:{reset(){}}})
      assert.match(elements['#messages'].innerHTML,/mde:3/)
    }
  }
})
test('Evidence pages, saved drafts and legacy status migration',()=>{
  const {evidencePages}=require('../web/workspace')
  const [c]=merge([],[{...base,priority:'Hoch',status:'In Prüfung',
    assessments:[{id:'T1078',status:'Belegt',text:'E1',at:'2026'}],
    notes:[{at:'2026',text:'x'.repeat(6000)}]}])
  assert.equal(c.priority,'High')
  assert.equal(c.status,'In review')
  assert.equal(c.assessments[0].status,'Supported')
  assert.equal(Object.keys(c.drafts).length,6)
  assert.ok(evidencePages(c).length>=3)
  assert.ok(evidencePages(c).every(p=>p.length<=30))
})
test('Evidence demo draws a case-scoped snapshot automatically',()=>{
  const vm=require('node:vm')
  const fs=require('node:fs')
  const elements={}, lines=[]
  const document={querySelectorAll:()=>[],querySelector:s=>elements[s]??={
    value:'',click(){this.onclick()},
    getContext(){return {fillRect(){},fillText(t){lines.push(t)}}}
  }}
  const context=vm.createContext({document,location:{hash:'#demo-evidence'}})
  for(const name of ['syntax','knowledge','workflows','workflow-view','workspace']){
    vm.runInContext(fs.readFileSync(__dirname+'/../web/'+name+'.js','utf8'),context)
  }
  assert.ok(lines.some(x=>x.includes('DEMO-42')))
  assert.ok(lines.some(x=>x.includes('LAB-01')))
  assert.ok(lines.some(x=>x.includes(sha256)))
})

test('Cases without samples survive backup without generating drafts',()=>{
  const records=merge([],[{case_id:'INC-2'}])
  assert.equal(records[0].sha256,'')
  assert.deepEqual(records[0].drafts,{})
  assert.deepEqual(merge([],JSON.parse(JSON.stringify(records))),records)
  assert.throws(()=>merge([],[{case_id:'INC-2',production:{sha256:'',events:[]}}]))
  assert.throws(()=>merge([],[{case_id:'INC-2',sha256:'invalid'}]))
  assert.throws(()=>merge(records,[{case_id:'INC-2',sha256}]))
})

test('Local sample hash uses file bytes and enables drafts',async()=>{
  const {sampleHash}=require('../web/workspace')
  const hash=await sampleHash(new Blob(['abc']))
  assert.equal(hash,'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  const [record]=merge([],[{case_id:'INC-3',sha256:hash}])
  assert.ok(record.drafts['sigma.yml'].includes(hash))
})

test('offline slash command keeps case questions local',()=>{
  const {answer}=require('../web/workspace')
  assert.match(answer({},'/opendefend'),/Next steps/)
  assert.equal(answer({},'/opendefend Journal'),answer({},'Journal'))
})

test('designer uses only the chosen dialect and supplied question and schema',()=>{
  const {queryPrompt,platforms}=require('../web/workspace')
  for(const [id,[name]] of Object.entries(platforms)){
    const prompt=queryPrompt(id,'Which hosts?','index=demo')
    assert.ok(prompt.includes(name))
    assert.ok(prompt.includes('Which hosts?'))
    assert.ok(prompt.includes('index=demo'))
    assert.ok(!prompt.includes(sha256))
  }
})

test('case restore preserves screenshot and draft while excluding image bytes from handoff',()=>{
  const shot={tool:'Ghidra',location:'addr',observation:'static',file:'copy.png',at:'2026',report:'',sha256,
    data:'data:image/png;base64,iVBORw0KGgo='}
  const draft={question:'test',platform:'splunk',text:'index=demo',at:'2026'}
  const [c]=merge([],[{...base,screenshots:[shot],queries:[draft]}])
  assert.deepEqual(c.screenshots,[shot])
  assert.deepEqual(c.queries,[draft])
  assert.ok(!handoff(c).includes(shot.data))
  assert.throws(()=>merge([],[{...base,screenshots:[{...shot,data:'data:image/svg+xml;base64,abc'}]}]))
  assert.throws(()=>merge([],[{...base,queries:[{...draft,platform:'../x'}]}]))
})
