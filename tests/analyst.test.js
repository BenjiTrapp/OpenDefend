const test=require('node:test')
const assert=require('node:assert/strict')
const {findings,prompt}=require('../web/analyst')
test('REVA status stays attributed and imports require distinct findings',()=>{
  const row={id:'a',text:'claim',status:'verified',reproduction:'omit'}
  const data={sessionId:'session',schemaVersion:'1.0',findings:[row]}
  const hash='1'.repeat(64)
  const [note]=findings(data,hash)
  assert.equal(note.category,'Hypothesis')
  assert.equal(note.reference,hash)
  assert.match(note.text,/source status verified/)
  assert.doesNotMatch(note.text,/omit/)
  assert.throws(()=>findings({...data,findings:[row,row]},hash))
  assert.throws(()=>findings({...data,schemaVersion:'2'},hash))
})
test('review drafts exclude names, references and raw evidence',()=>{
  const draft=prompt('Review',[{id:'E1',kind:'Journal',detail:'private',name:'private',ref:'private'}])
  assert.match(draft,/E1 · Journal/)
  assert.doesNotMatch(draft,/private/)
})
test('arsenal covers every registered specialist and preserves explicit routing',()=>{
  const {arsenal}=require('../web/analyst')
  const fs=require('node:fs')
  const path=require('node:path')
  const folders=fs.readdirSync(path.join(__dirname,'../skills')).filter(s=>s.startsWith('opendefend-'))
  assert.deepEqual(arsenal.map(([id])=>id).sort(),folders.sort())
  for(const [id] of arsenal)assert.ok(prompt('Review',[],id).startsWith('/opendefend $'+id+' Review'))
  assert.equal(prompt('Review',[],'unknown'),prompt('Review',[]))
})
