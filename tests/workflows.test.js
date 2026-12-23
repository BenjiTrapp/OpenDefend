const test=require('node:test')
const assert=require('node:assert/strict')
const flow=require('../web/workflows')
const {merge}=require('../web/workspace')
const io={start(){},finish(){}}
const record={case_id:'DEMO',production:{events:[{host:'one',kind:'process_start',line:1}]}}
test('workflow validation, cycle detection and backup',()=>{
  const graph=flow.template('Case overview')
  graph.nodes.push(flow.node(3,'filter',[1,2]))
  const restored=merge([],[{case_id:'Test',workflows:[graph]}])
  assert.deepEqual(restored[0].workflows,[graph])
  graph.nodes[1].inputs=[3]
  assert.throws(()=>flow.validate(graph),/cycle/)
  graph.nodes[1].inputs=[99]
  assert.throws(()=>flow.validate(graph),/Unknown input/)
  graph.nodes[1].type='constructor'
  assert.throws(()=>merge([],[{case_id:'Test',workflows:[graph]}]))
})
test('Sysmon JSONL, invalid rows, filter, sensitive lines excluded from notebook',async()=>{
  const g=flow.template('Sysmon processes')
  g.nodes.push({...flow.node(4,'filter',[2]),text:'SAMPLE.EXE'})
  const rows=flow.lines('{"EventID":1,"Computer":"one","Image":"sample.exe","UtcTime":"2026-03-01 11:10:01","secret":"never-export"}\ninvalid\n{"EventID":3,"Computer":"two"}')
  const results=await flow.run(g,record,{...io,read:async()=>({rows,info:{file:'test'}})})
  assert.equal(results[1].info.unparsed,1)
  assert.equal(results[1].rows[0].utc,'2026-03-01T11:10:01.000Z')
  assert.equal(results[3].rows.length,1)
  assert.equal(results[2].groups.length,2)
  const book=flow.notebook(g,results,'test')
  assert.equal(book.nbformat,4)
  assert.ok(!JSON.stringify(book).includes('never-export'))
  assert.ok(book.cells.some(x=>x.cell_type==='code'))
})
test('auditd preserves serials and separates records',async()=>{
  const rows=flow.lines('node=one type=SYSCALL msg=audit(1700000000.001:45) success=yes exe="/usr/bin/test"\ntype=EXECVE msg=audit(1700000000.001:45) argc=1')
  const results=await flow.run(flow.template('Linux audit records'),record,{...io,read:async()=>({rows,info:{}})})
  assert.deepEqual(results[1].rows.map(r=>r.serial),['45','45'])
  assert.equal(results[1].rows[0].process,'/usr/bin/test')
  assert.equal(results[1].rows[0].host,'one')
  assert.equal(results[1].rows[0].result,'yes')
})
test('multiple sources, no silent prompt execution, hypotheses separated and no executable text interpolation',async()=>{
  const g=flow.template('Case overview')
  g.goal='Goal from user'
  g.nodes.unshift(flow.node(3,'lab'))
  g.nodes[2].inputs.push(3)
  g.nodes.push({...flow.node(4,'prompt',[2]),text:'Compare sources'})
  const c={...record,lab_reports:[{type:'rea',source:'review',analysis:{observation:'private detail'}}]}
  await assert.rejects(flow.run(g,c,{...io,ask:async()=>{throw Error('Cancelled')}}),/Cancelled/)
  const results=await flow.run(g,c,{...io,ask:async prompt=>{
    assert.match(prompt,/Goal from user/)
    assert.match(prompt,/Compare sources/)
    assert.ok(!prompt.includes('private detail'))
    return {text:'UNTRUSTED',provider:'mock'}
  }})
  assert.deepEqual(results[2].rows.map(r=>r.stream),['Production','Lab'])
  assert.equal(results[3].rows[0].stream,'Hypothesis')
  const book=flow.notebook(g,results,'test')
  assert.ok(!book.cells.filter(cell=>cell.cell_type!=='raw').some(cell=>cell.source.includes('UNTRUSTED')))
})

test('partial notebooks mark missing steps and limit code to numeric charts',async()=>{
  const graph=flow.template('Case overview')
  const rows=await flow.run(graph,record,io)
  const book=flow.notebook(graph,rows.slice(0,1),'synthetic')
  assert.match(book.cells[1].source,/Partial run/)
  const chart=book.cells.find(c=>c.cell_type==='code')
  assert.ok(chart.outputs[0].data['text/plain'].includes('Production'))
  assert.ok(!chart.source.includes('Production'))
})
test('raw normalization requires a time offset and preserves line numbers',()=>{
  const rows=flow.lines('\n{"timestamp":"2026-03-01 09:00:00","host":{"name":"host1"}}\n{"timestamp":"2026-03-01T11:00:00+02:00"}')
  assert.equal(rows[0].line,2)
  assert.equal(rows[0].host,'host1')
  assert.equal(rows[0].utc,'')
  assert.equal(rows[1].utc,'2026-03-01T09:00:00.000Z')
})
