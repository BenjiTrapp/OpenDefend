'use strict'
function workflowView(root,c,{save,download,integration,provider,providerLabel,model,tabKey,selectedTools,demo}){
  const {kinds,source,templates}=workflows
  const get=selector=>root.querySelector(selector)
  const all=selector=>root.querySelectorAll(selector)
  const options=entries=>Object.entries(entries).map(([key,label])=>`<option value="${esc(key)}">${esc(label)}</option>`).join('')
  const choices=keys=>options(Object.fromEntries(keys.map(k=>[k,k])))
  const files=new Map()
  let graph=c.workflows[0]||workflows.template('Case overview')
  let selected=graph.nodes[0], results=[],busy=false,complete=false
  const name=n=>n.id+' · '+kinds[n.type][0]
  const find=id=>graph.nodes.find(n=>n.id===Number(id))
  root.innerHTML=`
    <article class="flow">
      <div class="line flow-head">
        <select id="flowList" aria-label="Saved workflows"></select>
        <select id="flowPreset" aria-label="Workflow template">${choices(Object.keys(templates))}</select>
        <button id="newFlow">New from template</button>
        <button id="removeFlow">Delete workflow</button>
      </div>
      <div class="flow-goal"><label>Workflow name<input id="flowName" maxlength="80"></label>
      <label>Goal<input id="flowGoal" maxlength="2000" placeholder="What decision should this workflow support?"></label></div>
      <div class="line flow-bar">
        <select id="stepType" aria-label="Step type">${options(Object.fromEntries(Object.entries(kinds).map(([k,[v]])=>[k,v])))}</select>
        <button id="addStep">+ Add step</button><button id="layout">Arrange</button>
        <button class="primary" id="runFlow">Run workflow</button>
        <button id="notebook" disabled>Export .ipynb</button>
      </div>
      <div id="flowBoard" tabindex="0" aria-label="Workflow canvas">
        <div id="flowPlane"><svg aria-hidden="true"></svg><div id="flowNodes"></div></div>
      </div>
      <p class="flow-help">Drag steps to move them. Select a step to edit its inputs or add a branch. Files and results stay in this view. Definitions save with the case.</p>
      <p role="status" id="flowStatus"></p>
      <div class="flow-detail"><div id="flowEdit"></div><div id="flowResult"></div></div>
    </article>`
  const plane=get('#flowPlane'), board=get('#flowBoard'),status=get('#flowStatus')
  function persist(){
    if(!c.workflows.includes(graph))c.workflows.push(graph)
    save()
    list()
  }
  function list(){
    get('#flowList').innerHTML=(c.workflows.length?c.workflows:[graph]).map((g,i)=>
      `<option value="${i}" ${g===graph?'selected':''}>${esc(g.name||'Untitled')} · ${g.nodes.length} steps</option>`).join('')
  }
  function invalidate(){
    results=[]
    complete=false
    status.textContent=''
    get('#notebook').disabled=true
    get('#notebook').textContent='Export .ipynb'
    all('.flow-node output').forEach(el=>el.textContent='')
    preview()
  }
  function load(g){
    graph=g
    selected=g.nodes[0]
    files.clear()
    board.scrollTo(0,0)
    get('#flowName').value=g.name
    get('#flowGoal').value=g.goal
    list()
    invalidate()
    paint()
  }
  get('#flowList').onchange=e=>load(c.workflows[e.target.value])
  get('#newFlow').onclick=()=>{
    if(c.workflows.length>=30)return status.textContent='Up to 30 workflows per case.'
    const g=workflows.template(get('#flowPreset').value)
    g.name+=' '+(c.workflows.length+1)
    load(g)
    persist()
  }
  get('#removeFlow').onclick=()=>{
    if(!confirm('Remove this workflow and clear its temporary results?'))return
    c.workflows=c.workflows.filter(g=>g!==graph)
    save()
    load(c.workflows[0]||workflows.template('Case overview'))
  }
  for(const [selector,key] of [['#flowName','name'],['#flowGoal','goal']]){
    get(selector).oninput=e=>{graph[key]=e.target.value;invalidate();persist()}
  }
  function layout(){
    plane.style.width=Math.max(board.clientWidth,...graph.nodes.map(n=>n.x+220))+'px'
    plane.style.height=Math.max(194,...graph.nodes.map(n=>n.y+134))+'px'
    const paths=[]
    for(const n of graph.nodes){
      const el=get('[data-step="'+n.id+'"]')
      el.style.left=n.x+'px'
      el.style.top=n.y+'px'
      for(const id of n.inputs){
        const p=find(id), x=p.x+184,y=p.y+48,u=n.x-6,v=n.y+48
        const d=Math.max(26,Math.abs(u-x)/2)
        paths.push(`<path d="M${x} ${y} C${x+d} ${y} ${u-d} ${v} ${u} ${v}" marker-end="url(#flowArrow)"/>`)
      }
    }
    get('#flowPlane svg').innerHTML='<defs><marker id="flowArrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><polygon points="0,0 10,5 0,10"/></marker></defs>'+paths.join('')
  }
  function highlight(){
    all('[data-step]').forEach(el=>{
      el.setAttribute('aria-pressed',String(Number(el.dataset.step)===selected?.id))
      const r=results.find(r=>r.id===Number(el.dataset.step))
      el.querySelector('output').textContent=r?r.rows.length+' rows':''
    })
  }
  function paint(){
    get('#flowNodes').innerHTML=graph.nodes.map(n=>`
      <button type="button" class="flow-node" data-step="${n.id}" data-mode="${kinds[n.type][1]}">
        <span>${String(n.id).padStart(2,'0')} / ${kinds[n.type][1]}</span>
        <b>${kinds[n.type][0]}</b><output></output>
      </button>`).join('')||'<p class="flow-empty">Choose a source above and add your first step.</p>'
    for(const el of all('[data-step]')){
      const n=find(el.dataset.step)
      el.onclick=()=>{selected=n;highlight();inspect()}
      el.onpointerdown=e=>{
        if(e.button!==0||busy)return
        const x=e.clientX,y=e.clientY,left=n.x,top=n.y
        el.setPointerCapture(e.pointerId)
        el.onpointermove=event=>{
          n.x=Math.max(0,Math.min(8000,left+event.clientX-x))
          n.y=Math.max(0,Math.min(8000,top+event.clientY-y))
          layout()
        }
        el.onlostpointercapture=()=>{
          el.onpointermove=null
          if(n.x!==left||n.y!==top)persist()
        }
      }
      el.onkeydown=e=>{
        const dir={ArrowUp:[0,-12],ArrowDown:[0,12],ArrowLeft:[-12,0],ArrowRight:[12,0]}[e.key]
        if(!dir)return
        e.preventDefault()
        n.x=Math.min(8000,Math.max(0,n.x+dir[0]))
        n.y=Math.min(8000,Math.max(0,n.y+dir[1]))
        layout()
        persist()
      }
    }
    layout()
    highlight()
    inspect()
  }
  get('#layout').onclick=()=>{workflows.arrange(graph);layout();board.scrollTo(0,0);persist()}
  get('#addStep').onclick=()=>{
    if(graph.nodes.length>=24)return status.textContent='Up to 24 steps per workflow.'
    const n=workflows.node(Math.max(0,...graph.nodes.map(n=>n.id))+1,get('#stepType').value)
    if(!source(n)&&selected)n.inputs=[selected.id]
    if(n.inputs.length){
      n.x=Math.min(8000,selected.x+235)
      n.y=selected.y
    }
    while(graph.nodes.some(p=>Math.abs(p.x-n.x)<200&&Math.abs(p.y-n.y)<110)){
      n.y+=130
      if(n.y>8000){n.y=36;n.x=n.x>=7765?24:n.x+235}
    }
    graph.nodes.push(n)
    selected=n
    invalidate()
    persist()
    paint()
    get('[data-step="'+n.id+'"]').scrollIntoView({block:'nearest',inline:'nearest'})
  }
  function inspect(){
    preview()
    const n=selected,edit=get('#flowEdit')
    if(!n){edit.innerHTML='';return}
    const tips={
      layout:'Read PE sections or ELF load segments from a local copy up to 64 MiB. Verify the case hash first. No upload or execution.',
      fingerprint:'Local SHA-256 and file header check, up to 64 MiB. Use an approved copy on an isolated workstation. No execution or upload.',
      file:'UTF-8 text or JSONL · up to 4 MiB. Add Sysmon or auditd to parse the lines.',
      splunk:'Choose a projected CSV or leave empty to read the configured Splunk endpoint_export MCP action. Requires the case SHA-256.',
      lab:'Summarize attached TDC, Ghidra and REA reports. No sample execution.',
      events:'Use the production events already linked to this case.',
      sysmon:'One exported Sysmon JSON event per line. Use a Raw logs input. Check the original provider.',
      auditd:'Linux audit text, one record per line. A serial can span multiple records.',
      prompt:'Review and redact each request before sending. Model · '+providerLabel,
      chart:'Counts records within each evidence stream. Passes the input rows onward.',
      filter:'Keep rows containing this literal text, ignoring case.'
    }
    edit.innerHTML=`<h3>${name(n)}</h3><p>${esc(tips[n.type])}</p>
      ${source(n)?'':'<fieldset><legend>Connect inputs</legend>'+graph.nodes.filter(p=>p!==n).map(p=>
        `<label><input type="checkbox" data-link="${p.id}" ${n.inputs.includes(p.id)?'checked':''}> ${name(p)}</label>`).join('')+'</fieldset>'}
      ${['file','splunk','fingerprint','layout'].includes(n.type)?'<label>Local file<input type="file" id="flowFile"></label><p id="fileName"></p>':''}
      ${['filter','prompt'].includes(n.type)?`<label>${n.type==='prompt'?'Prompt':'Contains'}<textarea maxlength="4000" id="stepText">${esc(n.text)}</textarea></label>`:''}
      ${n.type==='chart'?'<label>Group by<select id="stepText">'+choices(workflows.fields)+'</select></label>':''}
      <button id="dropStep">Remove step</button>`
    if(get('#flowFile')){
      get('#fileName').textContent=files.get(n.id)?.name||''
      get('#flowFile').onchange=e=>{
        const f=e.target.files[0]
        if(f)files.set(n.id,f)
        else files.delete(n.id)
        get('#fileName').textContent=f?.name||''
        invalidate()
      }
    }
    if(get('#stepText')){
      get('#stepText').value=n.text
      if(n.type==='prompt')syntax.editor(get('#stepText'))
      get('#stepText').oninput=e=>{n.text=e.target.value;invalidate();persist()}
    }
    all('[data-link]').forEach(box=>box.onchange=()=>{
      const old=n.inputs,id=Number(box.dataset.link)
      n.inputs=box.checked?[...old,id]:old.filter(x=>x!==id)
      try{workflows.validate(graph)}
      catch(err){n.inputs=old;box.checked=!box.checked;status.textContent=err.message;return}
      invalidate()
      layout()
      persist()
    })
    get('#dropStep').onclick=()=>{
      graph.nodes=graph.nodes.filter(p=>p!==n)
      for(const p of graph.nodes)p.inputs=p.inputs.filter(id=>id!==n.id)
      files.delete(n.id)
      selected=graph.nodes.at(-1)
      invalidate()
      persist()
      paint()
    }
  }
  function preview(){
    const area=get('#flowResult'),r=results.find(x=>x.id===selected?.id)
    if(!r){area.innerHTML='<h3>Step output</h3><p>Run the workflow to see local counts, source references and a preview here.</p>';return}
    const max=r.groups[0]?.[1]||1
    area.innerHTML=`<h3>Step output · ${r.rows.length} rows</h3>
      <p>${esc(r.at)} · Up to 12 groups</p>
      ${r.groups.slice(0,12).map(([label,count])=>`<div class="flow-count"><span>${esc(label)}</span><meter min="0" max="${max}" value="${count}"></meter>${count}</div>`).join('')}
      ${Object.keys(r.info).length?syntax.block(JSON.stringify(r.info,null,2),'json'):''}
      <details ${selected.type==='prompt'?'open':''}><summary>Preview · first 20 rows</summary>
      ${selected.type==='prompt'?'<div class="note-text">'+syntax.prose(r.rows[0].text)+'</div>':syntax.block(JSON.stringify(r.rows.slice(0,20),null,2),'json')}</details>`
  }
  async function read(n){
    const file=files.get(n.id)
    if(n.type==='layout'){
      if(!c.sha256)throw Error('Link the case SHA-256 in Lab & tools first.')
      const {regions,...info}=await binaryMap.read(file,c.sha256)
      return {info,rows:regions.map(r=>({...r,stream:'Static',source:r.name,kind:r.flags}))}
    }
    if(n.type==='fingerprint'){
      if(!file||file.size>64*1024*1024)throw Error('Choose a local file up to 64 MiB.')
      const sha256=await sampleHash(file)
      if(c.sha256&&sha256!==c.sha256)throw Error('File hash differs from the case SHA-256.')
      const header=await lab.fingerprint(file)
      const info={file:file.name,sha256,caseMatch:c.sha256?true:null}
      return {info,rows:[{stream:'Static',source:'Local header',kind:header.format,...header}]}
    }
    if(n.type==='splunk'&&!c.sha256)throw Error('Link the case SHA-256 in Lab & tools first.')
    if(file){
      if(file.size>4194304)throw Error('Choose a file up to 4 MiB.')
      const text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())
      const info={file:file.name,sha256:await sampleHash(file)}
      if(n.type==='file')return {rows:workflows.lines(text),info}
      const parsed=telemetry.parse(text,'splunk',c.sha256)
      return {rows:parsed.events.map(e=>({...e,stream:'Splunk export'})),info:{...info,examined:parsed.rows}}
    }
    if(n.type==='file')throw Error('Select a local log file.')
    if(demo||selectedTools&&!selectedTools.has('splunk'))throw Error('Enable Splunk in MCP tools outside demo mode or choose a CSV.')
    const settings=await integration('settings')
    if(!settings.actions.some(a=>a.server==='splunk'&&a.tool==='endpoint_export'&&a.hash)){
      throw Error('Configure the Splunk endpoint_export action with the case hash, or choose a projected CSV.')
    }
    if(!root.isConnected)throw Error('View changed.')
    if(!confirm('Read Splunk via endpoint_export with case SHA-256 '+c.sha256+'?'))throw Error('Cancelled.')
    const result=await integration('mcp',{server:'splunk',tool:'endpoint_export',sha256:c.sha256})
    let part
    try{part=JSON.parse(result.text)}
    catch{throw Error('Invalid or truncated Splunk response. Select a smaller projected CSV instead.')}
    if(part?.sha256!==c.sha256||!Array.isArray(part.events)||part.events.length>10000)throw Error('Check Splunk response format and case hash.')
    const rows=part.events.map(e=>({stream:'Splunk MCP',source:'splunk',kind:String(e.kind||'Unknown'),
      utc:String(e.utc||''),line:e.line,host:String(e.host||'')}))
    return {rows,info:{examined:part.rows,sha256:part.csv_sha256}}
  }
  async function ask(prompt){
    if(demo||provider==='local')throw Error('Select an AI provider in Settings outside the demo. Local steps remain available.')
    const dialog=document.createElement('dialog')
    dialog.innerHTML=`<form method="dialog"><h2>Review request · ${esc(providerLabel)}</h2>
      <label>Remove sensitive text before sending<textarea rows="14" maxlength="40000" required></textarea></label>
      <button value="cancel" formnovalidate>Cancel</button> <button class="primary" value="allow">Approve and send</button></form>`
    document.body.append(dialog)
    const field=dialog.querySelector('textarea')
    field.value=prompt
    syntax.editor(field)
    await new Promise(resolve=>{dialog.onclose=resolve;dialog.showModal()})
    dialog.remove()
    if(dialog.returnValue!=='allow'||!root.isConnected)throw Error('Cancelled.')
    const response=await integration('chat',{provider,model,prompt:field.value,...(tabKey?{tabKey}:{})})
    return {provider:providerLabel,text:response.text}
  }
  get('#runFlow').onclick=async()=>{
    if(busy)return
    busy=true
    invalidate()
    persist()
    for(const el of all('button,select,input,textarea'))el.disabled=true
    try{
      await workflows.run(graph,c,{read,ask,start(n){
        if(!root.isConnected)throw Error('View changed.')
        selected=n
        status.textContent='Running '+name(n)+'…'
        highlight()
      },finish(r){results.push(r);highlight()}})
      const skipped=results.reduce((total,r)=>total+(r.info.unparsed||0),0)
      status.textContent='Completed · '+results.length+' steps. '+(skipped?skipped+' unparsed records across steps. ':'')+'Select a step to inspect its output.'
      complete=true
    }catch(err){status.textContent=(selected?name(selected)+' · ':'')+err.message}
    finally{
      busy=false
      for(const el of all('button,select,input,textarea'))el.disabled=false
      get('#notebook').disabled=!results.length
      if(!complete&&results.length)get('#notebook').textContent='Export partial .ipynb'
      inspect()
    }
  }
  get('#notebook').onclick=()=>{
    if(!busy&&results.length)download('opendefend.ipynb',JSON.stringify(workflows.notebook(graph,results,c.case_id),null,2))
  }
  load(graph)
}
