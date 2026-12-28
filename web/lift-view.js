'use strict'
// Only derived snapshots survive navigation. File handles belong to the file picker.
const liftView=(()=>{
  const snapshots=new WeakMap()
  const code=text=>'<code class="syntax">'+syntax.highlight(text,'asm')+'</code>'
  function reset(c){snapshots.delete(c)}
  function mount(root,c,map,{table,journal,download,file,entries}){
    if(!peLift.supported(map)||!map.regions.length)return
    const get=selector=>root.querySelector(selector)
    const snapshot=snapshots.get(c)
    const initial=snapshot?.report.start||map.entry||''
    root.innerHTML=`
      <h3>Static PE lift · ${esc(map.machine)}</h3>
      <p>Start at a known instruction boundary. Use a preferred VA from the file map or Ghidra. Check the image base first. The selected file is verified again locally.</p>
      <form class="line" id="liftForm">
        <label>Start VA<input id="liftVA" list="liftEntries" required maxlength="18" value="${esc(initial)}" placeholder="Hexadecimal VA"></label>
        <datalist id="liftEntries">${entries.slice(0,500).map(f=>'<option value="'+esc(f.entry)+'">'+esc(f.name)+'</option>').join('')}</datalist>
        <label>Instruction limit<input id="liftBudget" type="number" required min="1" max="${peLift.maxInstructions}" value="${snapshot?.report.budget??128}"></label>
        <button class="primary" id="liftRun">Lift &amp; compare</button>
      </form>
      <p id="liftStatus" role="status"></p><div id="liftResult"></div>`
    function draw({report:r,mode}){
      const preview=mode==='preview',baseline=mode==='baseline'
      const stats=baseline?r.before:r.after
      const gaps=r.gaps.filter(g=>baseline||g.active)
      const metrics=Object.keys(stats).map(k=>
        '<div><small>'+k+'</small><b>'+(baseline?'':r.before[k]+' → ')+stats[k]+'</b></div>').join('')
      get('#liftResult').innerHTML=`
        <h3>${preview?'Preview':baseline?'Baseline':'Accepted simplification'} · ${syntax.address(r.start)}</h3>
        <p>${esc(r.at)} · Up to ${r.budget} instructions · ${esc(r.limits)}</p>
        <div class="lab-stats">${metrics}</div>
        <p>${baseline?'Original control flow.':r.simplified+' simplified rows, '+r.resolved+' resolved branches. Excluded paths remain visible for comparison.'} Branch counts show remaining conditional sites. Stops exclude returns.</p>
        <div class="line">
        ${preview?'<button id="liftAccept" class="primary">Accept preview</button><button id="liftUndo">Roll back</button>':'<button id="liftPreview">Compare again</button>'}
        <button id="liftDownload">Export lift JSON</button>
        <button id="liftJournal">Draft journal entry</button></div>
        ${gaps.length?'<p class="gap">'+gaps.map(g=>syntax.address(g.va)+' · '+esc(g.reason)).join('<br>')+'</p>':''}
        ${table(['VA / file offset','Instruction','Intermediate form',...(baseline?[]:['Simplified']),'Next VA or stop'],r.rows.map(row=>{
          const live=baseline||row.active
          const edges=baseline?row.successors:row.remaining
          const next=!live?'—':row.stop?esc(row.stop):edges.length?edges.map(syntax.address).join('<br>'):'Return'
          const changed=row.ir!==row.after&&live&&!baseline
          return '<tr><td>'+syntax.address(row.va)+'<br>'+syntax.address(row.offset)+'</td><td>'+code(row.asm)+'</td><td>'+code(row.ir)+'</td>'+
            (baseline?'':'<td'+(changed?' class="lift-change"':'')+'>'+(live?code(row.after):'Excluded')+'</td>')+
            '<td>'+next+'</td></tr>'
        }))}`
      function select(mode){
        const next={report:r,mode}
        snapshots.set(c,next)
        draw(next)
      }
      if(preview){
        get('#liftAccept').onclick=()=>select('accepted')
        get('#liftUndo').onclick=()=>select('baseline')
      }else get('#liftPreview').onclick=()=>select('preview')
      get('#liftDownload').onclick=()=>download('lift-'+r.sha256.slice(0,12)+'-'+r.start+'.json',
        JSON.stringify({...r,selection:mode},null,2))
      get('#liftJournal').onclick=()=>journal({tool:'OpenDefend static PE lift',version:'1',
        action:'Review '+mode+' · '+r.at+' · instruction limit '+r.budget,
        location:r.machine+' · image base '+r.base+' · VA '+r.start+' · file offset '+r.rows[0].offset,
        observation:stats.instructions+' instructions, '+stats.branches+' conditional branches, '+stats.stops+' stops.'+
          (baseline?'':' Resolved '+r.resolved+' conditions. Excluded '+(r.before.instructions-r.after.instructions)+' instructions.')+
          (gaps.length?' First gap at '+gaps[0].va+' · '+gaps[0].reason+'.':''),
        limitations:r.limits})
    }
    if(snapshot)draw(snapshot)
    get('#liftForm').onsubmit=async e=>{
      e.preventDefault()
      const status=get('#liftStatus'),button=get('#liftRun')
      const va=get('#liftVA').value.trim(),budget=get('#liftBudget').valueAsNumber
      if(!file.files[0]){
        status.textContent='Select the same local copy in Static file map above, then lift again.'
        file.focus()
        return
      }
      button.disabled=true
      status.textContent='Verifying local file…'
      get('#liftResult').replaceChildren()
      reset(c)
      try{
        const report=await peLift.review(file.files[0],map.sha256,va,budget)
        if(!button.isConnected||map.sha256!==c.sha256)return
        const next={report,mode:'preview'}
        snapshots.set(c,next)
        draw(next)
        status.textContent='SHA-256 matches. Review the differences below. A new lift replaces this temporary snapshot.'
      }catch(error){status.textContent=error.message}
      finally{button.disabled=false}
    }
  }
  return {mount,reset}
})()
