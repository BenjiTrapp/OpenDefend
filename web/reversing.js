'use strict'
// Only derived evidence is retained for the active tab. Originals stay with the analyst.
const reversing=(()=>{
  const layouts=new WeakMap()
  function mount(root,c,{panel,table,download,journal,openLab}){
    const get=selector=>root.querySelector(selector)
    const reports=c.lab_reports.filter(r=>r.type==='ghidra')
    const hex=binaryMap.hex
    root.innerHTML=panel('Static file map',`
      <p>Inspect a local copy on an isolated workstation. Reads PE sections and ELF load segments without executing the file. The file picker keeps the selection until you leave this view. Only derived results stay in this tab.</p>
      <div class="line"><button id="reverseLab">Lab &amp; tools</button>
      ${c.sha256?'<input id="binaryFile" type="file" aria-label="Local copy up to 64 MiB"><button id="mapFile" class="primary">Verify &amp; map</button>':'<p>Link the sample SHA-256 in Lab &amp; tools first.</p>'}</div>
      <p id="mapStatus" role="status"></p><div id="mapView"></div><div id="liftView"></div>`)+
      (c.sha256?panel('Karyo · LLVM comparison',`
      <div id="karyoReport"><p>Review an offline JSON report from bin/opendefend-karyo.py. The declared sample hash must match this case. Keep the report separately.</p>
      <label>Open Karyo report<input type="file" accept=".json"></label><div role="status"></div></div>`):'')+
      panel('Ghidra · Function index',reports.length?`
      <label>Report<select id="functionReport">${reports.map((r,i)=>`<option value="${i}">${esc(r.source)} · ${esc(r.at)} · ${r.report_sha256.slice(0,12)}</option>`).join('')}</select></label>
      <p id="indexCoverage"></p><label>Filter by name, entry or incoming call site<input type="search" id="functionFilter" maxlength="160"></label>
      <div id="functionTable"></div>`:'<p>Attach a Ghidra report via Lab &amp; tools. Use the current <a download href="ghidra/OpenDefendReport.java">export script</a> for function addresses and call sites.</p>')
    get('#reverseLab').onclick=openLab
    if(c.sha256)karyoReport.mount(get('#karyoReport'),c,{table,journal})
    function draw(map){
      const target=get('#mapView')
      target.innerHTML=`
        <div class="lab-stats">${[['Format',map.format],['Machine',map.machine||'Unknown'],['Entropy · bits/byte',map.entropy],['Regions',map.regions.length]].map(([k,v])=>`<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`).join('')}</div>
        <p>${esc(map.at)} · ${map.size} bytes · Entry VA ${map.entry?syntax.address(map.entry):'None'} ${map.base?' · Preferred base '+syntax.address(map.base):''}</p>
        <p class="gap">${esc(map.warnings.join(' '))}</p>
        <p>Static metadata only. High entropy (≥ 7.5 bits/byte over at least 1 KiB) and writable executable regions are review cues. Compressed data and legitimate software can show these properties.</p>
        ${map.regions.length?table(['Region','File offset','Bytes','VA','Memory size','Flags','Entropy','Review','Journal'],map.regions.map((r,i)=>
          '<tr><td>'+esc(r.name)+'</td><td>'+syntax.address(hex(r.offset))+'</td><td>'+r.size+'</td><td>'+syntax.address(r.address)+'</td><td>'+r.memory+'</td><td>'+r.flags+
          '</td><td>'+(r.entropy===null?'—':'<meter min="0" max="8" value="'+r.entropy+'"></meter> '+r.entropy)+'</td><td>'+esc([...(r.entry?['Entry point']:[]),...r.notes].join(' · '))+
          '</td><td><button data-region="'+i+'">Review</button></td></tr>')):''}
        <div class="line"><button id="mapDownload">Export layout JSON</button></div>
        ${map.regions.length?`<h3>Address lookup</h3><form id="addressForm" class="line">
        <select id="addressMode" aria-label="Address type"><option value="va">Virtual address</option><option value="offset">File offset</option>${map.base?'<option value="rva">Relative virtual address</option>':''}</select>
        <input id="addressValue" aria-label="Hexadecimal address" placeholder="Hexadecimal" maxlength="18" required value="${map.entry||map.regions[0].address}">
        <button>Translate</button></form>
        <p>Uses declared addresses before runtime relocation. Check the image base in Ghidra. A null value means no counterpart in the declared range.</p>
        <div role="status" id="addressResult"></div>`:''}`
      liftView.mount(get('#liftView'),c,map,{table,journal,download,file:get('#binaryFile'),
        entries:reports.flatMap(r=>r.analysis.functionIndex||[])})
      get('#mapDownload').onclick=()=>download('layout-'+map.sha256.slice(0,12)+'.json',JSON.stringify(map,null,2))
      target.querySelectorAll('[data-region]').forEach(button=>button.onclick=()=>{
        const r=map.regions[button.dataset.region]
        journal({tool:'OpenDefend file map',version:'1',action:'Review static '+map.format+' region · inspected '+map.at,
          location:r.name+' · VA '+r.address+' · file offset '+hex(r.offset),
          observation:r.size+' file bytes · '+r.flags+' · entropy '+(r.entropy??'unavailable')+(r.entry?' · contains entry point':''),
          limitations:'Declared layout only. No runtime execution established.'})
      })
      const form=get('#addressForm')
      if(form){
        const lookup=()=>{
          const out=get('#addressResult')
          try{
            const matches=binaryMap.translate(map,get('#addressMode').value,get('#addressValue').value)
            out.innerHTML=matches.length?(matches.length>1?'<p class="gap">Overlapping ranges. Verify each candidate.</p>':'')+syntax.block(JSON.stringify(matches,null,2),'json'):'No matching declared region.'
          }catch(err){out.textContent=err.message}
        }
        form.onsubmit=e=>{e.preventDefault();lookup()}
        get('#addressMode').onchange=lookup
        get('#addressValue').oninput=()=>{get('#addressResult').textContent=''}
        lookup()
      }
    }
    if(layouts.has(c))draw(layouts.get(c))
    if(get('#mapFile'))get('#mapFile').onclick=async e=>{
      const button=e.target,file=get('#binaryFile'),status=get('#mapStatus')
      file.disabled=button.disabled=true
      status.textContent='Verifying local file…'
      layouts.delete(c)
      liftView.reset(c)
      get('#liftView').replaceChildren()
      get('#mapView').replaceChildren()
      try{
        const map=await binaryMap.read(file.files[0],c.sha256)
        if(!root.isConnected)return
        layouts.set(c,map)
        draw(map)
        status.textContent='SHA-256 matches the case.'
      }catch(err){status.textContent=err.message;file.value=''}
      finally{file.disabled=button.disabled=false}
    }
    if(!reports.length)return
    function functions(){
      const r=reports[get('#functionReport').selectedIndex],a=r.analysis
      const filter=get('#functionFilter').value.trim().toLowerCase()
      const list=a.functionIndex||[]
      const hits=list.filter(f=>[f.entry,f.name,...f.callSites].some(t=>t.toLowerCase().includes(filter)))
      get('#indexCoverage').textContent=a.functionIndex?
        hits.length+' matches · '+list.length+' indexed / '+(a.functions??'unknown')+' reported functions. '+(a.indexPartial?'Partial index. ':'')+
        'Incoming call sites are recorded references to the entry, not proof of execution. Empty results cannot exclude indirect calls.':
        'This report has no function index. Export again with the current Ghidra script.'
      const output=get('#functionTable')
      output.innerHTML=table(['Function','Entry','Body addresses','Incoming call sites','Journal'],hits.map((f,i)=>
        '<tr><td>'+syntax.symbol(f.name)+'</td><td>'+syntax.address(f.entry)+'</td><td>'+esc(f.bytes??'—')+'</td><td>'+(f.callSites.length?syntax.address(f.callSites.join(', ')):'None listed')+
        (f.partial?' · Partial':'')+'</td><td><button data-function="'+i+'">Review</button></td></tr>'))
      output.querySelectorAll('[data-function]').forEach(button=>button.onclick=()=>{
        const f=hits[button.dataset.function]
        journal({tool:'Ghidra',action:'Review function index · report SHA-256 '+r.report_sha256,
          location:f.name+' @ '+f.entry,observation:'Listed call sites: '+(f.callSites.join(', ')||'none'),
          limitations:'Static report only. '+(f.partial?'Partial references. ':'')+'Indirect calls may be missing.'})
      })
    }
    get('#functionReport').onchange=functions
    get('#functionFilter').oninput=functions
    functions()
  }
  return {mount}
})()
