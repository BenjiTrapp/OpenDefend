'use strict'
// Projected exports only, matching the workspace hunt templates.
const telemetry=(()=>{
  const columns={
    splunk:['epoch','host','sha256','kind','process_start'],
    mde:['Timestamp','DeviceName','SHA256','ActionType','ProcessCreated'],
    sentinel:['TimeGenerated','DeviceName','SHA256','ActionType','ProcessCreated'],
    crowdstrike:['@timestamp','ComputerName','SHA256HashData','#event_simpleName','ProcessRollup2'],
    elastic:['@timestamp','host.name','process.hash.sha256','event.type','start']
  }
  function* csv(text){
    let field='',row=[],quoted=false,closed=false,line=1
    for(let i=0;i<=text.length;i++){
      const ch=text[i]
      if(quoted){
        if(ch===undefined)throw Error('Unclosed quote at line '+line)
        if(ch==='"'){
          if(text[i+1]==='"'){field+='"';i++}
          else {quoted=false;closed=true}
        }else{
          if(ch==='\n'||(ch==='\r'&&text[i+1]!=='\n'))line++
          field+=ch
        }
      }else if(ch===','||ch==='\n'||ch==='\r'||ch===undefined){
        if(ch==='\r'&&text[i+1]==='\n')i++
        if(ch!==','&&!row.length&&!field&&!closed){line++;continue}
        row.push(field)
        field=''
        closed=false
        if(ch!==','){
          yield {row,line}
          row=[]
          line++
        }
      }else if(closed)throw Error('Unexpected text after quote at line '+line)
      else if(ch==='"'&&!field)quoted=true
      else field+=ch
    }
  }
  function parse(text,source,sha){
    if(!Object.hasOwn(columns,source)||!/^[a-f0-9]{64}$/i.test(sha))throw Error('Choose a source and link a sample first.')
    let [clock,host,hash,action,marker]=columns[source]
    let headers, missing_hash=0,rows=0
    const events=[]
    for(const {row,line} of csv(text.replace(/^\uFEFF/,''))){
      if(!headers){
        headers=row
        if(source==='crowdstrike'&&!row.includes(action))action='event_simpleName'
        const required=[clock,host,hash,action]
        if(source==='elastic')required.push('event.category')
        if(!required.every(k=>headers.includes(k))||new Set(row).size!==row.length||(source==='splunk'&&row.length!==4))
          throw Error('Expected unique columns: '+required.join(', '))
        continue
      }
      const invalid=reason=>{throw Error(reason+' at CSV line '+line)}
      if(row.length!==headers.length)invalid('Incomplete row')
      const get=k=>row[headers.indexOf(k)].trim()
      rows++
      if(!get(hash)&&source!=='splunk'){missing_hash++;continue}
      if(!/^[a-f0-9]{64}$/i.test(get(hash)))invalid('Invalid hash')
      if(get(hash).toLowerCase()!==sha.toLowerCase())continue
      const t=get(clock)
      let ms
      if(source==='splunk'&&/^-?\d+(\.\d+)?$/.test(t))ms=Number(t)*1000
      else if(source!=='splunk'&&/^\d{13}$/.test(t))ms=Number(t)
      else if(source!=='splunk'&&/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(t)){
        if(new Date(t.slice(0,10)+'T00:00:00Z').toJSON()?.slice(0,10)!==t.slice(0,10))invalid('Invalid calendar date')
        ms=Date.parse(t)
      }
      if(!Number.isFinite(ms)||!new Date(ms).toJSON())invalid('Invalid timestamp or missing offset')
      if(!get(host)||!get(action))invalid('Missing host or action')
      const start=get(action)===marker&&(source!=='elastic'||get('event.category')==='process')
      events.push({host:get(host),action:get(action),source,line,utc:new Date(ms).toISOString(),
        kind:start?'process_start':'observation',original_time:t})
    }
    if(!headers)throw Error('CSV header missing.')
    return {events,rows,missing_hash}
  }
  function append(previous,source,part,checksum,sha){
    if(!Object.hasOwn(columns,source)||!/^([a-f0-9]{64})$/.test(checksum))throw Error('Invalid source or checksum.')
    const sources={...previous?.sources}
    if(Object.hasOwn(sources,source)||previous?.events.some(e=>(e.source||'splunk')===source)
      ||(source==='splunk'&&previous?.csv_sha256))throw Error('This source is already in the case. The original is preserved.')
    if(Object.values(sources).some(s=>s?.csv_sha256===checksum))throw Error('Duplicate export.')
    const events=[...(previous?.events||[]),...part.events].sort((a,b)=>Date.parse(a.utc)-Date.parse(b.utc))
    sources[source]={csv_sha256:checksum,rows:part.rows,hits:part.events.length,missing_hash:part.missing_hash}
    const by_host=Object.create(null)
    for(const e of events){
      const h=by_host[e.host]??={first:e.utc,process_lines:[]}
      h.last=e.utc
      if(e.kind==='process_start')h.process_lines.push((e.source||'CSV')+':'+e.line)
    }
    return {...previous,sha256:sha,sources,events,by_host,hosts:Object.keys(by_host).sort(),
      rows:(previous?.rows??previous?.events.length??0)+part.rows,...(source==='splunk'?{csv_sha256:checksum}:{})}
  }
  return {parse,append,columns}
})()
if(typeof module!=='undefined')module.exports=telemetry
