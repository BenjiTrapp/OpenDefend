'use strict'
// Offline, read-only projections. Never evaluate strings from a report.
const lab = (() => {
  const digest = s=>typeof s==='string' && /^[a-f0-9]{64}$/i.test(s)
  const clean=(s,n=250)=>typeof s==='string'?s.slice(0,n).replace(/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/g,' '):''
  const number=n=>Number.isFinite(n)&&n>=0?n:null
  const simulated=s=>/^(?:::ffff:)?198\.(18|19)\./i.test(s)
  const time=t=>Number.isFinite(t)&&t>=0&&t<253402300800?new Date(t*1000).toISOString():null
  function network(report){
    const events=report.events??[]
    if(!Array.isArray(events)||events.length>100000) throw Error('Expected at most 100,000 TDC events.')
    const groups=new Map(), types=new Map(), signals=[], targets=new Set(), excluded=new Set()
    let ignored=0, attributed=0, synthetic=0, invalidTime=0
    function add(item){
      if(signals.length<120) signals.push(item)
      else ignored++
    }
    for(const [index,e] of events.entries()){
      if(!e||typeof e!=='object'||Array.isArray(e))throw Error('Invalid event at index '+index)
      const kind=clean(e.type,32)
      if(!kind)throw Error('Missing event type at index '+index)
      types.set(kind,(types.get(kind)||0)+1)
      if(e.in_tree===true) attributed++
      const dest=clean(e.dest,260).trim().toLowerCase().replace(/\.$/,'')
      const process=clean(e.process,260), pid=Number.isSafeInteger(e.pid)?e.pid:null
      const port=Number.isInteger(e.port)&&e.port>0&&e.port<=65535?e.port:null
      const scope=e.in_tree===true?'Sample tree':'Not attributed to sample'
      const source=clean(e.src,128)
      const endpoint=dest+(port?':'+port:'')
      if(e.synthetic===true||simulated(dest)){
        synthetic++
        if(dest)excluded.add(dest)
        continue
      }
      if(dest)targets.add(dest)
      const row={process,pid,scope,endpoint,source,first:time(e.ts),refs:[index]}
      if(['beacon','retry','fanout','download','upload'].includes(kind)){
        const measured=kind==='beacon'&&e.periodic!==false&&number(e.interval)>0
        add({...row,signal:'TDC · '+(kind==='beacon'&&!measured?'repeated contact':kind),
          interval:measured?e.interval:null,count:number(e.connections),last:time(e.last_ts)})
      }
      if(!['conn','http','tls','dns','udp'].includes(kind)||!dest)continue
      if(!row.first){invalidTime++;continue}
      const key=JSON.stringify([kind,process,pid,source,dest,port,scope,clean(e.proto)])
      if(!groups.has(key))groups.set(key,{kind,row,times:new Map()})
      const times=groups.get(key).times
      if(!times.has(e.ts))times.set(e.ts,index)
    }
    let candidates=0, sufficient=0
    const periodic=[]
    for(const {kind,row,times} of groups.values()){
      if(times.size<5)continue
      sufficient++
      const stamps=[...times.keys()].sort((a,b)=>a-b)
      const gaps=stamps.slice(1).map((t,i)=>t-stamps[i])
      const mean=(stamps.at(-1)-stamps[0])/gaps.length
      const cv=Math.sqrt(gaps.reduce((s,x)=>s+(x-mean)**2,0)/gaps.length)/mean
      if(mean<1||cv>0.20)continue
      candidates++
      periodic.push({...row,signal:'Periodic '+kind,count:stamps.length,interval:+mean.toFixed(3),
        cv:+cv.toFixed(3),first:time(stamps[0]),last:time(stamps.at(-1)),refs:stamps.slice(0,12).map(t=>times.get(t))})
    }
    const total=signals.length+ignored+periodic.length
    const visible=[...periodic,...signals].slice(0,120)
    return {run:clean(String(report.id??''),96),mode:clean(report.mode),timestamp:clean(report.timestamp),
      incomplete:report.incomplete===true||report.truncated===true||number(report.event_count)>events.length,
      events:events.length,reported:number(report.event_count),attributed,targets:targets.size,synthetic,
      excluded:[...excluded].slice(0,30),invalidTime,sufficient,candidates,
      types:[...types].slice(0,50),signals:visible,omitted:total-visible.length}
  }
  function analyze(type,report,sha){
    if(!['tdc','ghidra','rea','tdc-verdict'].includes(type)||!report||typeof report!=='object'||Array.isArray(report))
      throw Error('Expected a lab report object.')
    const hash=type==='tdc'?report.sample_sha256:report.sha256
    if(!digest(hash)||!digest(sha)||hash.toLowerCase()!==sha.toLowerCase())
      throw Error('Missing or conflicting sample SHA-256. No report was attached.')
    if(type==='tdc')return network(report)
    const result={}
    for(const key of ['observation','limitations','location']){
      result[key]=clean(report[key],4000).trim()
      if(!result[key]) throw Error('Missing static analysis field: '+key)
    }
    if(type==='ghidra'){
      result.format=clean(report.format)
      result.language=clean(report.language)
      result.functions=number(report.functions)
      if(Array.isArray(report.functionIndex)){
        result.functionIndex=report.functionIndex.slice(0,500).map(f=>({
          name:clean(f?.name,160),entry:clean(f?.entry,64),bytes:number(f?.bytes),
          callSites:Array.isArray(f?.callSites)?f.callSites.slice(0,8).map(s=>clean(s,64)).filter(Boolean):[],
          partial:f?.partial===true||f?.callSites?.length>8
        })).filter(f=>f.name&&f.entry)
        result.indexPartial=report.indexPartial===true||report.functionIndex.length>result.functionIndex.length
      }
      result.imports=Array.isArray(report.imports)?report.imports.slice(0,500).map(s=>clean(s,160)).filter(Boolean):[]
      result.networkImports=result.imports.filter(s=>/(?:^|::|!|_)(?:internet|winhttp|http(send|open)|wsa|connect|socket|recv|send|dnsquery|getaddrinfo|curl_)/i.test(s))
    }
    return result
  }
  async function fingerprint(file){
    const head=new Uint8Array(await file.slice(0,4096).arrayBuffer())
    const magic=[...head.slice(0,8)].map(b=>b.toString(16).padStart(2,'0')).join('')
    const signatures=[['7f454c46','ELF'],['25504446','PDF'],['504b0304','ZIP container'],['1f8b','Gzip'],
      ['4d5a','MZ header'],['d0cf11e0','OLE container'],['cffaedfe','Mach-O'],['2321','Script header']]
    let format=signatures.find(([prefix])=>magic.startsWith(prefix))?.[1]||'Unrecognized header'
    if(format==='MZ header'&&head.length>=64){
      const offset=new DataView(head.buffer).getUint32(60,true)
      if(offset>=64&&offset+4<=file.size){
        const sig=new Uint8Array(await file.slice(offset,offset+4).arrayBuffer())
        if(sig[0]===80&&sig[1]===69&&!sig[2]&&!sig[3])format='Portable executable'
      }
    }
    return {format,magic,size:file.size}
  }
  return {analyze,fingerprint}
})()
if(typeof module!=='undefined')module.exports=lab
