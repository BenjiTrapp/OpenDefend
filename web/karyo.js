'use strict'
// Review the offline export as untrusted text. No executable IR importer.
const karyoReport=(()=>{
  const fields={insn_count:'Instructions',block_count:'Blocks',load_count:'Loads',
    store_count:'Stores',indirect_br_count:'Indirect branches'}
  const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)
  const address=v=>typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v)
  function check(ok){if(!ok)throw Error('Invalid OpenDefend Karyo report.')}
  async function read(file,expected){
    if(!file||!file.size||file.size>1024*1024)throw Error('Select a Karyo JSON export up to 1 MiB.')
    const bytes=await file.arrayBuffer()
    const r=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
    check(r?.schema==='opendefend.karyo.v1'&&digest(r.sha256))
    if(r.sha256!==expected)throw Error('Report SHA-256 differs from this case.')
    check(['x86','x86_64'].includes(r.arch)&&address(r.base)&&address(r.start)&&BigInt(r.start)>=BigInt(r.base))
    check(r.arch!=='x86'||BigInt(r.start)<2n**32n)
    check(typeof r.build==='string'&&/^[A-Za-z0-9._+-]{1,64}$/.test(r.build))
    check(typeof r.at==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00$/.test(r.at)&&Number.isFinite(Date.parse(r.at)))
    for(const s of [r.before,r.after]){
      check(digest(s?.ir_sha256)&&typeof s.partial==='boolean'&&typeof s.text==='string'&&s.text.length<=48000)
      for(const field of Object.keys(fields)){
        const n=s.metrics?.[field]
        check(Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff)
      }
      if(!s.partial&&await hash(new TextEncoder().encode(s.text))!==s.ir_sha256)throw Error('LLVM text digest mismatch.')
    }
    return {...r,report_sha256:await hash(bytes)}
  }
  async function hash(bytes){
    const value=await globalThis.crypto.subtle.digest('SHA-256',bytes)
    return Array.from(new Uint8Array(value),b=>b.toString(16).padStart(2,'0')).join('')
  }
  function mount(root,c,{table,journal}){
    const file=root.querySelector('input'),out=root.querySelector('[role=status]')
    file.onchange=async()=>{
      file.disabled=true
      out.textContent='Checking report…'
      try{
        const r=await read(file.files[0],c.sha256)
        const rows=Object.entries(fields).map(([field,label])=>{
          const a=r.before.metrics[field],b=r.after.metrics[field]
          return '<tr><td>'+label+'</td><td>'+a+'</td><td>'+b+'</td><td>'+(b-a)+'</td></tr>'
        })
        const limits='Untrusted offline export. LLVM structure checked by exporter only. No semantic equivalence or runtime behavior established.'
        out.innerHTML=`
          <h3>Karyo ${esc(r.build)} · ${esc(r.arch)} · ${syntax.address(r.start)}</h3>
          <p>Source time ${esc(r.at)} · Image base ${syntax.address(r.base)}</p>
          <p>Report SHA-256 ${syntax.address(r.report_sha256)}</p>
          <p>${limits}</p>
          ${table(['LLVM IR','Before','After','Change'],rows)}
          ${['before','after'].map(key=>{
            const s=r[key]
            return '<details><summary>LLVM · '+key+(s.partial?' · excerpt only':'')+'</summary><p>Full IR SHA-256 '+
              syntax.address(s.ir_sha256)+(s.partial?' · unverified':' · matches text')+'</p>'+syntax.block(s.text,'llvm')+'</details>'
          }).join('')}
          <button>Draft journal entry</button>`
        out.querySelector('button').onclick=()=>journal({tool:'Karyo',version:r.build,
          action:'Review static LLVM report · '+r.at+' · DEOBF_STANDARD_PIPELINE',
          location:r.arch+' · base '+r.base+' · VA '+r.start+' · report SHA-256 '+r.report_sha256,
          observation:Object.entries(fields).map(([k,label])=>label+' '+r.before.metrics[k]+' → '+r.after.metrics[k]).join(', ')+
            (r.before.partial||r.after.partial?'. Partial IR text.':'. Full IR text.'),
          limitations:limits})
      }catch(error){out.textContent=error instanceof SyntaxError?'Invalid JSON.':error.message}
      finally{file.disabled=false;file.value=''}
    }
  }
  return {mount,read}
})()
if(typeof module!=='undefined')module.exports=karyoReport
