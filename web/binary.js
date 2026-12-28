'use strict'
// Read metadata only. Never map executable code, follow external references or load libraries.
const binaryMap=(()=>{
  const hex=v=>'0x'+v.toString(16).toUpperCase()
  function entropy(bytes){
    if(!bytes.length)return null
    const hits=new Uint32Array(256)
    for(let i=0;i<bytes.length;i++)hits[bytes[i]]++
    let h=0
    for(const count of hits)if(count){
      const p=count/bytes.length
      h-=p*Math.log2(p)
    }
    return Number(h.toFixed(3))
  }
  function inspect(buffer){
    const data=new DataView(buffer),bytes=new Uint8Array(buffer)
    if(!bytes.length||bytes.length>64*1024*1024)throw Error('Choose a non-empty copy up to 64 MiB.')
    const result={size:bytes.length,format:'Unrecognized',entropy:entropy(bytes),regions:[],warnings:[]}
    let little=true,budget=2*bytes.length
    const u16=i=>data.getUint16(i,little),u32=i=>data.getUint32(i,little)
    const word=(i,wide)=>wide?data.getBigUint64(i,little):BigInt(u32(i))
    function bounds(offset,length){
      if(offset<0||length<0||offset>bytes.length-length)throw Error('Truncated or inconsistent file layout.')
    }
    function region(name,offset,size,address,memory,flags){
      if(size)bounds(offset,size)
      if(address+memory>1n<<64n)throw Error('Address range overflow.')
      budget-=size
      const h=budget>=0?entropy(bytes.subarray(offset,offset+size)):null
      const notes=[]
      if(flags.includes('W')&&flags.includes('X'))notes.push('Writable + executable')
      if(size>=1024&&h>=7.5)notes.push('High byte entropy')
      if(size&&h===null)notes.push('Entropy skipped · scan budget')
      result.regions.push({name,offset,size,address:hex(address),memory:hex(memory),flags,entropy:h,notes})
    }
    function pe(){
      bounds(0,64)
      const header=u32(60)
      bounds(header,24)
      if(header<64||u32(header)!==0x4550)throw Error('Missing PE signature.')
      const count=u16(header+6),length=u16(header+20),opt=header+24,table=opt+length
      if(!count||count>96||length<64)throw Error('Unsupported PE section count or optional header.')
      bounds(opt,length+40*count)
      const magic=u16(opt),wide=magic===0x20b
      if(!wide&&magic!==0x10b)throw Error('Unknown PE optional header.')
      const base=word(opt+(wide?24:28),wide),entry=u32(opt+16)
      result.format=wide?'PE32+':'PE32'
      result.machine=({332:'x86',34404:'x86-64',43620:'ARM64',452:'ARM'})[u16(header+4)]||hex(u16(header+4))
      result.base=hex(base)
      result.entry=entry?hex(base+BigInt(entry)):null
      const headers=u32(opt+60)
      if(headers>=table+40*count&&headers<=bytes.length)region('Headers',0,headers,base,BigInt(headers),'R--')
      else result.warnings.push('Unverified PE header range.')
      for(let j=0;j<count;j++){
        const i=table+j*40,flags=u32(i+36),size=u32(i+16)
        const label=String.fromCharCode(...bytes.slice(i,i+8)).split('\0')[0].replace(/[^ -~]/g,'?')
        region(label||'Section '+j,u32(i+20),size,base+BigInt(u32(i+12)),BigInt(u32(i+8)||size),
          (flags&0x40000000?'R':'-')+(flags&0x80000000?'W':'-')+(flags&0x20000000?'X':'-'))
      }
    }
    function elf(){
      bounds(0,16)
      if(![1,2].includes(bytes[4])||![1,2].includes(bytes[5]))throw Error('Unknown ELF class or byte order.')
      const wide=bytes[4]===2
      little=bytes[5]===1
      bounds(0,wide?64:52)
      const table=Number(word(wide?32:28,wide)),length=u16(wide?54:42),count=u16(wide?56:44)
      if(count>256||(count&&length<(wide?56:32)))throw Error('Unsupported ELF program header table.')
      bounds(table,count*length)
      result.format=(wide?'ELF64':'ELF32')+(little?' LE':' BE')
      result.machine=({3:'x86',40:'ARM',62:'x86-64',183:'ARM64',243:'RISC-V'})[u16(18)]||hex(u16(18))
      const entry=word(24,wide)
      result.entry=entry?hex(entry):null
      for(let j=0;j<count;j++){
        const i=table+j*length
        if(u32(i)!==1)continue
        const flags=u32(i+(wide?4:24)),offset=word(i+(wide?8:4),wide)
        const size=word(i+(wide?32:16),wide),memory=word(i+(wide?40:20),wide)
        if(size>memory||offset>BigInt(bytes.length))throw Error('Invalid ELF load range.')
        region('LOAD '+j,Number(offset),Number(size),word(i+(wide?16:8),wide),memory,
          (flags&4?'R':'-')+(flags&2?'W':'-')+(flags&1?'X':'-'))
      }
      if(!result.regions.length)result.warnings.push('No loadable ELF segments.')
    }
    try{
      if(bytes[0]===77&&bytes[1]===90)pe()
      else if(bytes.length>=4&&u32(0)===0x464c457f)elf()
      else result.warnings.push('Address mapping supports PE and ELF only.')
    }catch(error){
      result.regions=[]
      result.warnings.push(error.message)
    }
    for(const r of result.regions){
      r.entry=!!result.entry&&BigInt(result.entry)>=BigInt(r.address)&&BigInt(result.entry)<BigInt(r.address)+BigInt(r.memory)
    }
    if(result.entry&&!result.regions.some(r=>r.entry))result.warnings.push('Entry point outside mapped regions.')
    return result
  }
  function translate(report,mode,text){
    if(!/^(?:0x)?[a-f0-9]{1,16}$/i.test(text.trim()))throw Error('Enter up to 16 hexadecimal digits.')
    const input=BigInt('0x'+text.trim().replace(/^0x/i,''))
    const address=mode==='rva'?BigInt(report.base)+input:input
    const matches=[]
    for(const r of report.regions){
      const start=BigInt(r.address),size=BigInt(r.size),memory=BigInt(r.memory)
      const delta=address-(mode==='offset'?BigInt(r.offset):start)
      if(delta<0n||delta>=(mode==='offset'?size:memory))continue
      matches.push({region:r.name,offset:delta<size?hex(BigInt(r.offset)+delta):null,
        va:delta<memory?hex(start+delta):null,
        ...(report.base?{rva:delta<memory?hex(start+delta-BigInt(report.base)):null}:{})})
    }
    return matches
  }
  async function verified(file,expected){
    if(!file||!file.size||file.size>64*1024*1024)throw Error('Select a non-empty file up to 64 MiB.')
    const buffer=await file.arrayBuffer()
    const hash=await globalThis.crypto.subtle.digest('SHA-256',buffer)
    const sha256=Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,'0')).join('')
    if(expected&&expected!==sha256)throw Error('File hash differs from the case SHA-256.')
    return {buffer,map:{sha256,at:new Date().toISOString(),...inspect(buffer)}}
  }
  async function read(file,expected){
    return (await verified(file,expected)).map
  }
  return {inspect,translate,verified,read,hex,entropy}
})()
if(typeof module!=='undefined')module.exports=binaryMap
