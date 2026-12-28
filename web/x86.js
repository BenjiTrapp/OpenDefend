'use strict'
// Deliberately small decoder. Every read is checked against the declared PE mapping.
// Unknown encodings terminate a path. Never scan forward for a plausible next opcode.
const x86=(()=>{
  const hex=n=>'0x'+n.toString(16).toUpperCase()
  const names=['ax','cx','dx','bx','sp','bp','si','di']
  const conditions='jo jno jb jae je jne jbe ja js jns jp jnp jl jge jle jg'.split(' ')
  const arithmetic=['add','or',null,null,'and','sub','xor','cmp']
  function register(id,width){
    const text=id<8?(width===64?'r':'e')+names[id]:'r'+id+(width===64?'':'d')
    return {id,width,text}
  }
  function supported(map){
    return (map.machine==='x86'&&map.format==='PE32')||(map.machine==='x86-64'&&map.format==='PE32+')
  }
  function decoder(buffer,map){
    if(!supported(map))throw Error('Choose an x86 PE32 or x64 PE32+ image.')
    const bits=map.machine==='x86'?32:64, bytes=new Uint8Array(buffer)
    const ranges=map.regions.map(r=>({...r,start:BigInt(r.address),end:BigInt(r.address)+BigInt(r.memory)}))
    function locate(va){
      if(va<0n||va>=1n<<BigInt(bits))throw Error('Outside machine address space')
      const matches=ranges.filter(r=>va>=r.start&&va<r.end)
      if(matches.length>1)throw Error('Overlapping virtual address ranges')
      const r=matches[0]
      if(!r||!r.flags.includes('X'))throw Error('Outside executable regions')
      const delta=va-r.start
      if(delta>=BigInt(r.size))throw Error('No file bytes for this address')
      const offset=r.offset+Number(delta)
      if(offset>=bytes.length)throw Error('Truncated file')
      return {r,offset}
    }
    function decode(va){
      const {r,offset}=locate(va)
      let pc=va
      function byte(){
        const here=locate(pc)
        if(here.r!==r)throw Error('Instruction crosses a region boundary')
        pc++
        return bytes[here.offset]
      }
      function integer(size){
        let n=0n
        for(let i=0;i<size;i++)n|=BigInt(byte())<<BigInt(8*i)
        return BigInt.asIntN(8*size,n)
      }
      let opcode=byte(),rex=0
      if(bits===64&&opcode>=0x40&&opcode<=0x4f){rex=opcode;opcode=byte()}
      const width=rex&8?64:32, ext=rex&1?8:0
      const reg=id=>register(id,width)
      function immediate(size){
        const value=BigInt.asUintN(width,integer(size))
        return {value,width,text:hex(value)}
      }
      function modRM(size=width){
        const m=byte(),mode=m>>6,group=(m>>3)&7,low=m&7
        const src=register(group+(rex&4?8:0),size)
        if(mode===3)return {group,src,rm:register(low+ext,size)}
        const terms=[]
        let disp=0n
        if(low===4){
          const sib=byte(),base=sib&7,index=((sib>>3)&7)+(rex&2?8:0)
          if(mode===0&&base===5)disp=integer(4)
          else terms.push(register(base+ext,bits).text)
          if(index!==4)terms.push(register(index,bits).text+'*'+(1<<(sib>>6)))
        }else if(mode===0&&low===5){
          if(bits===64)terms.push('rip')
          disp=integer(4)
        }else terms.push(register(low+ext,bits).text)
        if(mode===1||mode===2)disp=integer(mode===1?1:4)
        let addr=terms.join(' + ')
        if(!addr)addr=hex(BigInt.asUintN(bits,disp))
        else if(disp)addr+=(disp<0n?' - ':' + ')+hex(disp<0n?-disp:disp)
        return {group,src,rm:{memory:true,width:size,text:'['+addr+']'}}
      }
      function emit(op,args=[],flow='next',target=null){
        if(!op)throw Error('Unsupported opcode group')
        return {va,offset,next:pc,op,args,flow,target,
          asm:op+(args.length?' '+args.map(a=>a.text).join(', '):'')}
      }
      function relative(op,size,flow){
        const d=integer(size),target=BigInt.asUintN(bits,pc+d)
        return emit(op,[{text:hex(target)}],flow,target)
      }
      if(opcode===0xf3&&byte()===0x0f&&byte()===0x1e&&byte()===(bits===64?0xfa:0xfb)){
        if(rex)throw Error('Unsupported prefix')
        return emit(bits===64?'endbr64':'endbr32')
      }
      if(opcode===0x90&&!(rex&1))return emit('nop')
      if(opcode===0xc3)return emit('ret',[],'return')
      if(opcode===0xc2)return emit('ret',[{text:hex(BigInt.asUintN(16,integer(2)))}],'return')
      if(opcode===0xe8)return relative('call',4,'call')
      if(opcode===0xeb||opcode===0xe9)return relative('jmp',opcode===0xeb?1:4,'jump')
      if(opcode>=0x70&&opcode<=0x7f)return relative(conditions[opcode&15],1,'branch')
      if(opcode===0x0f){
        const second=byte()
        if(second>=0x80&&second<=0x8f)return relative(conditions[second&15],4,'branch')
        if(second===0x1f&&modRM().group===0)return emit('nop')
        if(second===0xaf){
          const {src,rm}=modRM()
          return emit('imul',[src,rm])
        }
        throw Error('Unsupported two-byte opcode')
      }
      if(opcode>=0x50&&opcode<=0x5f)return emit(opcode<0x58?'push':'pop',[register((opcode&7)+ext,bits)])
      if(opcode>=0xb8&&opcode<=0xbf)return emit('mov',[reg((opcode&7)+ext),immediate(width/8)])
      if(opcode===0xff){
        const {group,rm}=modRM(bits)
        if(group===2||group===4)return emit(group===2?'call':'jmp',[rm],'indirect')
        throw Error('Unsupported FF group')
      }
      if(opcode===0x81||opcode===0x83||opcode===0xc7){
        const {group,rm}=modRM()
        const op=opcode===0xc7?(group===0?'mov':null):arithmetic[group]
        return emit(op,[rm,immediate(opcode===0x83?1:4)])
      }
      if(opcode===0x89||opcode===0x8b||opcode===0x8d||opcode===0x85){
        const {src,rm}=modRM()
        if(opcode===0x8d&&!rm.memory)throw Error('Invalid LEA')
        return emit(opcode===0x85?'test':opcode===0x8d?'lea':'mov',
          opcode===0x89||opcode===0x85?[rm,src]:[src,rm])
      }
      if(opcode===0x69||opcode===0x6b){
        const {src,rm}=modRM()
        return emit('imul',[src,rm,immediate(opcode===0x69?4:1)])
      }
      if(opcode===0xa9)return emit('test',[reg(0),immediate(4)])
      if(opcode<0x40){
        const op=arithmetic[opcode>>3],form=opcode&7
        if(form===5)return emit(op,[reg(0),immediate(4)])
        if(form===1||form===3){
          const {src,rm}=modRM()
          return emit(op,form===1?[rm,src]:[src,rm])
        }
      }
      throw Error('Unsupported opcode '+hex(opcode))
    }
    return {bits,decode}
  }
  return {decoder,supported,hex}
})()
if(typeof module!=='undefined')module.exports=x86
