'use strict'
// Bounded static data flow. Values are constants or unknown. Incoming edges
// can only remove facts at a join, so even cyclic graphs reach a fixed point.
const peLift=(()=>{
  const node=typeof module!=='undefined'
  const cpu=node?require('./x86'):x86
  const files=node?require('./binary'):binaryMap
  const {hex}=cpu
  const maxInstructions=256
  const limits='Static slice only. Assumes fixed code and normal fallthrough. Memory reads are unknown. Calls and unsupported instructions stop a path. No execution or equivalence proof.'
  const operators={add:'+',sub:'-',imul:'*',xor:'^',or:'|',and:'&',test:'&',cmp:'-'}
  function calculate(op,a,b,same,width){
    const mask=n=>BigInt.asUintN(width,n)
    if(same&&['xor','sub','cmp'].includes(op))return 0n
    if(['imul','and','test'].includes(op)&&(a===0n||b===0n))return 0n
    if(op==='or'&&(a===mask(-1n)||b===mask(-1n)))return mask(-1n)
    if(a===undefined||b===undefined)return undefined
    switch(op){
      case 'add':return mask(a+b)
      case 'sub':case 'cmp':return mask(a-b)
      case 'imul':return mask(a*b)
      case 'xor':return a^b
      case 'or':return a|b
      case 'and':case 'test':return a&b
    }
  }

  // Register numbers share a slot across widths. A 32-bit write clears the
  // upper half of a 64-bit register. Only the zero flag is modeled.
  function transfer(ins,input){
    const state=new Map(input)
    const {op,args,flow,target,next}=ins
    const [dst,src,third]=args
    const value=a=>a.id===undefined?a.value:
      input.has(a.id)?BigInt.asUintN(a.width,input.get(a.id)):undefined
    const read=a=>a.memory?'load'+a.width+'('+a.text+')':a.text
    const assign=(key,v)=>v===undefined?state.delete(key):state.set(key,v)
    let ir=ins.asm,folded=null,taken=null
    if(flow==='branch'){
      const zero=input.get('zf')
      const eq=op==='je'||op==='jne'
      const condition=eq?(op==='je'?'zf':'!zf'):'unknown('+op+')'
      ir='if '+condition+' goto '+hex(target)+' else '+hex(next)
      if(eq&&zero!==undefined){
        taken=op==='je'?zero:!zero
        folded='goto '+hex(taken?target:next)+' (zf = '+Number(zero)+')'
      }
    }else if(op==='push'||op==='pop'){
      state.delete(4)
      if(op==='pop')state.delete(dst.id)
      ir=op+' '+dst.text+' (stack unknown)'
    }else if(flow==='next'&&dst){
      const {width}=dst
      const arithmetic=Object.hasOwn(operators,op)
      const flagsOnly=op==='test'||op==='cmp'
      let result,expr
      if(arithmetic){
        const a=third?src:dst,b=third||src
        result=calculate(op,value(a),value(b),a.id!==undefined&&a.id===b.id,width)
        expr='i'+width+'('+read(a)+' '+operators[op]+' '+read(b)+')'
        assign('zf',op==='imul'||result===undefined?undefined:result===0n)
      }else if(op==='lea')expr='address('+src.text+')'
      else{
        expr=read(src)
        result=value(src)
      }
      const lhs=dst.memory?'store'+width+'('+dst.text+')':dst.text
      function render(rhs,constant=false){
        if(flagsOnly)return 'zf := ('+rhs+' == 0)'
        const flag=!arithmetic?'':op==='imul'?', zf := unknown':', zf := (result == 0)'
        const suffix=constant&&arithmetic&&op!=='imul'?', zf := '+Number(result===0n):flag
        return lhs+' := '+rhs+suffix
      }
      ir=render(expr)
      if(result!==undefined&&(arithmetic||src.id!==undefined)){
        folded=flagsOnly?'zf := '+Number(result===0n):render(hex(result),true)
      }
      if(!flagsOnly&&!dst.memory)assign(dst.id,result)
    }
    const edges=flow==='branch'?[target,next]:flow==='jump'?[target]:flow==='next'?[next]:[]
    const live=taken===null?edges:[taken?target:next]
    return {state,ir,folded,taken,edges,live}
  }

  function discover(decode,start,budget){
    const code=new Map(),stops=new Map(),pending=new Set([start])
    for(const va of pending){
      if(code.size>=budget){stops.set(va,'Instruction budget reached');continue}
      let ins
      try{ins=decode(va)}catch(error){stops.set(va,error.message);continue}
      code.set(va,ins)
      if(['next','branch'].includes(ins.flow))pending.add(ins.next)
      if(['branch','jump'].includes(ins.flow))pending.add(ins.target)
    }
    return {code,stops}
  }
  function propagate(code,start){
    const inputs=new Map(),queue=new Set()
    function merge(va,incoming){
      const known=inputs.get(va)
      if(!known){
        inputs.set(va,new Map(incoming))
        queue.add(va)
      }else{
        for(const [key,v] of known)if(incoming.get(key)!==v){
          known.delete(key)
          queue.add(va)
        }
      }
    }
    merge(start,new Map())
    for(const va of queue){
      queue.delete(va)
      const ins=code.get(va)
      if(!ins)continue
      const step=transfer(ins,inputs.get(va))
      for(const to of step.live)merge(to,step.state)
    }
    return inputs
  }
  function analyze(buffer,map,address,budget=maxInstructions){
    if(!Number.isInteger(budget)||budget<1||budget>maxInstructions)throw Error('Choose a budget from 1 to 256.')
    if(typeof address!=='string'||!/^(?:0x)?[0-9a-f]{1,16}$/i.test(address))throw Error('Enter a preferred hexadecimal VA.')
    const start=BigInt('0x'+address.replace(/^0x/i,''))
    const {bits,decode}=cpu.decoder(buffer,map)
    if(start>=1n<<BigInt(bits))throw Error('Address exceeds the machine width.')
    const {code,stops}=discover(decode,start,budget)
    if(!code.size)throw Error(hex(start)+' · '+stops.get(start))
    const inputs=propagate(code,start)
    const rows=[]
    for(const [va,ins] of code){
      const active=inputs.has(va),step=transfer(ins,inputs.get(va)||new Map())
      const stop=ins.flow==='call'?'Call boundary':ins.flow==='indirect'?'Indirect transfer':null
      rows.push({va:hex(va),offset:hex(ins.offset),size:Number(ins.next-va),asm:ins.asm,
        ir:step.ir,flow:ins.flow,target:ins.target===null?null:hex(ins.target),
        successors:step.edges.map(hex),active,after:active?(step.folded||step.ir):null,
        remaining:active?step.live.map(hex):[],taken:active?step.taken:null,stop})
    }
    const gaps=Array.from(stops,([va,reason])=>({va:hex(va),reason,active:inputs.has(va)}))
    function metrics(list,edges,missing){
      return {instructions:list.length,edges:list.reduce((n,r)=>n+r[edges].length,0),
        branches:list.filter(r=>r.flow==='branch'&&r[edges].length===2).length,
        stops:missing.length+list.filter(r=>r.stop).length}
    }
    const active=rows.filter(r=>r.active)
    const before=metrics(rows,'successors',gaps)
    const after=metrics(active,'remaining',gaps.filter(g=>g.active))
    const resolved=active.filter(r=>r.taken!==null).length
    return {schema:'opendefend.static-lift.v1',sha256:map.sha256,at:new Date().toISOString(),
      machine:map.machine,base:map.base,start:hex(start),budget,limits,before,after,resolved,
      simplified:active.filter(r=>r.ir!==r.after).length,rows,gaps}
  }
  async function review(file,sha256,address,budget){
    if(!/^[a-f0-9]{64}$/.test(sha256))throw Error('A case SHA-256 is required.')
    const {buffer,map}=await files.verified(file,sha256)
    return analyze(buffer,map,address??map.entry,budget)
  }
  return {review,supported:cpu.supported,maxInstructions}
})()
if(typeof module!=='undefined')module.exports=peLift
