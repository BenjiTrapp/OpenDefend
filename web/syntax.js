'use strict'
// Only fixed token classes enter markup. Evidence and fence labels are never HTML.
const syntax=(()=>{
  const escape=value=>String(value).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))
  const span=(role,text)=>'<span class="syn-'+role+'">'+escape(text)+'</span>'
  const words=text=>new Set(text.split(' '))
  const keywords=words('where project extend summarize by let union join on kind distinct order sort desc asc take limit top render count '+
    'parse evaluate search in and or not has contains matches regex startswith endswith as between true false null '+
    'eval rex table stats fields rename dedup timechart lookup inputlookup bin transaction eventstats streamstats head tail chart '+
    'select from group having case when then else end like inner outer left right is with '+
    'def class import export return const var if elif for while of try catch except finally function async await yield new pass break continue '+
    'void bool char int float double long short unsigned signed static extern struct typedef enum sizeof switch default do public private '+
    'fn mut impl use pub match func package defer range rule meta strings condition any all them nocase wide ascii '+
    'python python3 py opendefend opendefend-start codex claude opencode curl git npm')
  const instructions=words('mov movzx movsx movsxd lea push pop add sub inc dec imul mul div idiv and or xor not neg shl shr sar rol ror '+
    'cmp test call ret endbr32 endbr64 jmp jo jno js jns jp jnp je jne jz jnz ja jae jb jbe jg jge jl jle nop leave int syscall byte word dword qword ptr')
  const register=/^(?:[re]?(?:[abcd]x|[sd]i|[bs]p|ip)|[abcd][hl]|r(?:[89]|1[0-5])[bwd]?|[xyz]mm\d+)$/i
  const strings=/"(?:\\[^\n]|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])*'/
  const numbers=/\b(?:0x[\da-f]+|0b[01]+|\d+(?:\.\d+)?(?:e[+-]?\d+|ms|[smhdw])?)\b/i
  const identifiers=/[$@]?[a-z_]\w*(?:\.\w+)*/i
  const operators=/[|=~<>!:+*/%&^-]+|[{}()[\],;]/
  const hash=/#[^\n]*/
  const slash=/\/\/[^\n]*/
  const multiline=/\/\*[\s\S]*?(?:\*\/|$)/
  const flag=/--?[a-z][\w-]*/i
  function tokens(comments=[],...special){
    const rules=[strings,...special,numbers,identifiers,operators].map(r=>r.source)
    if(comments.length)rules.unshift('(?<comment>'+comments.map(r=>r.source).join('|')+')')
    return new RegExp(rules.join('|'),'gi')
  }
  const generic=tokens([slash,hash,/--[ \t][^\n]*/],flag)
  const profiles=new Map()
  function registerProfile(names,pattern){
    for(const name of names.split(' '))profiles.set(name,pattern)
  }
  const asm=tokens([/;[^\n]*/,slash],/\b[\da-f]{6,16}\b/)
  const llvm=tokens([/;[^\n]*/],/[%@][a-z_0-9.]+/)
  registerProfile('llvm ll',llvm)
  const llvmWords=words('define declare br ret phi load store getelementptr icmp select call zext sext trunc inttoptr ptrtoint alloca unreachable label ptr')
  const cql=tokens([slash],/#[\w.]+/)
  const compiled=tokens([slash,multiline],/#[a-z_]\w*/)
  const shell=tokens([hash],flag,/\b[a-z]+-[a-z][\w-]*/)
  registerProfile('asm assembly x86 x86_64 x64 nasm disasm',asm)
  registerProfile('c h cpp c++ csharp cs java go rust rs js javascript ts typescript yara yar',compiled)
  registerProfile('kql kusto sentinel mde elastic spl splunk',tokens([slash]))
  registerProfile('cql logscale crowdstrike',cql)
  registerProfile('sql',tokens([/--[^\n]*/,multiline]))
  registerProfile('py python yaml yml sigma',tokens([hash]))
  registerProfile('powershell ps1 pwsh bash sh shell zsh',shell)
  registerProfile('json jsonl ndjson',tokens())

  function highlight(value,language=''){
    const text=String(value)
    const lang=language.trim().toLowerCase()
    if(['text','txt','plaintext'].includes(lang))return escape(text)
    const pattern=profiles.get(lang)||generic
    let html='',pos=0,limit=30000
    for(const m of text.matchAll(pattern)){
      if(--limit<0)break
      const t=m[0],start=m.index,end=start+t.length,word=t.toLowerCase()
      let role=''
      if(t[0]==='"'||t[0]==="'")role=/^[ \t]*:/.test(text.slice(end,end+64))?'key':'str'
      else if(m.groups?.comment)role='comment'
      else if(t[0]==='#')role=pattern===cql?'field':'kw'
      else if(/^\d/.test(t)||pattern===asm&&/^[\da-f]{6,16}$/i.test(t))role='num'
      else if(pattern===llvm&&/^[%@]/.test(t))role='field'
      else if(pattern===llvm&&(llvmWords.has(word)||instructions.has(word)||/^i\d+$/.test(t)))role='kw'
      else if(pattern===asm&&register.test(t))role='field'
      else if(pattern===asm&&instructions.has(word))role='kw'
      else if(/^[-$@]/.test(t)&&t.length>1&&/\w/.test(t))role='field'
      else if(/^[a-z_]/i.test(t)){
        if(/^[ \t]*[:=]/.test(text.slice(end,end+64)))role='key'
        else if(keywords.has(word))role='kw'
        else if(text[end]==='('||/^FUN_[\da-f]+$/i.test(t)||pattern===shell&&t.includes('-'))role='fn'
        else if(/^[A-Z]/.test(t)||t.includes('.'))role='field'
      }else role='op'
      if(!role)continue
      html+=escape(text.slice(pos,start))+span(role,t)
      pos=end
    }
    return html+escape(text.slice(pos))
  }
  const block=(text,lang)=>'<pre class="syntax">'+highlight(text,lang)+'</pre>'
  const symbol=text=>'<code class="syntax">'+span('fn',text)+'</code>'
  const address=text=>'<code class="syntax">'+highlight(text,'asm')+'</code>'

  // Keep the text outside code plain, except for explicit hexadecimal references.
  function inline(text,editing){
    let html='',pos=0
    for(const m of text.matchAll(/`([^`\r\n]+)`|\b(?:0x[\da-f]+|FUN_[\da-f]+)\b/gi)){
      const body=highlight(m[1]??m[0])
      html+=escape(text.slice(pos,m.index))
      html+=editing?(m[1]?'`'+body+'`':body):'<code class="syntax">'+body+'</code>'
      pos=m.index+m[0].length
    }
    return html+escape(text.slice(pos))
  }
  function prose(value,editing=false){
    const text=String(value)
    let fence='',lang='',html='',pos=0
    // Scan complete lines. Editor overlays must retain every delimiter and newline.
    for(const m of text.matchAll(/^ {0,3}(`{3,}|~{3,})([^\r\n]*)(?:\r?\n|$)/gm)){
      if(fence&&(!m[1].startsWith(fence)||m[2].trim()))continue
      const part=text.slice(pos,m.index)
      if(fence){
        html+=highlight(part,lang)
        if(!editing)html+='</code>'
        fence=''
      }else{
        html+=inline(part,editing)
        fence=m[1]
        lang=m[2].trim().split(/\s+/,1)[0]
        if(!editing)html+='<code class="syntax fenced">'
      }
      if(editing)html+=span('comment',m[0])
      pos=m.index+m[0].length
    }
    if(fence)return html+highlight(text.slice(pos),lang)+(editing?'':'</code>')
    return html+inline(text.slice(pos),editing)
  }

  // The native textarea owns focus, selection, clipboard and submitted values.
  function editor(field,render=text=>prose(text,true)){
    if(typeof ResizeObserver==='undefined')return ()=>{}
    const wrapper=document.createElement('span'), layer=document.createElement('span')
    wrapper.className=field.wrap==='off'?'code-editor unwrapped':'code-editor'
    layer.className='syntax code-layer'
    layer.setAttribute('aria-hidden','true')
    field.before(wrapper)
    wrapper.append(layer,field)
    field.spellcheck=false
    function sync(){
      layer.scrollTop=field.scrollTop
      layer.scrollLeft=field.scrollLeft
    }
    function refresh(){
      // Avoid building a large overlay for unbounded pasted text.
      const active=field.value.length<=100000
      layer.hidden=!active
      field.classList.toggle('highlighted',active)
      if(!active)return
      layer.innerHTML=render(field.value)+'\n'
      layer.style.width=field.clientWidth+'px'
      layer.style.height=field.clientHeight+'px'
      sync()
    }
    field.addEventListener('input',refresh)
    field.addEventListener('scroll',sync)
    const observer=new ResizeObserver(()=>{
      if(!field.isConnected)return observer.disconnect()
      refresh()
    })
    observer.observe(field)
    refresh()
    return refresh
  }
  return {highlight,block,prose,editor,symbol,address}
})()
if(typeof module!=='undefined')module.exports=syntax
