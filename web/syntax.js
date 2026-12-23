'use strict'
// Use fixed token classes only. Never interpret markup or language labels from evidence.
const syntax=(()=>{
  const escape=value=>String(value).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))
  const keywords=new Set(('where project extend summarize by let union join on kind distinct order sort desc asc take limit top render count '+
    'parse evaluate search in and or not has contains matches regex startswith endswith as between true false null '+
    'eval rex table stats fields rename dedup timechart lookup inputlookup bin transaction eventstats streamstats head tail chart '+
    'select from group having case when then else end like inner outer left right is with '+
    'def class import export return const var if elif for while of try catch except finally function async await yield new pass break continue '+
    'python python3 py bin/opendefend opendefend opendefend-start codex claude opencode curl git npm').split(' '))
  const token=/"(?:\\[^\n]|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])*'|\/\/[^\n]*|#[^\n]*|--[ \t][^\n]*|--?[a-zA-Z][\w-]*|[$@]?[a-zA-Z_][\w.]*|\d+(?:\.\d+)?(?:ms|[smhdw])?|[|=~<>!:+*/%&-]+|[{}()[\],;]/g
  function highlight(value,language=''){
    const text=String(value)
    const lang=language.toLowerCase()
    const cql=['cql','crowdstrike','logscale'].includes(lang)
    const pattern=cql?new RegExp(token.source.replace('#[^\\n]*','#[\\w.]+'), 'g'):token
    let html='',pos=0,limit=30000
    for(const m of text.matchAll(pattern)){
      if(--limit<0)break
      const t=m[0],start=m.index,end=start+t.length
      let role=''
      if(t[0]==='"'||t[0]==="'")role=/^[ \t]*:/.test(text.slice(end,end+64))?'key':'str'
      else if(t.startsWith('//')||(!cql&&t[0]==='#')||/^--\s/.test(t))role='comment'
      else if(/^\d/.test(t))role='num'
      else if(/^[-$@#]/.test(t)&&t.length>1)role='field'
      else if(/^[a-z_]/i.test(t)){
        if(text[end]==='(')role='fn'
        else if(/^[ \t]*[:=]/.test(text.slice(end,end+64)))role='key'
        else if(keywords.has(t.toLowerCase()))role='kw'
        else if(/^[A-Z]/.test(t)||t.includes('.'))role='field'
      }else role='op'
      html+=escape(text.slice(pos,start))+(role?'<span class="syn-'+role+'">'+escape(t)+'</span>':escape(t))
      pos=end
    }
    return html+escape(text.slice(pos))
  }
  const block=(text,lang)=>'<pre class="syntax">'+highlight(text,lang)+'</pre>'
  function prose(value){
    const text=String(value)
    // Scan full lines so an unmatched fence never hides subsequent content.
    let open=false,lang='',html='',pos=0
    for(const match of text.matchAll(/^\x60{3}([^\n]*)$/gm)){
      if(open&&match[1].trim())continue
      const part=text.slice(pos,match.index)
      html+=open?'<code class="syntax fenced">'+highlight(part,lang)+'</code>':escape(part)
      lang=match[1].trim()
      pos=match.index+match[0].length
      if(!open&&text[pos]==='\n')pos++
      open=!open
    }
    return html+(open?'<code class="syntax fenced">'+highlight(text.slice(pos),lang)+'</code>':escape(text.slice(pos)))
  }
  function editor(field,dialect){
    const layer=field.previousElementSibling
    function sync(){
      layer.scrollTop=field.scrollTop
      layer.scrollLeft=field.scrollLeft
    }
    function refresh(){
      layer.innerHTML=highlight(field.value,dialect.value)+'\n'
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
    field.classList.add('highlighted')
    return refresh
  }
  return {highlight,block,prose,editor}
})()
if(typeof module!=='undefined')module.exports=syntax
