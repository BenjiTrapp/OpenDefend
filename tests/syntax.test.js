const test=require('node:test')
const assert=require('node:assert/strict')
const syntax=require('../web/syntax')
const {hunt,platforms,rule}=require('../web/workspace')
const decode=html=>html.replace(/<\/?span[^>]*>/g,'').replaceAll('&lt;','<').replaceAll('&gt;','>').replaceAll('&amp;','&')
test('all query templates and Sigma keep exact source',()=>{
  const sha='a'.repeat(64)
  for(const name of [...Object.keys(platforms),'yaml']){
    const text=name==='yaml'?rule(sha):hunt(sha,name)
    const html=syntax.highlight(text,name)
    assert.equal(decode(html),text)
    assert.match(html,/syn-op/)
    if(name==='crowdstrike')assert.doesNotMatch(html,/syn-comment/)
  }
})
test('untrusted markup, JSON keys, escaped quotes and long lines',()=>{
  for(const text of ['<img src=x onerror=alert()>\t&copy;\n',JSON.stringify({input:'" <script>\n'}),'1'.repeat(60000)+'abc']){
    const html=syntax.highlight(text)
    assert.equal(decode(html),text)
    assert.doesNotMatch(html,/<img|<script/)
  }
  assert.match(syntax.highlight('{"id":42}'),/syn-key/)
})
test('fenced chat and findings render markup as text',()=>{
  const html=syntax.prose('before <img>\n```python\nprint("<script>")\n```\nafter')
  assert.match(html,/syn-fn/)
  assert.match(html,/after$/)
  assert.doesNotMatch(html,/<img|<script/)
})
test('Nightshift references, symbols and literal HTML remain separate',()=>{
  const report=require('../docs/nightshift/ghidra.json')
  const target=report.functionIndex.find(f=>f.name==='FUN_140001170')
  assert.match(syntax.symbol(target.name),/syn-fn">FUN_140001170</)
  assert.match(syntax.address(target.callSites[0]),/syn-num">1400010ce</)
  assert.match(syntax.prose('Check 0x140001170.'),/syn-num">0x140001170</)
  for(const format of [syntax.address,syntax.symbol,syntax.prose]){
    assert.doesNotMatch(format('</code><img src=x>'),/<img/)
  }
})
test('comment styles and field names follow the dialect',()=>{
  const samples=[
    ['asm','mov rax, 0x101 ; note',['kw','field','num','comment']],
    ['c','#define SIZE 6\n/* two\nlines */',['kw','num','comment']],
    ['sql','SELECT COUNT(*) FROM logs --note',['kw','comment']],
    ['ps1','Get-Date -Format "O" # note',['fn','field','str','comment']],
    ['sigma','selection:\n  EventID: 1 # event',['key','num','comment']],
    ['yara','rule Sample { condition: true }',['kw','key','op']],
    ['json','{"n":1.3e-4,"v":"# //"}',['key','num','str']]
  ]
  for(const [language,source,roles] of samples){
    const html=syntax.highlight(source,language)
    assert.equal(decode(html),source)
    for(const role of roles)assert.ok(html.includes('syn-'+role+'"'),language+' '+role)
  }
  assert.doesNotMatch(syntax.highlight('x = 5 // 2','py'),/syn-comment/)
  assert.match(syntax.highlight('#event_simpleName=Value','cql'),/syn-field">#event_simpleName</)
  assert.doesNotMatch(syntax.highlight('#define SIZE 6','c'),/syn-comment/)
  assert.equal(syntax.highlight('if <value>','text'),'if &lt;value&gt;')
})
test('editable Markdown keeps delimiters and incomplete fences, even with hostile labels',()=>{
  for(const text of ['<tag> `f(42)` & 0x14\n~~~asm\nmov eax, 1\n~~~\nend',
    '```python\r\nprint(42)\r\n```\r\nnext','```"><img src=x>\nalert("<svg>")','````js\n```\nunfinished']){
    assert.equal(decode(syntax.prose(text,true)),text)
    assert.doesNotMatch(syntax.prose(text),/<img|<svg|<tag>/)
  }
  assert.match(syntax.prose('`f(42)`'),/syn-fn/)
  assert.match(syntax.prose('~~~asm\nmov eax, 1\n~~~\nend'),/syn-kw">mov<.*syn-field">eax<.*<\/code>end/s)
})
test('token budget leaves the remaining input escaped and intact',()=>{
  const text='| x '.repeat(32000)+'<img src=x>'
  const html=syntax.highlight(text)
  assert.equal(decode(html),text)
  assert.ok(html.endsWith('&lt;img src=x&gt;'))
})
test('live editor mirrors input, scrolling and resizing without changing the source',()=>{
  const vm=require('node:vm')
  const fs=require('node:fs')
  let resize,layer
  const context=vm.createContext({
    document:{createElement:()=>({style:{},setAttribute(){},append(child){layer=child}})},
    ResizeObserver:class{ constructor(callback){resize=callback} observe(){} }
  })
  vm.runInContext(fs.readFileSync(__dirname+'/../web/syntax.js','utf8'),context)
  const field={
    value:'```asm\nmov eax, 0x10\n```',clientWidth:400,clientHeight:100,isConnected:true,
    before(){},classList:{toggle(){}},addEventListener(event,listener){this[event]=listener}
  }
  vm.runInContext('syntax.editor',context)(field)
  assert.match(layer.innerHTML,/syn-kw">mov</)
  field.value='Test `f(42)` <img>\n'
  field.input()
  assert.equal(decode(layer.innerHTML),'Test `f(42)` <img>\n\n')
  assert.equal(field.value,'Test `f(42)` <img>\n')
  field.scrollTop=42
  field.scrollLeft=21
  field.scroll()
  assert.deepEqual([layer.scrollTop,layer.scrollLeft],[42,21])
  field.clientWidth=280
  resize()
  assert.equal(layer.style.width,'280px')
  field.value='x'.repeat(100001)
  field.input()
  assert.ok(layer.hidden)
  field.value='0x140001170'
  field.input()
  assert.equal(layer.hidden,false)
  assert.match(layer.innerHTML,/syn-num">0x140001170</)
})
