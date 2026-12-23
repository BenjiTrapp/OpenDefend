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
