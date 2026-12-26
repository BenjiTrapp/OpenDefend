const test=require('node:test')
const assert=require('node:assert/strict')
const {query,coverage,metrics,options}=require('../web/deception')
test('optional quality counts stay separate across snapshots',()=>{
  const counts=metrics({kind:'bloodhound-quality',data:[{users:9,userNames:['private'],groups:-1},{users:4}]})
  assert.deepEqual(counts,[{record:1,key:'users',n:9},{record:2,key:'users',n:4}])
  assert.match(coverage(counts[0],10),/90.0%/)
  for(const n of [0,8,'',1.5])assert.match(coverage(counts[0],n),/unknown/)
  assert.match(coverage(undefined,1),/unknown/)
  assert.deepEqual(metrics({data:[{users:1}]}),[])
})
test('Windows drafts filter on event and a specific field, tokens have no automatic search',()=>{
  for(const [i,[,,,event,field]] of options.entries()){
    if(!event){assert.equal(query(i,'sentinel'),'');continue}
    assert.ok(query(i,'sentinel').includes('EventData.'+field))
    assert.ok(query(i,'splunk').includes('EventCode='+event))
    assert.ok(query(i,'splunk').includes('REPLACE_VALUE'))
  }
})
