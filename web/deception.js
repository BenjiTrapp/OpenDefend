'use strict'
const deception=(()=>{
  // Queries use literal placeholders so labels from imported files never become search expressions.
  const options=[
    ['Thinkst Canary · appliance','Use an approved sensor alias. Check the sensor ID and alert type in the SOC feed.','Confirm health checks and authorized scanners. Retire the test rule and sensor assignment.'],
    ['Canarytoken · DNS','Reference an approved token by inventory alias only. Review outbound DNS and provider data handling.','Validate a controlled alert and account for recursive resolvers. Revoke the test token.'],
    ['Canarytoken · web','Reference an approved URL token by alias only. Keep the actual URL outside the case.','Check link previewers and security scanners before escalation. Revoke the test token.'],
    ['Canarytoken · document','Use an approved synthetic test document. Record its inventory alias and notification owner.','Check preview and egress behavior. Remove test copies and retire the token.'],
    ['File SACL · read or write','Review Audit File System and a matching audit entry on one test file. Preserve existing permissions.','Validate the path and access mask against a controlled read or write. Check indexers. Restore the previous audit entry.',4663,'ObjectName'],
    ['AD object SACL · directory access','Review Audit Directory Service Access and the scoped audit entry on a test directory object.','Check object identifier, property GUID and access mask on the domain controller. Restore the prior audit entry.',4662,'ObjectName'],
    ['Honey SPN · decoy user','Review a dedicated, unprivileged decoy service identity with IAM. Verify no real workload, delegation or privileged access.','Match the service account SID on a domain controller. A ticket request alone does not establish misuse. Coordinate retirement with IAM.',4769,'ServiceSid'],
    ['Honey user · sign-in','Review an isolated decoy identity with no production duties. Check failed sign-ins on monitored systems.','Compare authorized tests with routine service errors. Retire the test identity and its alert with IAM.',4625,'TargetUserName'],
    ['Honey group · membership change','Monitor a dedicated empty global security group with no permissions.','Validate the group SID and approved IAM changes. Remove test membership and retire the alert.',4728,'TargetSid']
  ]
  function query(index,platform){
    const [,,,event,field]=options[index]
    if(!event)return ''
    return platform==='sentinel'?
      `WindowsEvent
| where TimeGenerated > ago(1d) and Channel == "Security" and EventID == ${event}
| where tostring(EventData.${field}) =~ "REPLACE_VALUE"
| project TimeGenerated, Computer, EventID, EventData`:
      `index=INDEX source="*Security" earliest=-24h EventCode=${event}
| where ${field}="REPLACE_VALUE"
| table _time host EventCode ${field} _raw`
  }
  function metrics(report){
    if(report?.kind!=='bloodhound-quality')return []
    const rows=Array.isArray(report.data)?report.data:[report.data]
    const result=[]
    rows.slice(0,30).forEach((row,i)=>{
      if(!row||Array.isArray(row)||typeof row!=='object')return
      for(const [key,n] of Object.entries(row)){
        if(/^(?:ad_?)?(?:num_?)?(?:users?|computers?|groups?|ous?|domains?|gpos?|objects?|devices?)(?:_?count|s)?$/i.test(key)&&Number.isSafeInteger(n)&&n>=0)
          result.push({record:i+1,key,n})
      }
    })
    return result
  }
  function coverage(metric,expected){
    if(!metric)return 'No count selected. Coverage unknown.'
    const label='Record '+metric.record+' · '+metric.key+' · '+metric.n
    const total=Number(expected)
    if(!Number.isSafeInteger(total)||total<=0||metric.n>total)return label+' · coverage unknown. Check inventory and scope.'
    return label+' / '+total+' · '+(100*metric.n/total).toFixed(1)+'% object coverage. Permissions remain unverified.'
  }
  function view(panel,c,report){
    return panel('Deception task planner',`<form id="decoyTask">
      <div class="decoy-grid">
        <label>Control<select name="control">${options.map(([title],i)=>`<option value="${i}">${title}</option>`).join('')}</select></label>
        <label>Inventory alias · no token or URL<input required maxlength="80" name="alias" pattern="[a-zA-Z0-9._]{1,80}" placeholder="LAB_01"></label>
        <label>Owner<input name="owner" required maxlength="80" placeholder="IAM / SOC"></label>
        <label>Review by<input name="due" required type="date" min="${new Date().toISOString().slice(0,10)}"></label>
      </div>
      <p id="decoyAdvice"></p>
      <details><summary>Optional BloodHound context · ${report?'report available':'local JSON'}</summary>
        <label>OpenDefend data quality report · anonymized aggregates only<input type="file" name="quality" accept=".json"></label>
        <p id="qualityInfo"></p>
        <label><input type="checkbox" name="attach"> Attach report reference and coverage to this plan</label>
        <div class="decoy-grid"><label>Unique object count<select name="metric"></select></label>
        <label>Independent inventory · same scope and time<input name="expected" type="number" min="1" step="1"></label></div>
        <p id="coverage"></p>
      </details>
      <div id="decoyHunt"><label>Detection draft<select name="dialect"><option value="sentinel">Sentinel · KQL</option><option value="splunk">Splunk · SPL</option></select></label>
        <div id="decoyCode"></div><p>Replace placeholders in your SIEM. Check field mappings and audit coverage. No search has run.</p>
        <label><input type="checkbox" name="include" checked> Save draft in Query designer</label></div>
      <p>Planning only · approval and a controlled alert test are pending. No changes to AD, audit policy or token services.</p>
      <div class="line"><button class="primary" ${c?'':'disabled'}>Add to investigation</button><button type="button" id="decoyExport">Export plan</button></div>
      <p role="status">${c?'':'Open a case to save a task, or export the plan locally.'}</p>
    </form>`)
  }

  function mount(c,report,{save,download,validateFeed,now}){
    const form=$('#decoyTask'), f=form.elements, status=form.querySelector('[role=status]')
    let counts=[]
    function update(){
      const [,placement,test]=options[f.control.value]
      $('#decoyAdvice').textContent=placement+' '+test
      const draft=query(f.control.value,f.dialect.value)
      $('#decoyHunt').hidden=!draft
      $('#decoyCode').innerHTML=draft?syntax.block(draft,f.dialect.value==='sentinel'?'kql':'spl'):''
      f.metric.disabled=f.expected.disabled=!f.attach.checked
      f.expected.disabled ||= !f.metric.value
      $('#coverage').textContent=f.attach.checked?coverage(counts[f.metric.value],f.expected.value):'No report attached.'
    }
    function load(data){
      report=data
      counts=metrics(report)
      f.attach.checked=false
      f.attach.disabled=!report
      f.expected.value=''
      f.metric.replaceChildren(new Option('Reference only',''))
      counts.forEach(({record,key,n},i)=>f.metric.add(new Option('Record '+record+' · '+key+' · '+n,i)))
      $('#qualityInfo').textContent=report?report.environment+' · exported '+report.created+' · '+counts.length+' recognized counts. Confirm scope, collection window and deduplication before comparing.':'Optional. No report loaded.'
      update()
    }
    load(report)
    f.quality.onchange=async()=>{
      const file=f.quality.files[0]
      load(null)
      if(!file)return
      try{
        if(file.size>2000000)throw Error()
        const data=JSON.parse(await file.text())
        if(file!==f.quality.files[0])return
        if(data?.kind!=='bloodhound-quality'||!data.environment?.trim()||data.environment.length>120||
           !data.created||data.created.length>80||!Array.isArray(data.data)&&data.data?.meta)throw Error()
        load(validateFeed(data))
      }catch{if(file===f.quality.files[0])$('#qualityInfo').textContent='Use an OpenDefend bloodhound-quality JSON report up to 2 MB.'}
    }
    form.oninput=()=>{update();status.textContent=''}
    f.metric.onchange=()=>{f.expected.value='';update()}
    function plan(){
      const [title,scope,test]=options[f.control.value]
      const owner=f.owner.value.trim()
      if(!owner)throw Error('Provide an owner.')
      const action=['Deception review · '+title+' · '+f.alias.value+' · due '+f.due.value,
        'Approval pending. '+scope,test]
      if(f.attach.checked&&report)action.push('BloodHound · '+report.environment+' · export '+report.created+' · source SHA-256 '+report.sha256,
        coverage(counts[f.metric.value],f.expected.value))
      const at=now(), platform=f.dialect.value, text=query(f.control.value,platform)
      const task={owner,at,skill:'opendefend-deception-design',action:action.join('\n')}
      const draft=text&&f.include.checked?{at,platform,text,question:action[0]}:null
      return {task,draft}
    }
    $('#decoyExport').onclick=()=>{
      if(!form.reportValidity())return
      try{download('deception-plan.json',JSON.stringify(plan(),null,2))}
      catch(err){status.textContent=err.message}
    }
    form.onsubmit=e=>{
      e.preventDefault()
      if(!c)return
      try{
        const {task,draft}=plan()
        if(c.tasks.some(t=>!t.done&&t.action===task.action&&t.owner===task.owner))throw Error('This review is already open.')
        c.tasks.push(task)
        if(draft)c.queries.unshift(draft)
        save()
        status.textContent='Task added to Investigations.'+(draft?' Draft saved in Query designer.':'')
      }catch(err){status.textContent=err.message}
    }
  }
  return {view,mount,query,coverage,metrics,options}
})()
if(typeof module!=='undefined')module.exports=deception
