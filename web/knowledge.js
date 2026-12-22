'use strict'
// Local control recommendations, not official MITRE crosswalks.
const knowledge = (() => {
  const controls = {
    'D3-UAP':'UserAccountPermissions', 'D3-UGPH':'UserGroupPermissions',
    'D3-PA':'ProcessAnalysis', 'D3-FIM':'FileIntegrityMonitoring',
    'D3-APA':'AccessPolicyAdministration', 'D3-DF':'DecoyFile'
  }
  const catalog = [
    ['T1078','Valid Accounts','D3-UAP',
      'Correlate sign-ins with the device and session. Unusual hours alone do not prove misuse. Review AML.T0012 separately for AI systems.',
      'IAM · Check service dependencies before restricting interactive logons.',
      'Verify denial with a test account and confirm service health. Restore the previous policy if service fails.'],
    ['AML.T0012','Valid Accounts · AI systems','D3-UAP',
      'Link to T1078 only when identity and model access logs show misuse of an account in the AI system.',
      'AI platform · Limit model access to approved roles.',
      'Test allowed and denied access. Restore the last approved role assignment if the service fails.'],
    ['T1098','Account Manipulation','D3-UGPH',
      'Compare the change event, actor and group state with the approved ticket. A BloodHound snapshot shows state only.',
      'IAM · Restrict write access to managed groups to approved roles.',
      'Test allowed and denied changes in a pilot group. Restore saved delegations if administration breaks.'],
    ['T1059.001','PowerShell','D3-PA',
      'Compare process creation, parent and script block logs. Check for approved maintenance.',
      'Endpoint · Pilot script control in audit mode.',
      'Compare an approved maintenance script with a benign unapproved test script. Return to audit mode if needed.'],
    ['T1486','Data Encrypted for Impact','D3-FIM',
      'Check file changes and readability against process activity and scheduled backups. Changes alone do not prove encryption.',
      'Storage · Limit write permissions, protect backups separately and monitor integrity.',
      'Restore a test file and compare hashes. Restore prior permissions if needed and retain backups.'],
    ['AML.T0051.000','Direct prompt injection','D3-APA',
      'Separate user input and model output from actual tool activity. Assess attempts and impact independently.',
      'AI platform · Require independent approval for writes.',
      'Test missing approval with a mock tool. Disable the write tool if the check fails.'],
    ['AML.T0051.001','Indirect prompt injection','D3-APA',
      'Verify that retrieved instructions reached model context. An archived document alone is insufficient.',
      'AI platform · Isolate retrieved data and restrict the agent to necessary read access.',
      'Use a synthetic document with a neutral instruction. Log unexpected actions and disable the affected connector.']
  ].map(([id,title,control,evidence,rule,test])=>({id,title,control,evidence,rule,test,
    source:id.startsWith('AML.')?'https://atlas.mitre.org/techniques/'+id:
      'https://attack.mitre.org/techniques/'+id.replace('.','/')+'/'}))
  const plans = [
    ['File share','Place a synthetic macro-free file in an isolated test folder. Keep existing access restrictions.',
      'Monitor reads and writes to the exact path. Baseline indexers, backup jobs and antivirus activity.'],
    ['Document portal','Add a uniquely marked sample document to a test library without external links or tracking pixels.',
      'Check local audit logs for opens and downloads. Account for preview generation and synchronization.'],
    ['AI knowledge base','Place a marked reference file without instructions or secrets in an isolated test collection.',
      'Check document IDs for retrieval outside approved test runs. Distinguish indexing from model retrieval.']
  ].map(([title,placement,signal],i)=>({id:'OD-DF-0'+(i+1),title,placement,signal,control:'D3-DF'}))
  const reviews=[
    {id:'BH-QA',title:'BloodHound · Data quality',skill:'opendefend-bloodhound-quality'},
    {id:'BH-REVIEW',title:'BloodHound · Hardening review',skill:'opendefend-bloodhound-review'}
  ]
  function entry(id){
    const item=[...catalog,...plans,...reviews].find(x=>x.id===id)
    if(!item) throw Error('Unknown knowledge entry')
    return item.control?{...item,defense:'https://d3fend.mitre.org/technique/d3f%3A'+controls[item.control]+'/'}:item
  }
  const statuses=['Hypothesis','Supported','Rejected','Planned','Verified','Open']
  const legacy=['Hypothese','Belegt','Verworfen','Geplant','Geprüft','Offen']
  function record(id,status,text,at=new Date().toISOString()){
    if(legacy.includes(status)) status=statuses[legacy.indexOf(status)]
    const item=entry(id)
    const allowed=catalog.some(x=>x.id===id)?statuses.slice(0,3):statuses.slice(3)
    if(!allowed.includes(status)||typeof text!=='string'||!text.trim()||typeof at!=='string')
      throw Error('Provide a status and evidence or a review task.')
    return {id,status,text:text.trim(),at}
  }
  return {catalog,plans,reviews,entry,record,statuses}
})()
if(typeof module!=='undefined') module.exports=knowledge
