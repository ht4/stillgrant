'use strict';
const $=id=>document.getElementById(id);
let report=null;
let requestId=0;
const datasets={macos:['macos.json',null], 'identity-before':['keycloak.json','before'], 'identity-after':['keycloak.json','after'], 'keys-before':['deploy-keys.json','before'], 'keys-after':['deploy-keys.json','after'], synthetic:['report.json',null]};
const pages={overview:['Overview','Review the selected verification run.'],research:['Lab results','Compare independent, point-in-time laboratory experiments.'],findings:['Findings','Investigate failed or unverified checks.'],endpoints:['Endpoints','Review selected macOS posture and patch checks.'],identities:['Identities','Review scoped repository permissions and account state.'],offboarding:['Offboarding','Review lifecycle checks and outstanding device retirement evidence.'],evidence:['Evidence','Inspect report provenance and verification scope.']};
function node(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;}
function render(){const key=location.hash.slice(1);const page=Object.hasOwn(pages,key)?key:'overview';$('title').textContent=pages[page][0];$('crumb').textContent=pages[page][0];$('subtitle').textContent=pages[page][1];document.querySelectorAll('.sidebar a[href^="#"]').forEach(a=>{if(a.getAttribute('href')==='#'+page)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});$('detail').hidden=page!=='evidence'||!report;$('table-panel').hidden=['evidence','research'].includes(page)||!report;$('summary').hidden=page!=='overview'||!report;$('selection').hidden=page==='research';$('research').hidden=page!=='research';$('notice').hidden=page==='research';$('run-mode').hidden=page==='research';if(!report)return;
let rows=report.findings.filter(f=>page==='findings'?f.status!=='PASS':page==='endpoints'?f.control==='O1.3':page==='identities'?['O3.3','O3.4'].includes(f.control):page==='offboarding'?['offboarding','credential'].includes(f.category):true);
const scopedCount=rows.length;const q=$('search').value.toLowerCase(),st=$('status').value;rows=rows.filter(f=>(st==='all'||f.status===st)&&[f.control,f.subject,f.resource].join(' ').toLowerCase().includes(q));$('table-title').textContent=page==='overview'?'Verification checks':pages[page][0]+' checks';$('rowcount').textContent=rows.length+' checks';$('rows').replaceChildren(...rows.map(f=>{const tr=node('tr');for(const k of ['control','subject','resource'])tr.append(node('td',f[k]));const td=node('td');td.append(node('span',f.status,'status '+f.status.toLowerCase()));tr.append(td);return tr;}));$('empty').hidden=rows.length>0;
$('empty').textContent=scopedCount?'No checks match the current filters.':page==='findings'?'No failed or unknown checks in this observation.':(['endpoints','identities','offboarding'].includes(page)?'This observation does not contain checks for this area. Select a relevant verification run.':'No checks in this observation.');
}
function init(data){if(data.schema!==1||!Array.isArray(data.findings)||!['synthetic','live','runner'].includes(data.mode)||!data.redacted)throw Error('Invalid public report');if(data.findings.some(f=>!['PASS','FAIL','UNKNOWN'].includes(f.status)))throw Error('Invalid status');report=data;$('run-mode').textContent=({synthetic:'Synthetic demonstration',live:'Authorized lab observation',runner:'macOS runner observation'})[data.mode];$('notice').classList.remove('warning');$('notice').textContent=data.mode==='synthetic'?'Synthetic scenario. No real employee or device telemetry.':'Historical laboratory results. Selected checks only; unknown checks are not verified.';
const counts=['PASS','FAIL','UNKNOWN'].map(s=>data.findings.filter(f=>f.status===s).length);$('summary').replaceChildren(...[['Total checks',data.findings.length,''],['Passed',counts[0],'pass'],['Failed',counts[1],'fail'],['Unknown',counts[2],'unknown']].map(([name,num,cls])=>{const d=node('div',undefined,'stat '+cls);d.append(node('span',name),node('strong',num));return d;}));const pairs=[['Provenance',data.mode],['Evaluated at',data.evaluated_at],['People in scope',data.scope.people],['Repositories in scope',data.scope.repositories],['Endpoint checks',data.scope.endpoint_checks],['Public export','Identifiers redacted; raw evidence excluded'],['Coverage',data.coverage_note]];if(data.mode==='runner'&&data.runner_details){const d=data.runner_details;const o=d.observed||{};pairs.push(['Environment',d.environment],['SOFA retrieval',d.sofa?.status||'unavailable']);for(const k of ['gatekeeper','sip','filevault','firewall'])if(o[k])pairs.push([k,o[k]]);if(o.patch)pairs.push(['Installed macOS',o.patch.installed],['Latest same-major release',o.patch.latest]);if(d.sofa?.canonical_sha256)pairs.push(['SOFA feed SHA-256',d.sofa.canonical_sha256],['SOFA retrieved at',d.sofa.retrieved_at]);pairs.push(['Limitations',d.limitations]);}if(data.lab_details){pairs.push(['Environment',data.lab_details.environment],['Scope',data.lab_details.scope],['Limitations',data.lab_details.limitations]);for(const [name,value] of Object.entries(data.lab_details.observed))pairs.push([name,Object.entries(value).map(([k,v])=>k+': '+String(v)).join('; ')]);}$('metadata').replaceChildren(...pairs.flatMap(([k,v])=>[node('dt',k),node('dd',v)]));render();}
function normalize(data,key){
  const phase=datasets[key][1];
  if(!phase)return data;
  if(data.mode!=='live'||!data[phase])throw Error('Invalid lab report');
  // Keycloak exports redaction on each nested public report, not its envelope.
  const identity=key.startsWith('identity');
  if(identity){
    for(const stage of ['before','after']){
      const r=data[stage]?.report;
      if(r?.schema!==1||r.mode!=='live'||r.redacted!==true||!Array.isArray(r.findings))throw Error('Invalid identity evidence');
    }
  }else if(data.redacted!==true||data.schema!==1)throw Error('Invalid credential evidence');
  const entry=data[phase];
  const lab_details={environment:data.environment,scope:data.scope,limitations:data.limitations,observed:entry.observed};
  if(identity)return {...entry.report,lab_details};
  const findings=['retired','retained'].map(name=>{const o=entry.observed?.[name];const valid=o&&typeof o.present==='boolean'&&(o.present?typeof o.read_only==='boolean':o.read_only===null);const status=!valid?'UNKNOWN':name==='retired'?(o.present?'FAIL':'PASS'):(o.present&&o.read_only?'PASS':'FAIL');return {category:'credential',control:'—',subject:name,resource:'deploy key',status};});
  return {schema:1,mode:'live',redacted:true,evaluated_at:entry.evaluated_at,scope:{people:0,repositories:1,endpoint_checks:0},coverage_note:data.scope,findings,lab_details};
}
async function getReport(filename){const response=await fetch('data/'+filename,{cache:'no-store'});if(!response.ok)throw Error('Report unavailable');return response.json();}
async function selectReport(){
  const id=++requestId,key=$('dataset').value,[filename]=datasets[key];
  report=null;$('rows').replaceChildren();$('metadata').replaceChildren();$('summary').replaceChildren();$('run-mode').textContent='Loading report';$('notice').classList.remove('warning');$('notice').textContent='Loading selected observation…';render();
  $('report-link').href='data/'+filename;
  try{const data=await getReport(filename);if(id===requestId)init(normalize(data,key));}
  catch{if(id!==requestId)return;$('notice').classList.add('warning');$('notice').textContent='Selected report unavailable or invalid. See the repository for evidence.';$('run-mode').textContent='Unavailable';}
}
async function renderResearch(){
  const parent=$('experiment-results');parent.replaceChildren();
  const specs=[['macOS and SOFA','macos.json',d=>`Checks: ${d.counts.PASS} passed, ${d.counts.FAIL} failed, ${d.counts.UNKNOWN} unknown. macOS ${d.runner_details.observed.patch.installed}; reference ${d.runner_details.observed.patch.latest}.`,'Ephemeral macOS runner; policy deviations, not confirmed vulnerabilities.'],['Keycloak identity','keycloak.json',d=>`Departed account: ${d.before.observed.departed.enabled?'enabled':'disabled'} → ${d.after.observed.departed.enabled?'enabled':'disabled'}; online sessions ${d.before.observed.departed.sessions} → ${d.after.observed.departed.sessions}. Active account sessions ${d.before.observed.active.sessions} → ${d.after.observed.active.sessions}.`,'Controlled accounts on a real identity server; not token invalidation.'],['GitHub repository credentials','deploy-keys.json',d=>`Retired key: ${d.before.observed.retired.present?'present':'absent'} → ${d.after.observed.retired.present?'present':'absent'}. Retained key: ${d.before.observed.retained.present?'present':'absent'} → ${d.after.observed.retained.present?'present':'absent'}.`,'Registration only; SSH authentication and human access were not tested.']];
  for(const [title,file,describe,limit] of specs){const section=node('section',undefined,'experiment');section.append(node('h3',title));parent.append(section);try{const data=await getReport(file);if(file==='keycloak.json'){normalize(data,'identity-before');normalize(data,'identity-after');}else if(file==='deploy-keys.json'){normalize(data,'keys-before');normalize(data,'keys-after');}else if(data.redacted!==true||data.mode!=='runner')throw Error('Invalid report');section.append(node('p',describe(data)),node('p',limit));const a=node('a','Download evidence (JSON)');a.href='data/'+file;a.download='';section.append(a);}catch{section.append(node('p','Evidence unavailable.'));}}
}
window.addEventListener('hashchange',()=>{
  $('search').value='';$('status').value='all';
  const page=location.hash.slice(1),key=$('dataset').value;
  // Navigate to a relevant observation rather than an unrelated empty table.
  const target=page==='endpoints'&&!['macos','synthetic'].includes(key)?'macos':
    page==='identities'&&!key.startsWith('identity')&&key!=='synthetic'?'identity-before':
    page==='offboarding'&&key==='macos'?'identity-before':key;
  if(target!==key){$('dataset').value=target;selectReport();}else render();
});
$('search').addEventListener('input',render);$('status').addEventListener('change',render);$('reset').addEventListener('click',()=>{$('search').value='';$('status').value='all';render();});
$('dataset').addEventListener('change',()=>{$('search').value='';$('status').value='all';selectReport();});
render();selectReport();renderResearch();
