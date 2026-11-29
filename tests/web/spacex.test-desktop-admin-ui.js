'use strict';
const MODULE_RESOURCE_ROOT = require('node:path').resolve(__dirname, "..");

const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const {JSDOM,VirtualConsole}=require('jsdom');
const crypto=require('node:crypto');
const licensedProducts=require('../../services/licensing/spacex.licensed-products'),products=licensedProducts.List();
const root=path.resolve(MODULE_RESOURCE_ROOT,'..'),html=fs.readFileSync(path.join(root,'public/index.html'),'utf8');
const errors=[],requests=[],now=Date.now(),key='A1B2C3D4'.repeat(8),issuedId='A1B2C3D4'.repeat(3),launcherId='B2C3D4E5'.repeat(3);
let auditDetail='감사 기록 fixture',detailMembership=null;
const machineId='F1A2B3C4'.repeat(8),binarySha512='ab'.repeat(64),binaryCrc64='12ABCDEF09876543';
const memberId='C'.repeat(24),memberRow={id:memberId,displayName:'진단 확인 회원',note:'서명된 실행 기록의 명시적 회원 연결',status:'ACTIVE',createdAt:now,updatedAt:now};
detailMembership={memberId};
const eatSha512='de'.repeat(64),eatCrc64='98ABCDEF01234567',changedEatSha512='ef'.repeat(64),changedEatCrc64='FEDCBA9876543210';
const xxh3_128='abcdef1234567890'.repeat(2),blake3='13'.repeat(32),otherXxh3_128='0123456789abcdef'.repeat(2),otherBlake3='24'.repeat(32);
const extendedBaseline={fileXxh3_128:xxh3_128,fileBlake3:blake3,codeXxh3_128:xxh3_128,codeBlake3:blake3,exportTableXxh3_128:xxh3_128,exportTableBlake3:blake3};
const moduleBaselines=[];let integrityPolicy={enabled:false,requireExtendedHashes:false,requiredModules:['ntdll.dll','kernel32.dll','kernelbase.dll'],revision:0,updatedAt:0,actor:'',freshnessMs:{A:180000,B:120000},attested:false};
function policyView(){const missingExtendedBaselines=integrityPolicy.requiredModules.filter(name=>!moduleBaselines.some(b=>b.name.toLowerCase()===name&&Object.keys(extendedBaseline).every(key=>b[key]))),missingBaselines=integrityPolicy.requiredModules.filter(name=>!moduleBaselines.some(b=>b.name.toLowerCase()===name&&b.exportTableStatus==='MEASURED')||integrityPolicy.requireExtendedHashes&&missingExtendedBaselines.includes(name));return {...integrityPolicy,baselineReady:missingBaselines.length===0,missingBaselines,missingExtendedBaselines};}
const rows=Array.from({length:28},(_,i)=>({id:'DL_'+String(i).padStart(3,'0'),label:i===0?'<img src=x onerror=bad()>':'고객 PC '+i,status:i===0?'USED':'AVAILABLE',issuedAt:now-10000,activatedAt:i===0?now-5000:0,expiresAt:0,lastVerifiedAt:0,deviceName:i===0?'Office <script>bad()</script>':'',deviceId:i===0?'SHA256_DEVICE_FINGERPRINT_0123456789':'',consumed:i===0,appVersion:'1.0.0',machineId:i===0?machineId:'',machineBlocked:i===0,machinePolicy:i===0?{source:'SINGLE_USE',reason:'1회 사용 자동 차단',changedAt:now}:null,binarySha512:i===0?binarySha512:'',binaryCrc64:i===0?binaryCrc64:''}));
const vc=new VirtualConsole();vc.on('jsdomError',e=>errors.push(e.message));
const dom=new JSDOM(html.replace(/<script[^>]*>[\s\S]*?<\/script>/g,'').replace(/<link[^>]*>/g,''),{url:'https://fixture.invalid/?view=desktop-licenses',runScripts:'outside-only',virtualConsole:vc,pretendToBeVisual:true});
const eventSources=[],intervals=new Map();
const w=dom.window;
Object.defineProperty(w.crypto,'subtle',{value:crypto.webcrypto.subtle});
// This fixture exercises the admin DOM in a browser without a drawing context.
w.document.querySelector('#login-space').getContext=()=>null;
const nativeSetInterval=w.setInterval.bind(w),nativeClearInterval=w.clearInterval.bind(w);
w.setInterval=(fn,delay)=>{const id=nativeSetInterval(fn,delay);intervals.set(id,{fn,delay});return id;};
w.clearInterval=id=>{intervals.delete(id);nativeClearInterval(id);};
w.CSS={escape:x=>String(x)};w.matchMedia=()=>({matches:false,addEventListener(){},addListener(){}});w.TextEncoder=TextEncoder;w.TextDecoder=TextDecoder;w.EventSource=class{constructor(){this.listeners=new Map();eventSources.push(this);}addEventListener(name,callback){this.listeners.set(name,callback);}close(){this.closed=true;}};
let downloadedBlob=null,downloadedName='';w.Blob=Blob;
w.HTMLAnchorElement.prototype.click=function(){downloadedName=this.download;};
w.URL.createObjectURL=blob=>{downloadedBlob=blob;return 'blob:fixture';};w.URL.revokeObjectURL=()=>{};w.HTMLElement.prototype.scrollIntoView=()=>{};
let copied='',issueFail=false,revokeFail=false,launcherFail=false,uploadFail=false;
let practiceDriverReference=null;
const launcherName='a1b2c3d4'.repeat(4)+'.exe';let downloadHeaderName=launcherName;
const candidates=[],artifacts={A:null,B:null},bootstrapSessions=[{id:'DS_test',flowId:'FLOW_test',launcherId:'DA_test',status:'CLAIMED',deviceId:'PC_fingerprint',version:'1.0.0',createdAt:now-4000,expiresAt:now+300000,licenseId:'DL_000',licenseStatus:'USED',licenseLastVerifiedAt:now-1000}],launchers=[];
let securityPolicy={version:1,revision:0,mode:'enforce',enforceLegacy:false,freshnessMs:45000,challengeMs:15000,requireReadonlyApi:true,dynamicCode:'observe',requireCfg:false,minVersionA:'0',minVersionB:'0',requireReleaseSignature:false,trustedReleaseKeys:[],revokedSha512:[]};
let securityOps={version:1,revision:0,requireBuildContract:false,requireTestEvidence:false,contracts:{},pairEvidence:{},signerStates:{},rollout:{enabled:false,artifactKeys:[],patch:{}},activations:[]};
function securityView(){return{ok:true,policy:securityPolicy,releases:candidates,recentBuildObservations:[],events:[],operations:{operations:securityOps,active:{A:artifacts.A?.id||'',B:artifacts.B?.id||''},candidates:candidates.map(a=>({...a,active:artifacts[a.component]?.id===a.id,contract:null})),auditHealth:{status:'HEALTHY',failedWrites:0},adminProtection:{dualApprovalRequired:false,stepUpRequired:false,provisionedPrincipalCount:0}}};}
Object.defineProperty(w.navigator,'clipboard',{value:{writeText:async text=>{copied=text;}}});
const integrityReports=[{id:'audit1',at:now,stage:'B',check:'OWN_CODE',status:'REJECTED',reason:'CODE_HASH_MISMATCH',sessionId:'SESSION1',machineId,expectedSha512:binarySha512,observedSha512:'cd'.repeat(64),expectedCrc64:binaryCrc64,observedCrc64:'AB'.repeat(8)},{id:'audit2',at:now,stage:'A',check:'MODULE_INVENTORY',status:'CLIENT_DIAGNOSTIC',reason:'PERIODIC',snapshotId:'snapshot1',batchIndex:0,batchCount:1,totalModules:1,measuredModules:1,complete:true,truncated:false,snapshotStatus:'RECEIVING',snapshotReceivedBatches:1,strictPolicyRevision:0,modules:[{name:'ntdll.dll',executableSections:2,exportCount:2000,codeExportCount:1800,forwardedExportCount:200,exportCoverage:'SECTION_HASHED',status:'UNVERIFIED_BASELINE',codeStatus:'MATCH_LOCAL_FILE',serverComparison:'UNVERIFIED_BASELINE',fileSha512:binarySha512,codeSha512:binarySha512}]},{id:'audit3',at:now,stage:'B',check:'MODULE_SNAPSHOT',status:'REJECTED',reason:'INTEGRITY_SNAPSHOT_STALE',snapshotId:'snapshot2',batchCount:2,snapshotReceivedBatches:1,snapshotStatus:'TIMED_OUT',snapshotReasons:['REQUIRED_MODULE_MISSING'],strictPolicyRevision:0,totalModules:24,measuredModules:16,complete:false,truncated:true},{id:'audit4',at:now,stage:'B',check:'MODULE_INVENTORY',status:'REJECTED',reason:'KNOWN_MODULE_CODE_MISMATCH',modules:[{name:'kernel32.dll',status:'MATCH_LOCAL_FILE',codeStatus:'MATCH_LOCAL_FILE',serverComparison:'REGISTERED_BASELINE_MISMATCH',fileSha512:binarySha512,fileCrc64:binaryCrc64,codeSha512:binarySha512,codeCrc64:binaryCrc64,expectedCodeSha512:binarySha512,expectedCodeCrc64:binaryCrc64,exportTableStatus:'MEASURED',exportTableSha512:changedEatSha512,exportTableCrc64:changedEatCrc64,expectedExportTableSha512:eatSha512,expectedExportTableCrc64:eatCrc64,exportTableVerified:false}]}];
integrityReports[1].modules.push({name:'unknown',status:'READ_ERROR'},{name:'unknown',status:'FILE_UNAVAILABLE'});
Object.assign(integrityReports[0],{hashVersion:3,expectedFileXxh3_128:xxh3_128,observedFileXxh3_128:xxh3_128,expectedFileBlake3:blake3,observedFileBlake3:blake3,expectedXxh3_128:xxh3_128,observedXxh3_128:otherXxh3_128,expectedBlake3:blake3,observedBlake3:otherBlake3,extendedHashesVerified:false});
Object.assign(integrityReports[3].modules[0],{...extendedBaseline,hashVersion:3,expectedFileXxh3_128:xxh3_128,expectedFileBlake3:blake3,expectedCodeXxh3_128:xxh3_128,expectedCodeBlake3:blake3,expectedExportTableXxh3_128:xxh3_128,expectedExportTableBlake3:blake3,exportTableXxh3_128:otherXxh3_128,exportTableBlake3:otherBlake3,fileExtendedVerified:true,codeExtendedVerified:true,exportTableExtendedVerified:false,extendedHashesVerified:false});
w.fetch=async(url,options={})=>{
 const method=options.method||'GET',body=typeof options.body==='string'?JSON.parse(options.body):options.body||null;requests.push({url,method,body,headers:options.headers,credentials:options.credentials,csrf:options.headers?.['X-CSRF-Token']});let data;
 if(url==='/api/session')data={ok:true,role:'admin',csrf:'DOM_CSRF',expiresAt:now+600000};
 else if(url==='/api/system')data={ok:true,system:{webAdminVersion:'5.0.1'}};
 else if(url.startsWith('/api/audit?'))data={ok:true,events:[{type:'TEST_EVENT',time:now,detail:auditDetail}]};
 else if(url.startsWith('/api/notifications?'))data={ok:true,summary:{unread:0,critical:0}};
 else if(url==='/api/desktop/products'){assert.equal(method,'GET');data={ok:true,version:2,products,channels:licensedProducts.ListChannels()};}
 else if(url.startsWith('/api/desktop/members?'))data={version:1,revision:0,items:[{...memberRow,counts:{licenses:1,launchers:0,flows:0,devices:0,integrity:integrityReports.length,incidents:0}}],totalCount:1,page:1,pageSize:20};
 else if(url.startsWith('/api/desktop/members/')){
   const parsed=new URL(url,'https://fixture.invalid'),id=parsed.pathname.split('/').at(-1),categoryName=parsed.searchParams.get('category')||'all';
   assert.equal(method,'GET');assert.equal(id,memberId,'diagnostic fixtures must use the explicitly selected member');assert.equal(parsed.searchParams.get('scope'),'MATCH');
   const part=items=>({items,totalCount:items.length,page:1,pageSize:20});
   const categories={licenses:part([{...rows[0],memberId,memberDisplayName:memberRow.displayName,assignmentOrigin:'DIRECT'}]),launchers:part([]),flows:part([]),devices:part([]),integrity:part(integrityReports.map(row=>({...row,memberId,memberDisplayName:memberRow.displayName,assignmentOrigin:'DIRECT'}))),incidents:part([])};
   data={version:1,revision:0,member:{...memberRow},categories:categoryName==='all'?categories:{[categoryName]:categories[categoryName]}};
 }
 else if(url==='/api/desktop/bootstrap/integrity-reports')data={ok:true,items:integrityReports};
 else if(url==='/api/desktop/bootstrap/integrity-policy'){
   if(method==='POST'){assert.equal(options.headers['X-CSRF-Token'],'DOM_CSRF');assert.equal(options.credentials,'same-origin');assert.equal(typeof body.enabled,'boolean');assert.equal(typeof body.requireExtendedHashes,'boolean');assert.ok(Array.isArray(body.requiredModules));if(body.enabled&&body.requiredModules.some(name=>!moduleBaselines.some(b=>b.name.toLowerCase()===name&&b.exportTableStatus==='MEASURED'&&(!body.requireExtendedHashes||Object.keys(extendedBaseline).every(key=>b[key])))))return {ok:false,status:409,text:async()=>JSON.stringify({ok:false,error:'INTEGRITY_POLICY_BASELINE_MISSING'})};integrityPolicy={...integrityPolicy,...body,revision:integrityPolicy.revision+1,updatedAt:now,actor:'admin'};}data={ok:true,policy:policyView()};
 }
 else if(url==='/api/desktop/bootstrap/module-baselines')data={ok:true,items:moduleBaselines};
 else if(url.startsWith('/api/desktop/bootstrap/module-baselines?')){assert.equal(method,'POST');assert.ok(body instanceof w.File);assert.equal(options.headers['X-CSRF-Token'],'DOM_CSRF');const name=new URL(url,'https://fixture.invalid').searchParams.get('fileName');const baseline={name,fileSha512:binarySha512,fileCrc64:binaryCrc64,codeSha512:binarySha512,codeCrc64:binaryCrc64,exportTableStatus:'MEASURED',exportTableSha512:eatSha512,exportTableCrc64:eatCrc64,...extendedBaseline,createdAt:now,label:'fixture'},existing=moduleBaselines.find(b=>b.name===name&&b.fileSha512===baseline.fileSha512);if(existing)Object.assign(existing,baseline);else moduleBaselines.push(baseline);data={ok:true,baseline:{name}};}
 else if(url==='/api/desktop/machines')data={ok:true,items:rows.filter(row=>row.machineId).map(row=>({machineId:row.machineId,blocked:row.machineBlocked,source:row.machinePolicy?.source||'NONE',reason:row.machinePolicy?.reason||'',changedAt:now}))};
 else if(url==='/api/desktop/bootstrap/security-authority'){
   if(method==='POST'){assert.equal(body.expectedRevision,securityPolicy.revision);securityPolicy={...securityPolicy,...body,revision:securityPolicy.revision+1};delete securityPolicy.expectedRevision;delete securityPolicy.expectedOperationsRevision;securityOps.revision++;}
   data=securityView();
 }
 else if(url==='/api/desktop/bootstrap/security-authority/preview')data={ok:true,preview:{readOnly:true,baseRevision:securityPolicy.revision,operationsRevision:securityOps.revision,eligible:true,releases:[],runtimeCompatibility:'RECENT_OBSERVATIONS_ONLY_NOT_OFFLINE_PC_PROOF'}};
 else if(url==='/api/desktop/bootstrap/security-operations')data={ok:true,operations:securityOps,active:{A:artifacts.A?.id||'',B:artifacts.B?.id||'',O:''},candidates:candidates.map(a=>({...a,active:artifacts[a.component]?.id===a.id}))};
 else if(url==='/api/desktop/bootstrap/security-operations/activation')data={ok:true,status:{allEnabled:false,serverEnabled:false,baselineEnabled:false}};
 else if(url==='/api/desktop/bootstrap/security-operations/preview-pair')data={ok:true,preview:{...body,eligible:true,policyRevision:securityPolicy.revision,operationsRevision:securityOps.revision}};
 else if(url==='/api/desktop/bootstrap/security-operations/activate'){
   assert.equal(method,'POST');assert.equal(options.headers['X-CSRF-Token'],'DOM_CSRF');assert.equal(body.expectedRevision,securityOps.revision);assert.equal(body.expectedPolicyRevision,securityPolicy.revision);artifacts.A=candidates.find(x=>x.id===body.aId);artifacts.B=candidates.find(x=>x.id===body.bId);assert.ok(artifacts.A&&artifacts.B);securityOps.revision++;data={ok:true};
 }
 else if(url==='/api/desktop/bootstrap')data={ok:true,bootstrap:{artifacts:{...artifacts},launchers:[...launchers],sessions:bootstrapSessions.map(row=>({...row})),practiceDriverReference,limits:{maxArtifactBytes:67108864},serverTime:now}};
 else if(url==='/api/desktop/bootstrap/practice-driver-reference'){
   assert.equal(method,'POST');assert.equal(options.headers['X-CSRF-Token'],'DOM_CSRF');assert.equal(options.credentials,'same-origin');
   assert.deepEqual(Object.keys(body).sort(),['expectedRevision','sha256']);assert.match(body.sha256,/^[a-f0-9]{64}$/);
   assert.equal(body.expectedRevision,practiceDriverReference?.revision||0);
   practiceDriverReference={sha256:body.sha256,revision:body.expectedRevision+1,updatedAt:now};data={ok:true,practiceDriverReference};
 }
 else if(url.startsWith('/api/desktop/bootstrap/artifacts?')){
   assert.equal(method,'POST');assert.ok(body instanceof w.File);assert.equal(options.headers['Content-Type'],'application/octet-stream');assert.equal(options.credentials,'same-origin');
   if(uploadFail){uploadFail=false;throw new TypeError('upload interrupted');}
   const params=new URL(url,'https://fixture.invalid').searchParams,component=params.get('component');assert.ok(['A','B','O'].includes(component));assert.equal(params.get('fileName'),component+'.exe');
   const artifact={id:'ART_'+component,component,version:params.get('version'),sha512:(component==='A'?'a':component==='B'?'b':'c').repeat(128),crc64:binaryCrc64,size:body.size,createdAt:now};candidates.push(artifact);data={ok:true,artifact,disposition:'CANDIDATE',activeUnchanged:true};
 }else if(url==='/api/desktop/bootstrap/launchers'){
   assert.equal(method,'POST');assert.match(body.requestId,/^[\w-]{16,}$/);if(launcherFail){launcherFail=false;throw new TypeError('launcher response interrupted');}
   launchers.push({id:launcherId,label:body.label,issuedAt:now,expiresAt:now+86400000,status:'AVAILABLE',downloadName:launcherName});data={ok:true,launcherId,downloadName:launcherName,expiresAt:now+86400000,downloadUrl:'/api/desktop/bootstrap/launchers/'+launcherId+'/download'};
 }else if(url==='/api/desktop/bootstrap/launchers/'+launcherId+'/download'){
   assert.equal(method,'GET');assert.equal(options.credentials,'same-origin');return {ok:true,status:200,headers:{get:name=>name==='Content-Disposition'?'attachment; filename=\"'+downloadHeaderName+'\"':null},blob:async()=>new Blob(['MZ_PROVISIONED_A_FIXTURE'])};
 }else if(url==='/api/desktop/bootstrap/sessions/DS_test/revoke'){
   assert.equal(method,'POST');assert.ok(body.reason.length>=3);bootstrapSessions[0].status='REVOKED';data={ok:true};
 }
 else if(url.startsWith('/api/desktop/machines/')){
   assert.equal(method,'POST');assert.match(body.requestId,/^[\w-]{8,80}$/);assert.ok(body.reason.length>=3);assert.equal(options.headers['X-CSRF-Token'],'DOM_CSRF');
   const parts=url.split('/'),id=parts.at(-2),action=parts.at(-1);assert.equal(id,machineId);assert.equal(action,'unblock');
   const policy={machineId:id,blocked:action==='block',reason:body.reason,changedAt:now,changedBy:'admin',revision:1};for(const row of rows.filter(row=>row.machineId===id)){row.machineBlocked=policy.blocked;row.machinePolicy=policy;}data={ok:true,machine:policy,revision:1,serverTime:now};
 }
 else if(url.startsWith('/api/search?'))data={ok:true,results:[]};
 else if(url==='/api/desktop/workspace/summary')data={asOf:now,versions:[],recentRequestFailures:[]};
 else if(url==='/api/desktop/workspace/jobs'&&method==='GET')data={items:[]};
 else if(url==='/api/desktop/workspace/storage')data={asOf:now,items:[],bytes:0};
 else if(url==='/api/desktop/workspace/jobs/preview'){assert.equal(method,'POST');licensedProducts.Require(body.productId);data={planId:'a'.repeat(48),count:body.count,items:[{productId:body.productId}],requiresExplicitCommit:true};}
 else if(url.startsWith('/api/desktop/workspace/licenses?')||url.startsWith('/api/desktop/licenses?')){const params=new URL(url,'https://fixture.invalid').searchParams,q=params.get('q')||'',status=params.get('status');assert.ok(status===null||['AVAILABLE','USED','REVOKED','EXPIRED'].includes(status),'The API does not accept the UI-only ALL filter');const filtered=rows.filter(x=>(!status||x.status===status)&&[x.id,x.label,x.deviceName].join(' ').includes(q)),pageSize=25,pages=Math.max(1,Math.ceil(filtered.length/pageSize)),page=Math.min(Number(params.get('page'))||0,pages-1);data={ok:true,items:filtered.slice(page*pageSize,(page+1)*pageSize),pageSize,pages,page,filteredCount:filtered.length,counts:Object.fromEntries(['AVAILABLE','USED','REVOKED','EXPIRED'].map(status=>[status,rows.filter(row=>row.status===status).length])),totalCount:rows.length,revision:1,serverTime:now};}
 else if(url==='/api/desktop/licenses'&&method==='POST'){
   assert.equal(body.requestVersion,2);const product=licensedProducts.Require(body.productId);assert.equal(Object.hasOwn(body,'productCategory'),false);if(issueFail){issueFail=false;throw new TypeError('network interrupted');}
   assert.equal('expiresAt' in body,false);assert.equal('validDays' in body,false);assert.match(body.requestId,/^[\w-]{16,}$/);if(!rows.some(row=>row.id===issuedId))rows.push({id:issuedId,label:body.label,...licensedProducts.Projection({productId:product.id}),status:'AVAILABLE',issuedAt:now,expiresAt:0,consumed:false});data={ok:true,license:{id:issuedId,label:body.label,...licensedProducts.Projection({productId:product.id})},licenseKey:key};
 }else if(method==='GET'&&/^\/api\/desktop\/(?:workspace\/)?licenses\/[^/]+$/.test(url)){
   const parsed=new URL(url,'https://fixture.invalid'),id=decodeURIComponent(parsed.pathname.split('/').at(-1)),row=rows.find(row=>row.id===id);if(parsed.search){assert.equal(parsed.searchParams.get('scope'),'MATCH');assert.equal(parsed.searchParams.get('memberId'),memberId);}assert.ok(row,'detail must use an existing raw ID');data={ok:true,license:{...row},metadata:{revision:0,note:'',tags:[]},timeline:[],flows:[],...(detailMembership?{membership:{...detailMembership}}:{})};
 }else if(url.endsWith('/revoke')&&method==='POST'){assert.equal(body.requestVersion,2);assert.match(body.requestId,/^[\w-]{16,}$/);assert.ok(body.reason.length>=3);const id=decodeURIComponent(url.split('/').at(-2)),row=rows.find(item=>item.id===id);if(row)row.status='REVOKED';if(revokeFail){revokeFail=false;throw new TypeError('revoke response lost');}data={ok:true,license:{id,status:'REVOKED'}};}
 else if(url.endsWith('/reissue')&&method==='POST'){assert.equal(body.requestVersion,2);licensedProducts.Require(body.productId);assert.equal('expiresAt' in body,false);assert.equal('validDays' in body,false);assert.ok(body.reason.length>=3);assert.match(body.requestId,/^[\w-]{16,}$/);data={ok:true,license:{id:'REPLACEMENT_ID',...licensedProducts.Projection(body)},licenseKey:key};}
 else throw Error('Unexpected endpoint: '+method+' '+url);
 return {ok:true,status:200,text:async()=>JSON.stringify(data)};
};
for(const match of html.matchAll(/<script src="\/((?:scripts\/[^\/]+\/)?spacex\.admin[^?"]+)\?/g))new vm.Script(fs.readFileSync(path.join(root,'public',match[1]),'utf8'),{filename:match[1]}).runInContext(dom.getInternalVMContext());
async function waitFor(predicate,label,timeout=3000){
 const until=Date.now()+timeout;
 while(Date.now()<until){if(predicate())return;await new Promise(resolve=>setTimeout(resolve,10));}
 throw Error('DOM wait timeout: '+label+'; modal='+w.document.querySelector('#modal-title').textContent+'; toast='+w.document.querySelector('#toast').textContent+'; errors='+errors.join('; '));
}
const shown=selector=>!!w.document.querySelector(selector);
const contentText=()=>w.document.querySelector('#content').textContent;
const actionIdle=()=>!vm.runInContext('desktopLicenseActionPending || rendering',dom.getInternalVMContext());
const modalClosed=()=>w.document.querySelector('#modal').classList.contains('hidden');
// Poll timers are controlled by this fixture. Advance panel freshness explicitly
// when changing the fake server, while retaining the production 10-second cache.
async function refreshRemotePanels(){
 w.desktopInvalidatePanels();
 await w.renderCurrent(true);
 await waitFor(()=>vm.runInContext('[...desktopPanels.values()].every(entry=>!entry.pending)',dom.getInternalVMContext()),'remote panel responses');
 await w.renderCurrent(true);
}
async function closeModal(refresh=true){w.document.querySelector('#modal-confirm').click();await waitFor(()=>modalClosed()&&actionIdle(),'modal close and action completion');if(refresh){await waitFor(()=>vm.runInContext('[...desktopPanels.values()].every(entry=>!entry.pending)',dom.getInternalVMContext()),'post-action panel refresh');await w.renderCurrent(true);}}

function field(name,value){const input=w.document.querySelector(`[data-modal-field="${name}"]`);assert.ok(input,name);input.value=value;return input;}
function selectProduct(id){const product=licensedProducts.Require(id);field('productCategory',product.category).dispatchEvent(new w.Event('change',{bubbles:true}));field('productId',id).dispatchEvent(new w.Event('change',{bubbles:true}));}

async function selectDesktopTab(tab){
 w.document.querySelector('#desktop-tab-'+tab).click();
 await waitFor(()=>!w.document.querySelector('#desktop-tabpanel-'+tab).hidden&&actionIdle(),'workspace '+tab);
 await waitFor(()=>vm.runInContext('[...desktopPanels.values()].every(entry=>!entry.pending)',dom.getInternalVMContext()),'workspace panel responses '+tab);
 await w.renderCurrent(true);
}
async function openMemberLicenses(id=memberId){
 await selectDesktopTab('members');
 if(vm.runInContext('desktopMemberSelectedId',dom.getInternalVMContext())!==id){
  if(shown('#desktop-match-dialog')){w.document.querySelector('#modal-confirm').click();await waitFor(()=>!shown('#desktop-member-workspace')&&actionIdle(),'member list before scoped license');}
  const open=w.document.querySelector('[data-member-action="open-detail"][data-member-id="'+id+'"]');assert.ok(open,'scoped member selection');open.click();
  await waitFor(()=>w.document.querySelector('#desktop-member-workspace')?.dataset.memberWorkspaceId===id&&actionIdle(),'selected member license context');
 }
 w.document.querySelector('[data-member-action="category"][data-member-category="licenses"]').click();
 await waitFor(()=>w.document.querySelector('[data-member-category="licenses"]')?.getAttribute('aria-current')==='page'&&actionIdle(),'member license category');
 await waitFor(()=>vm.runInContext('[...desktopPanels.values()].every(entry=>!entry.pending)',dom.getInternalVMContext()),'member license context response');await w.renderCurrent(true);
}
async function openMemberIntegrity(){
 await selectDesktopTab('members');
 if(!shown('#desktop-member-workspace')){const open=w.document.querySelector('[data-member-action="open-detail"][data-member-id="'+memberId+'"]');assert.ok(open,'integrity member open');open.click();await waitFor(()=>shown('[data-member-action="category"][data-member-category="integrity"]')&&actionIdle(),'explicit member detail');}
 const category=w.document.querySelector('[data-member-action="category"][data-member-category="integrity"]');
 assert.ok(category,'member integrity category');category.click();
 await waitFor(()=>shown('[data-desktop-key="member-report-audit4"]')&&actionIdle(),'member-scoped integrity records');
}
(async()=>{try{
 await waitFor(()=>shown('#desktop-tab-members')&&actionIdle(),'initial member workspace');
 assert.equal(w.document.querySelector('#desktop-tabpanel-members').hidden,false);
 assert.equal(w.document.querySelector('#desktop-tab-members').getAttribute('aria-selected'),'true');
 assert.equal(requests.some(row=>row.url.startsWith('/api/desktop/workspace/licenses?')||row.url==='/api/desktop/bootstrap'||row.url==='/api/desktop/machines'),false,'member view does not fetch hidden global lists');
 w.document.querySelector('#desktop-tab-licenses').click();
 await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===25&&actionIdle(),'initial license inventory');
 assert.equal(w.document.querySelector('#app').classList.contains('hidden'),false);
 assert.equal(w.document.querySelector('#page-title').textContent,'회원 · 프로그램');
 assert.equal(new URL(requests.find(r=>r.url.startsWith('/api/desktop/workspace/licenses?')).url,'https://fixture.invalid').searchParams.has('status'),false);
 w.openPalette();w.document.querySelector('#palette-input').value='고객';await w.runPaletteSearch('고객');w.closePalette();
 const paletteRequest=requests.filter(r=>r.url.startsWith('/api/desktop/workspace/licenses?')).at(-1);assert.equal(new URL(paletteRequest.url,'https://fixture.invalid').searchParams.has('status'),false);
 // First distribution loading must keep the page at the user's numeric position.
 // The only visible disclosure while bootstrap is loading is the PC diagnostics.
 // Give that real DOM node geometry that moves down when the new cards arrive;
 // applying its usual anchor correction here would incorrectly scroll to 594.
 const initialDistributionFetch=w.fetch;let finishInitialDistribution=null;
 w.fetch=(url,options)=>url==='/api/desktop/bootstrap'?new Promise(resolve=>{finishInitialDistribution=()=>resolve(initialDistributionFetch(url,options));}):initialDistributionFetch(url,options);
 w.document.querySelector('#desktop-tab-distribution').click();
 await waitFor(()=>finishInitialDistribution!==null&&!w.document.querySelector('#desktop-tabpanel-distribution').hidden&&actionIdle(),'initial distribution loading');
 const initialContent=w.document.querySelector('#content'),initialDiagnostics=w.document.querySelector('[data-desktop-key="distribution-machine-diagnostics"]');
 initialContent.scrollTop=0;
 initialContent.getBoundingClientRect=()=>({top:0,bottom:800,height:800});
 initialDiagnostics.getBoundingClientRect=()=>{const top=(shown('#desktop-bootstrap-panel')?594:0)-initialContent.scrollTop;return {top,bottom:top+48,height:48};};
 finishInitialDistribution();await waitFor(()=>vm.runInContext('desktopPanels.get("bootstrap")?.pending===false',dom.getInternalVMContext()),'initial bootstrap response');await w.renderCurrent(true);
 await waitFor(()=>shown('#desktop-bootstrap-panel')&&actionIdle(),'initial distribution cards');
 assert.equal(initialContent.scrollTop,0,'first loading-to-ready insertion must not follow the lower diagnostic anchor');
 delete initialContent.getBoundingClientRect;delete initialDiagnostics.getBoundingClientRect;w.fetch=initialDistributionFetch;
 await selectDesktopTab('distribution');
 assert.equal(w.document.querySelector('#desktop-tabpanel-licenses').hidden,true);
 assert.equal(w.document.querySelectorAll('#desktop-bootstrap-artifacts .desktop-role-card').length,3);
 const practiceCard=w.document.querySelector('#desktop-practice-driver');
 assert.equal(practiceCard.previousElementSibling.dataset.desktopKey,'distribution-active-artifacts');
 assert.match(practiceCard.textContent,/SpaceXPractice\.sys/);
 assert.match(practiceCard.textContent,/기준 미등록/);
 const demoDriver=Buffer.from('Fixture bytes for SHA-256 comparison.');
 const demoSha256=crypto.createHash('sha256').update(demoDriver).digest('hex');
 const openPracticeModal=async(action,input)=>{
   w.document.querySelector(`[data-desktop-action="practice-driver-${action}"]`).click();
   await waitFor(()=>shown(input)&&!modalClosed(),'practice driver '+action);
   return w.document.querySelector(input);
 };
 const comparisonStatus=()=>w.document.querySelector('#desktop-practice-driver-compare-status').textContent;
 const compareFile=async(input,name,bytes,status)=>{
   const file=new w.File([bytes],name);
   Object.defineProperty(file,'arrayBuffer',{value:async()=>bytes});
   Object.defineProperty(input,'files',{value:[file],configurable:true});
   input.dispatchEvent(new w.Event('change'));
   w.document.querySelector('#modal-confirm').click();
   await waitFor(()=>comparisonStatus()===status,'practice driver '+status);
 };
 const beforeUnregisteredComparison=requests.length;
 const unregisteredFile=await openPracticeModal('compare','#desktop-practice-driver-file');
 await compareFile(unregisteredFile,'SpaceXPractice.sys',demoDriver,'비교 기준 미등록');
 assert.match(w.document.querySelector('#desktop-practice-driver-computed').textContent,new RegExp(demoSha256));
 assert.equal(requests.length,beforeUnregisteredComparison,'file and computed digest stay in browser');
 w.document.querySelector('#modal-cancel').click();await waitFor(()=>modalClosed()&&actionIdle(),'practice comparison closed');

 const digestField=await openPracticeModal('reference','#desktop-practice-driver-sha256');
 digestField.value='xyz';const beforeInvalidReference=requests.length;
 w.document.querySelector('#modal-confirm').click();
 assert.match(w.document.querySelector('#desktop-practice-driver-reference-status').textContent,/64자리/);
 assert.equal(requests.length,beforeInvalidReference);
 digestField.value=demoSha256.toUpperCase();
 await closeModal();
 assert.equal(practiceDriverReference.sha256,demoSha256);
 assert.match(w.document.querySelector('#desktop-practice-driver').textContent,/기준 등록됨/);
 assert.match(w.document.querySelector('#desktop-practice-driver').textContent,new RegExp(demoSha256));
 const beforeComparisons=requests.length;
 const localFile=await openPracticeModal('compare','#desktop-practice-driver-file');
 await compareFile(localFile,'SpaceXPractice.sys',demoDriver,'SHA-256 일치');
 await compareFile(localFile,'SpaceXPractice.sys',Buffer.from('Different fixture bytes.'),'SHA-256 불일치');
 await compareFile(localFile,'Other.sys',demoDriver,'비어 있지 않은 4 MiB 이하의 SpaceXPractice.sys 파일을 선택해주세요.');
 assert.equal(w.document.querySelector('#desktop-practice-driver-computed').hidden,true);
 assert.equal(requests.length,beforeComparisons,'comparison sends no file or digest request');
 w.document.querySelector('#modal-cancel').click();await waitFor(()=>modalClosed()&&actionIdle(),'practice comparison closed');
 console.log('PASS DOM model: SpaceXPractice reference saved separately, local SHA-256 comparisons fully offline');
 assert.equal(w.document.querySelector('[data-desktop-action="main-registration"]'),null);
 assert.equal(typeof w.showDesktopMainRegistration,'undefined');
 assert.equal(w.document.querySelectorAll('#desktop-bootstrap-artifacts [data-desktop-action="artifact-upload"]').length,3);
 for(const component of ['A','B','O'])assert.equal(w.document.querySelectorAll(`#desktop-bootstrap-artifacts [data-desktop-action="artifact-upload"][data-component="${component}"]`).length,1);
 assert.equal(w.document.querySelectorAll('#desktop-launcher-create').length,1);
 assert.match(w.document.querySelector('#desktop-bootstrap-panel').textContent,/A \/ B \/ O 실행 파일 배포/);
 assert.equal(w.document.querySelector('[data-desktop-action="executable-protection"]').textContent,'패킹 · 암호화 · 난독화');
 assert.equal(w.document.querySelector('#nav [data-view="releases"]'),null);
 const protectionOpen=w.showDesktopExecutableProtection;let protectionRoutes=0;
 w.showDesktopExecutableProtection=async()=>{protectionRoutes++;};
 w.document.querySelector('[data-desktop-action="executable-protection"]').click();
 await waitFor(()=>protectionRoutes===1&&actionIdle(),'separate executable protection action');
 w.showDesktopExecutableProtection=protectionOpen;
 assert.equal(shown('#desktop-deploy-wizard'),false);
 // Register through the restored A/B/O rows; uploading candidates never publishes.
 assert.equal(w.document.querySelector('#desktop-connect-profile'),null);
 assert.equal(w.document.querySelector('#desktop-launcher-create').disabled,true);
 assert.match(w.document.querySelector('#desktop-bootstrap-sessions').textContent,/000/);assert.doesNotMatch(w.document.querySelector('#desktop-bootstrap-sessions').textContent,/DL_|FLOW_|DA_/);
 assert.match(w.document.querySelector('#desktop-bootstrap-sessions').textContent,/사용됨/);
 assert.ok(!requests.some(r=>r.url==='/api/desktop/connect-profile'));
 for(const component of ['A','B']){
   w.document.querySelector(`[data-desktop-action="artifact-upload"][data-component="${component}"]`).click();await waitFor(()=>shown('#desktop-artifact-file')&&!modalClosed(),component+' upload form');
   const fileInput=w.document.querySelector('#desktop-artifact-file'),file=new w.File(['MZ_'+component],component+'.exe',{type:'application/octet-stream'});Object.defineProperty(fileInput,'files',{value:[file]});field('version','1.0.83');
   if(component==='A'){
     uploadFail=true;w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-artifact-status').textContent.includes('interrupted'),'upload retry retains form');
     assert.equal(w.document.querySelector('#desktop-artifact-file'),fileInput);assert.equal(fileInput.files[0],file);assert.equal(field('version','1.0.83').value,'1.0.83');
     const beforeRefresh=requests.length;await w.renderCurrent(true);assert.equal(requests.length,beforeRefresh);assert.equal(w.document.querySelector('#desktop-artifact-file'),fileInput);
   }
   w.document.querySelector('#modal-confirm').click();await waitFor(()=>modalClosed()&&actionIdle(),component+' upload complete');
   assert.equal(w.document.querySelector('#desktop-launcher-create').disabled,true,'Candidates do not become active on upload');
 }
 w.document.querySelector('[data-desktop-action="security-operations"]').click();await waitFor(()=>shown('#desktop-security-root'),'security operations modal');
 const securityAction=name=>w.document.querySelector(`[data-security-action="${name}"]`).click();
 const beforePremature=requests.length;assert.equal(w.document.querySelector('#sec-policy-apply').disabled,true);securityAction('save-policy');assert.equal(requests.length,beforePremature);
 securityAction('preview-policy');await waitFor(()=>w.document.querySelector('#sec-policy-preview').textContent.includes('readOnly'),'read-only preview');
 w.document.querySelector('#sec-fresh').value='44000';w.document.querySelector('#sec-fresh').dispatchEvent(new w.Event('input',{bubbles:true}));const beforeChanged=requests.length;assert.equal(w.document.querySelector('#sec-policy-apply').disabled,true);securityAction('save-policy');assert.match(w.document.querySelector('#sec-policy-readiness').textContent,/미리보기/);assert.equal(requests.length,beforeChanged);
 securityAction('preview-policy');await waitFor(()=>w.document.querySelector('#security-status').textContent.includes('정책 검사를 통과'),'new policy preview');
 securityAction('save-policy');await waitFor(()=>w.document.querySelector('#security-status').textContent.includes('서버에 반영'),'server policy save');
 const beforePair=requests.length;assert.equal(w.document.querySelector('[data-security-action="activate"]').disabled,true);securityAction('activate');assert.match(w.document.querySelector('#sec-pair-status').textContent,/먼저 검증/);assert.equal(requests.length,beforePair);
 for(const component of ['A','B']){const select=w.document.querySelector('#sec-'+component.toLowerCase());select.value='ART_'+component;select.dispatchEvent(new w.Event('change',{bubbles:true}));}
 securityAction('preview-pair');await waitFor(()=>w.document.querySelector('#sec-pair-preview').textContent.includes('eligible'),'pair preview');
 securityAction('activate');await waitFor(()=>w.document.querySelector('#security-status').textContent.includes('서버에 반영'),'pair activate');
 await closeModal();await w.renderCurrent();assert.equal(w.document.querySelector('#desktop-security-root')?.childElementCount||0,0);
 console.log('PASS DOM model: candidates are not active; policy/pair preview requirements; server-only operation requests; close cleanup');
 await waitFor(()=>w.document.querySelector('#desktop-launcher-create')?.disabled===false,'active A/B refreshed after publication');
 assert.equal(w.document.querySelector('#desktop-launcher-create').disabled,false);
 assert.match(w.document.querySelector('#desktop-bootstrap-artifacts').textContent,/a{64}/);assert.match(w.document.querySelector('#desktop-bootstrap-artifacts').textContent,/b{64}/);assert.match(w.document.querySelector('#desktop-bootstrap-artifacts').textContent,/CRC64/);assert.ok(w.document.querySelector('#desktop-bootstrap-artifacts').textContent.includes(binaryCrc64));
 launcherFail=true;w.document.querySelector('#desktop-launcher-create').click();await waitFor(()=>shown('[data-modal-field="label"]')&&!modalClosed(),'A issue form');field('label','<고객 A>');w.document.querySelector('#modal-confirm').click();await waitFor(()=>modalClosed()&&actionIdle()&&!launcherFail,'failed A response');
 const failedLauncher=requests.filter(r=>r.url==='/api/desktop/bootstrap/launchers').at(-1);
 w.document.querySelector('#desktop-launcher-create').click();await waitFor(()=>!modalClosed()&&w.document.querySelector('#modal-title').textContent.includes('이전 A'),'A retry confirmation');w.document.querySelector('#modal-confirm').click();await waitFor(()=>shown('#desktop-launcher-download'),'A receipt');
 const retriedLauncher=requests.filter(r=>r.url==='/api/desktop/bootstrap/launchers').at(-1);assert.equal(retriedLauncher.body.requestId,failedLauncher.body.requestId);
 w.document.querySelector('#desktop-launcher-download').click();await waitFor(()=>downloadedBlob&&downloadedName,'random-name provisioned A download with strict name/header checks');assert.equal(downloadedName,launcherName);assert.match(downloadedName,/^[a-f0-9]{32}\.exe$/);assert.equal(await downloadedBlob.text(),'MZ_PROVISIONED_A_FIXTURE');await closeModal();
 await waitFor(()=>w.document.querySelector('#desktop-bootstrap-launchers')?.textContent.includes('<고객 A>'),'issued A record refresh');assert.equal(w.document.querySelector('#desktop-bootstrap-launchers 고객'),null);
 w.document.querySelector('[data-desktop-action="session-revoke"]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'flow revoke form');field('reason','관리자 실행 종료');await closeModal();await waitFor(()=>w.document.querySelector('#desktop-bootstrap-sessions')?.textContent.includes('폐기됨'),'session revoke refresh');
 assert.equal(w.document.querySelectorAll('#nav [data-view^="member-"]').length,0);
 for(const view of ['clients','licenses','qrauth','clientbiometrics','buildsessions','support','reinstallblocks'])assert.equal(w.document.querySelector(`#nav [data-view="${view}"]`),null);
 for(const view of ['servers','security','audit','reports','sessions','backups','health','system'])assert.ok(w.document.querySelector(`#nav [data-view="${view}"]`));
 await selectDesktopTab('licenses');
 assert.equal(w.document.querySelectorAll('#desktop-license-records tbody tr').length,25);
 assert.equal(w.document.querySelectorAll('#desktop-license-records img,#desktop-license-records script').length,0);
 assert.match(w.document.querySelector('#desktop-license-records').textContent,/<img src=x onerror=bad\(\)>/);
 assert.ok(!w.document.querySelector('[data-desktop-action="reset"],[data-desktop-action="unbind"]'));
 w.document.querySelector('[data-desktop-page="1"]').click();await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===3&&actionIdle(),'second license page');assert.equal(w.document.querySelectorAll('#desktop-license-records tbody tr').length,3);
 w.document.querySelector('[data-desktop-status="USED"]').click();await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===1&&actionIdle(),'used status filter');assert.equal(w.document.querySelectorAll('#desktop-license-records tbody tr').length,1);
 // Status cards always use global server counts, including under a status filter.
 assert.equal(w.document.querySelector('[data-desktop-status="AVAILABLE"] strong').textContent,'27');
 w.document.querySelector('[data-desktop-status="AVAILABLE"]').click();await waitFor(()=>w.document.querySelector('#desktop-license-filter')?.value==='AVAILABLE'&&actionIdle(),'available filter');
 assert.equal(w.document.querySelector('[data-desktop-status="USED"] strong').textContent,'1');assert.match(w.document.querySelector('#desktop-license-result-summary').textContent,/필터 적용: 사용 전/);assert.equal(w.document.querySelector('#desktop-license-clear').textContent,'전체 보기');
 // Polling can update data while a selector remains focused. Typed search text
 // remains in its original DOM node until explicitly submitted.
 const filter=w.document.querySelector('#desktop-license-filter');filter.focus();const beforeFocused=requests.length;await w.renderCurrent(true);assert.ok(requests.length>beforeFocused);assert.equal(w.document.querySelector('#desktop-license-filter'),filter);assert.equal(w.document.activeElement,filter);
 const search=w.document.querySelector('#desktop-license-search');search.value='아직 검색하지 않은 입력';search.focus();rows[1].status='USED';await w.renderCurrent(true);
 assert.equal(w.document.querySelector('#desktop-license-search'),search);assert.equal(search.value,'아직 검색하지 않은 입력');assert.equal(w.document.activeElement,search);assert.equal(w.document.querySelector('[data-desktop-status="USED"] strong').textContent,'2');assert.equal(w.document.querySelector('[data-desktop-status="AVAILABLE"] strong').textContent,'26');
 await w.renderCurrent();assert.equal(w.document.querySelector('#desktop-license-search'),search);assert.equal(search.value,'아직 검색하지 않은 입력');assert.equal(w.document.activeElement,search);
 rows[1].status='AVAILABLE';await w.renderCurrent(true);
 // A change during an in-flight poll is queued instead of being dropped. The
 // same native selector survives both requests and keeps the latest selection.
 const beforeQueuedFetch=w.fetch;let finishPoll=null,heldPoll=false;
 w.fetch=(url,options)=>{if(!heldPoll&&url.startsWith('/api/desktop/workspace/licenses?')){heldPoll=true;return new Promise(resolve=>{finishPoll=()=>resolve(beforeQueuedFetch(url,options));});}return beforeQueuedFetch(url,options);};
 filter.focus();const inFlight=w.renderCurrent(true);await waitFor(()=>finishPoll!==null,'held license poll');
 filter.value='USED';filter.dispatchEvent(new w.Event('change',{bubbles:true}));finishPoll();await inFlight;await waitFor(()=>actionIdle()&&w.document.querySelectorAll('#desktop-license-records tbody tr').length===1,'queued filter after poll');w.fetch=beforeQueuedFetch;
 assert.equal(w.document.querySelector('#desktop-license-filter'),filter);assert.equal(w.document.activeElement,filter);assert.equal(filter.value,'USED');
 const selectedOption=filter.options[filter.selectedIndex];await w.renderCurrent(true);assert.equal(filter.options[filter.selectedIndex],selectedOption);assert.equal(filter.value,'USED');
 // An SSE outage starts a bounded polling fallback; reconnect clears it.
 const source=eventSources.at(-1),beforeDisconnect=requests.length;source.onerror();await waitFor(()=>requests.length>beforeDisconnect&&actionIdle(),'SSE fallback initial refresh');
 assert.match(w.document.querySelector('#live-state').textContent,/15초/);const poll=[...intervals.values()].find(timer=>timer.delay===15000);assert.ok(poll);const beforePoll=requests.length;poll.fn();await waitFor(()=>requests.length>beforePoll&&actionIdle(),'SSE fallback timer refresh');
 source.listeners.get('ready')();await waitFor(actionIdle,'SSE reconnect refresh');assert.equal([...intervals.values()].filter(timer=>timer.delay===15000).length,0);
 const beforeActivation=requests.length;source.listeners.get('relay-event')({data:JSON.stringify({type:'desktop_license_activated',time:now,detail:'safe fixture'})});await waitFor(()=>requests.length>beforeActivation&&actionIdle(),'activation event refresh');
 w.document.querySelector('#desktop-license-clear').click();await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===25&&actionIdle(),'clear license filter');
 // Details intentionally have no key re-read; one-use machine locks are automatic.
 const detailRequests=()=>requests.filter(r=>r.method==='GET'&&/^\/api\/desktop\/workspace\/licenses\/[^/]+$/.test(r.url));
 assert.equal(detailRequests().length,0);assert.ok(!w.document.body.textContent.includes(key));
 await selectDesktopTab('modules');assert.equal(w.document.querySelector('#desktop-tabpanel-modules .desktop-integrity-list'),null);assert.equal(requests.some(row=>row.url==='/api/desktop/bootstrap/integrity-reports'),false);await openMemberIntegrity();
 assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/불일치 · 거부/);assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/미등록 기준 · 검증 안 됨/);assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/하드웨어 인증(?:은|이) 아닙니다/);
 await selectDesktopTab('licenses');
 w.document.querySelector('[data-desktop-action="detail"]').click();await waitFor(()=>!modalClosed()&&shown('#desktop-machine-security-title'),'license detail dialog');
 assert.equal(shown('#desktop-detail-key'),false);assert.ok(w.document.querySelector('#modal-body').textContent.includes(machineId));assert.ok(w.document.querySelector('#modal-body').textContent.includes(binarySha512));assert.ok(w.document.querySelector('#modal-body').textContent.includes(binaryCrc64));assert.match(w.document.querySelector('#modal-body').textContent,/현재 인증된 실행은 계속/);assert.equal(w.document.querySelector('#desktop-machine-action').textContent,'이 PC 차단 해제');
 assert.equal(detailRequests().at(-1).url,'/api/desktop/workspace/licenses/DL_000');assert.match(w.document.querySelector('#modal-body').textContent,/제품 미지정/);assert.match(w.document.querySelector('#modal-body').textContent,/사용됨/);await closeModal();
 assert.ok(!w.document.body.textContent.includes(key));assert.ok(!Object.keys(w.localStorage).some(name=>String(w.localStorage.getItem(name)).includes(key)));
 const machineRequests=()=>requests.filter(r=>r.url.startsWith('/api/desktop/machines/'));
 w.document.querySelector('[data-desktop-action="detail"]').click();await waitFor(()=>shown('#desktop-machine-action')&&!modalClosed(),'machine detail for cancelled unblock');w.document.querySelector('#desktop-machine-action').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed()&&w.document.querySelector('#modal-title').textContent==='이 PC 접근 차단 해제','machine unblock confirmation');w.document.querySelector('#modal-cancel').click();await waitFor(()=>modalClosed()&&actionIdle(),'cancel machine unblock');assert.equal(machineRequests().length,0);
 await selectDesktopTab('distribution');
 w.document.querySelector('[data-desktop-machine]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'unblock from machine panel');assert.match(w.document.querySelector('#modal-body').textContent,/사용된 키는 복구되지 않습니다/);field('reason','관리자 확인 후 허용');await closeModal();assert.equal(machineRequests().length,1);assert.equal(machineRequests()[0].url,'/api/desktop/machines/'+machineId+'/unblock');assert.equal(rows[0].status,'USED');assert.equal(rows[0].machineBlocked,false);
 await selectDesktopTab('licenses');
 w.document.querySelector('[data-desktop-action="detail"]').click();await waitFor(()=>shown('#desktop-machine-security-title')&&!modalClosed(),'unblocked detail');assert.equal(shown('#desktop-machine-action'),false);await closeModal();
 // A cached member A link cannot open a license freshly reassigned to member B.
 await openMemberLicenses();
 detailMembership={memberId:'D'.repeat(24)};const beforeWrongMemberModal=w.document.querySelector('#modal-body').innerHTML;
 await assert.rejects(()=>w.showDesktopUnifiedDetail('DL_000',{memberId}),/회원 연결이 변경되었습니다/);
 assert.equal(shown('#desktop-unified-detail'),false);assert.equal(w.document.querySelector('#modal-body').innerHTML,beforeWrongMemberModal);
 for(const projected of [null,{memberId:null}]){detailMembership=projected;await assert.rejects(()=>w.showDesktopUnifiedDetail('DL_000',{memberId}),/회원 연결이 변경되었습니다/);assert.equal(shown('#desktop-unified-detail'),false);}
 // A delayed license response cannot open a member A dialog after selection moved to B.
 detailMembership={memberId};const scopedFetch=w.fetch;let finishScopedDetail=null;
 w.fetch=(url,options)=>url.startsWith('/api/desktop/workspace/licenses/DL_000?scope=MATCH&')?new Promise(resolve=>{finishScopedDetail=()=>resolve(scopedFetch(url,options));}):scopedFetch(url,options);
 const obsoleteScopedDetail=w.showDesktopUnifiedDetail('DL_000',{memberId});await waitFor(()=>finishScopedDetail!==null,'member-scoped license response');
 vm.runInContext('desktopMemberSelectedId='+JSON.stringify('D'.repeat(24)),dom.getInternalVMContext());finishScopedDetail();await obsoleteScopedDetail;w.fetch=scopedFetch;assert.equal(shown('#desktop-unified-detail'),false);vm.runInContext('desktopMemberSelectedId='+JSON.stringify(memberId),dom.getInternalVMContext());
 // Closing the mini window or leaving its category, tab or view invalidates a pending license response.
 for(const exit of ['close','tab','view','category']){
  await openMemberLicenses(memberId);detailMembership={memberId};
  const beforeScopedFetch=w.fetch;let finishScopedExit=null,scopedSettled=false,scopedExitError;
  w.fetch=(url,options)=>url.startsWith('/api/desktop/workspace/licenses/DL_000?scope=MATCH&')?new Promise(resolve=>{finishScopedExit=()=>resolve(beforeScopedFetch(url,options));}):beforeScopedFetch(url,options);
  const pendingScopedExit=w.showDesktopUnifiedDetail('DL_000',{memberId}).then(()=>{scopedSettled=true;},error=>{scopedExitError=error;scopedSettled=true;});
  await waitFor(()=>finishScopedExit!==null,'held scoped license response '+exit);
  if(exit==='close'){w.document.querySelector('#modal-confirm').click();await waitFor(()=>modalClosed()&&actionIdle(),'close mini window');assert.equal(vm.runInContext('desktopMemberSelectedId',dom.getInternalVMContext()),'');}
  else if(exit==='tab')await selectDesktopTab('licenses');
  else if(exit==='view'){w.switchView('system');await w.renderCurrent();}
  else{w.document.querySelector('[data-member-action="category"][data-member-category="integrity"]').click();await waitFor(()=>w.document.querySelector('[data-member-category="integrity"]')?.getAttribute('aria-current')==='page'&&actionIdle(),'leave license category');}
  finishScopedExit();await waitFor(()=>scopedSettled,'obsolete scoped license response '+exit);
  assert.equal(shown('#desktop-unified-detail'),false,'a late '+exit+' response must not open a license dialog');assert.equal(scopedExitError,undefined);await pendingScopedExit;w.fetch=beforeScopedFetch;
  if(exit==='view'){w.switchView('desktop-licenses');await w.renderCurrent();}
 }
 await selectDesktopTab('licenses');
 // Global inventory details remain available without a member scope requirement.
 detailMembership=null;const globalDetail=w.showDesktopUnifiedDetail('DL_000');await waitFor(()=>shown('#desktop-unified-detail')&&!modalClosed(),'unscoped inventory detail');await closeModal();await globalDetail;detailMembership={memberId};
 await selectDesktopTab('modules');assert.equal(w.document.querySelector('#desktop-tabpanel-modules').hidden,false);assert.equal(w.document.querySelector('#desktop-tabpanel-licenses').hidden,true);assert.equal(w.document.querySelector('#desktop-tab-modules').getAttribute('aria-selected'),'true');
 // Baseline publication uses authenticated raw upload, never a client report.
 w.document.querySelector('#desktop-module-baseline-add').click();await waitFor(()=>shown('#desktop-baseline-file')&&!modalClosed(),'module baseline upload');const dllInput=w.document.querySelector('#desktop-baseline-file'),dllFile=new w.File(['MZ_DLL'],'ntdll.dll');Object.defineProperty(dllInput,'files',{value:[new w.File(['MZ_DLL'],'a'.repeat(61)+'.dll')],configurable:true});field('label','Windows test version');const beforeLongUpload=requests.length;w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-baseline-status').textContent.includes('64자 이하'),'baseline DLL basename length limit');assert.equal(requests.length,beforeLongUpload);Object.defineProperty(dllInput,'files',{value:[dllFile],configurable:true});await closeModal();assert.ok(requests.some(r=>r.url.startsWith('/api/desktop/bootstrap/module-baselines?')&&r.csrf==='DOM_CSRF'));
 const longLegacyDll='a'.repeat(61)+'.dll';assert.match(w.desktopIntegrityPolicyMarkup({...policyView(),requiredModules:[longLegacyDll],unsupportedRequiredModules:[longLegacyDll]}),/지원하지 않는 이전 필수 DLL 이름/);
 const legacyEatMarkup=w.desktopExportTableMarkup({expectedExportTableSha512:eatSha512,expectedExportTableCrc64:eatCrc64});assert.match(legacyEatMarkup,/서버 EAT 확인 안 됨/);assert.doesNotMatch(legacyEatMarkup,/서버 EAT 기준 불일치/);
 // Strict checks are an explicit server policy, not enabled by initial rendering or DLL upload.
 moduleBaselines.push({name:'kernel32.dll',fileSha512:binarySha512,fileCrc64:binaryCrc64,createdAt:now},{name:'kernelbase.dll',fileSha512:binarySha512,fileCrc64:binaryCrc64,createdAt:now});await refreshRemotePanels();
 assert.equal(integrityPolicy.enabled,false);
 const policyPosts=()=>requests.filter(r=>r.url==='/api/desktop/bootstrap/integrity-policy'&&r.method==='POST');
 assert.equal(policyPosts().length,0);assert.match(w.document.querySelector('.desktop-integrity-policy').textContent,/꺼짐/);assert.match(w.document.querySelector('.desktop-integrity-policy').textContent,/kernel32.dll/);
 assert.match(w.document.querySelector('#desktop-integrity-panel').textContent,/Kernel32.ReadFile/);assert.match(w.document.querySelector('#desktop-integrity-panel').textContent,/KernelBase/);await openMemberIntegrity();assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/코드 내보내기 1,800/);assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/묶음 수신 중/);assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/측정 수신 시간 초과/);assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/필수 모듈 누락/);
 const eatRecord=[...w.document.querySelectorAll('.desktop-integrity-record')].find(record=>record.textContent.includes(changedEatSha512));assert.ok(eatRecord);assert.equal(eatRecord.classList.contains('desktop-integrity-rejected'),true);assert.match(eatRecord.textContent,/서버 EAT 기준 불일치/);assert.ok(eatRecord.textContent.includes(eatSha512));assert.ok(eatRecord.textContent.includes(eatCrc64));assert.ok(eatRecord.textContent.includes(changedEatCrc64));assert.match(w.document.querySelector('.desktop-integrity-policy').textContent,/내보내기 테이블\(EAT\) 기준이 없는 필수 DLL: kernel32.dll, kernelbase.dll/);assert.match(w.document.querySelector('#desktop-module-baselines').textContent,/EAT 기준 미등록 · 원본 재등록 필요/);
 await selectDesktopTab('modules');w.document.querySelector('#desktop-integrity-policy-edit').click();await waitFor(()=>shown('[data-modal-field="requiredModules"]')&&!modalClosed(),'policy dialog cancellation');assert.match(w.document.querySelector('#modal-body').textContent,/실행이 거부될 수/);assert.equal(w.document.querySelector('#desktop-policy-extended-hashes').checked,false);w.document.querySelector('#modal-cancel').click();await waitFor(()=>modalClosed()&&actionIdle(),'cancel policy');assert.equal(policyPosts().length,0);
 w.document.querySelector('#desktop-integrity-policy-edit').click();await waitFor(()=>shown('[data-modal-field="requiredModules"]')&&!modalClosed(),'policy dialog');field('enabled','true');field('requiredModules','../ntdll.dll');w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-integrity-policy-status').textContent.includes('경로를 제외'),'invalid policy DLL name');assert.equal(policyPosts().length,0);
 field('requiredModules','a'.repeat(61)+'.dll');w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-integrity-policy-status').textContent.includes('64자 이하'),'policy DLL basename length limit');assert.equal(policyPosts().length,0);
 field('requiredModules','ntdll.dll, kernel32.dll, kernelbase.dll');w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-integrity-policy-status').textContent.includes('모듈 기준을 먼저'),'server denies missing trusted baseline');assert.equal(integrityPolicy.enabled,false);assert.equal(modalClosed(),false);assert.equal(policyPosts().length,1);
 for(const baseline of moduleBaselines)Object.assign(baseline,{exportTableStatus:'MEASURED',exportTableSha512:eatSha512,exportTableCrc64:eatCrc64});
 field('requiredModules','NTDLL.dll, kernel32.dll, kernelbase.dll, ntdll.dll');await closeModal();assert.equal(integrityPolicy.enabled,true);assert.deepEqual(policyPosts().at(-1).body,{enabled:true,requireExtendedHashes:false,requiredModules:['ntdll.dll','kernel32.dll','kernelbase.dll']});assert.equal(policyPosts().at(-1).csrf,'DOM_CSRF');assert.match(w.document.querySelector('.desktop-integrity-policy').textContent,/켜짐/);await openMemberIntegrity();assert.match(w.document.querySelector('#desktop-member-workspace').textContent,/현재 정책으로 재측정 필요/);await selectDesktopTab('modules');
 w.document.querySelector('#desktop-integrity-policy-edit').click();await waitFor(()=>shown('[data-modal-field="enabled"]')&&!modalClosed(),'policy disabling');assert.equal(field('enabled','false').value,'false');await closeModal();assert.equal(integrityPolicy.enabled,false);assert.equal(policyPosts().at(-1).body.enabled,false);
 // Extended hashes stay opt-in; the same trusted file upgrades a baseline.
 assert.equal(integrityPolicy.requireExtendedHashes,false);await openMemberIntegrity();assert.ok(w.document.querySelector('#desktop-member-workspace').textContent.includes(xxh3_128));assert.ok(w.document.querySelector('#desktop-member-workspace').textContent.includes(blake3));
 assert.equal(w.document.querySelectorAll('[data-desktop-key="member-report-audit2"] tbody tr').length,3);await w.renderCurrent(true);assert.equal(w.document.querySelectorAll('[data-desktop-key="member-report-audit2"] tbody tr').length,3);assert.equal(new Set([...w.document.querySelectorAll('[data-desktop-key="member-report-audit2"] tbody tr')].map(row=>row.dataset.desktopKey)).size,3);
 const legacyRecord=w.document.querySelector('[data-desktop-key="member-report-audit2"]');assert.match(legacyRecord.textContent,/미측정 · 검증 안 됨/);assert.doesNotMatch(legacyRecord.textContent,/서버 확장 해시 기준 일치/);
 const extendedRecord=w.document.querySelector('[data-desktop-key="member-report-audit4"]');assert.match(extendedRecord.textContent,/파일 확장 해시 · 서버 확장 해시 기준 일치/);assert.match(extendedRecord.textContent,/EAT 확장 해시 · 서버 기준 불일치/);assert.ok(extendedRecord.textContent.includes(otherXxh3_128));assert.ok(extendedRecord.textContent.includes(otherBlake3));
 assert.match(w.desktopExtendedHashMarkup('코드',xxh3_128,xxh3_128,blake3,blake3,false),/서버 검증 안 됨/);
 await selectDesktopTab('modules');w.document.querySelector('#desktop-integrity-policy-edit').click();await waitFor(()=>shown('#desktop-policy-extended-hashes')&&!modalClosed(),'extended policy opt in');field('enabled','true');w.document.querySelector('#desktop-policy-extended-hashes').checked=true;w.document.querySelector('#modal-confirm').click();await waitFor(()=>w.document.querySelector('#desktop-integrity-policy-status').textContent.includes('모듈 기준을 먼저'),'extended policy needs upgraded baseline');assert.equal(integrityPolicy.requireExtendedHashes,false);w.document.querySelector('#modal-cancel').click();await waitFor(()=>modalClosed()&&actionIdle(),'cancel blocked extended policy');
 const countBeforeUpgrade=moduleBaselines.length;
 for(const name of ['ntdll.dll','kernel32.dll','kernelbase.dll']){
   w.document.querySelector('#desktop-module-baseline-add').click();await waitFor(()=>shown('#desktop-baseline-file')&&!modalClosed(),'same trusted DLL upgrade');const input=w.document.querySelector('#desktop-baseline-file');Object.defineProperty(input,'files',{value:[new w.File(['MZ_DLL'],name)]});await closeModal();
 }
 assert.equal(moduleBaselines.length,countBeforeUpgrade);assert.match(w.document.querySelector('#desktop-module-baselines').textContent,/XXH3-128/);assert.ok(moduleBaselines.every(b=>Object.keys(extendedBaseline).every(key=>b[key])));
 w.document.querySelector('#desktop-integrity-policy-edit').click();await waitFor(()=>shown('#desktop-policy-extended-hashes')&&!modalClosed(),'extended policy enable');field('enabled','true');w.document.querySelector('#desktop-policy-extended-hashes').checked=true;await closeModal();assert.equal(integrityPolicy.requireExtendedHashes,true);assert.equal(policyPosts().at(-1).body.requireExtendedHashes,true);
 await openMemberIntegrity();
 // Actual DOM nodes and each scroller survive SSE, polling, and explicit refresh.
 const modulePanel=w.document.querySelector('#desktop-tabpanel-members'),record=w.document.querySelector('[data-desktop-key="member-report-audit4"]'),baselineDetails=w.document.querySelector('#desktop-module-baselines'),integrityList=w.document.querySelector('#modal-body'),reportTable=record.querySelector('.table-wrap'),mainPane=w.document.querySelector('.main'),contentPane=w.document.querySelector('#content');
 record.open=true;baselineDetails.open=true;integrityList.scrollTop=135;reportTable.scrollLeft=144;mainPane.scrollTop=543;contentPane.scrollTop=234;
 const assertWorkspaceState=()=>{assert.equal(w.document.querySelector('#desktop-tabpanel-members'),modulePanel);assert.equal(modulePanel.hidden,false);assert.equal(w.document.querySelector('#desktop-tab-members').getAttribute('aria-selected'),'true');assert.equal(w.document.querySelector('[data-desktop-key="member-report-audit4"]'),record);assert.equal(record.open,true);assert.equal(baselineDetails.open,true);assert.equal(integrityList.scrollTop,135);assert.equal(reportTable.scrollLeft,144);assert.equal(mainPane.scrollTop,543);assert.equal(contentPane.scrollTop,234);};
 rows[2].status='USED';w.desktopInvalidatePanels('member:'+memberId+':all:1');const beforeModuleSse=requests.length;source.listeners.get('relay-event')({data:JSON.stringify({type:'desktop_integrity_report',time:now,detail:'module fixture'})});await waitFor(()=>requests.length>beforeModuleSse&&actionIdle(),'module SSE refresh');assertWorkspaceState();assert.equal(requests.some(row=>row.url==='/api/desktop/bootstrap/integrity-reports'),false);
 w.desktopInvalidatePanels('member:'+memberId+':all:1');const beforeModulePoll=requests.length;poll.fn();await waitFor(()=>requests.length>beforeModulePoll&&actionIdle(),'module polling refresh');assertWorkspaceState();await w.renderCurrent();assertWorkspaceState();
 // Scrolling during the request is preserved at commit, not restored backwards.
 const scrollFetch=w.fetch;let releaseScroll=null;
 w.fetch=(url,options)=>url.startsWith('/api/desktop/members/'+memberId+'?')?new Promise(resolve=>{releaseScroll=()=>resolve(scrollFetch(url,options));}):scrollFetch(url,options);
 w.desktopInvalidatePanels('member:'+memberId+':all:1');
 const scrollingRefresh=w.renderCurrent(true);await waitFor(()=>releaseScroll!==null,'scroll during live request');mainPane.scrollTop=765;contentPane.scrollTop=345;integrityList.scrollTop=211;releaseScroll();await scrollingRefresh;await waitFor(()=>vm.runInContext('!desktopPanels.get("member:'+memberId+':all:1").pending',dom.getInternalVMContext()),'live report response');await w.renderCurrent(true);w.fetch=scrollFetch;assert.equal(mainPane.scrollTop,765);assert.equal(contentPane.scrollTop,345);assert.equal(integrityList.scrollTop,211);assert.equal(record.open,true);
 // JSDOM has no layout engine. Supply only geometry for the existing real DOM
 // scroller/record so prepending a live report tests the scroll anchor correction.
 const firstRecord=w.document.querySelector('[data-desktop-key="member-report-audit1"]');integrityList.scrollTop=0;
 integrityList.getBoundingClientRect=()=>({top:0,bottom:680,height:680});firstRecord.getBoundingClientRect=()=>{const top=[...firstRecord.parentElement.parentElement.children].indexOf(firstRecord.parentElement)*72-integrityList.scrollTop;return {top,bottom:top+72,height:72};};
 integrityReports.unshift({id:'audit-new',stage:'B',check:'MODULE_INVENTORY',status:'CLIENT_DIAGNOSTIC',at:now+1});await refreshRemotePanels();assert.equal(integrityList.scrollTop,72);assert.equal(w.document.querySelector('[data-desktop-key="member-report-audit1"]'),firstRecord);assert.equal(record.open,true);delete integrityList.getBoundingClientRect;delete firstRecord.getBoundingClientRect;
 const moduleScroll=mainPane.scrollTop;w.document.querySelector('#desktop-tab-licenses').click();mainPane.scrollTop=99;w.document.querySelector('#desktop-tab-members').click();assert.equal(mainPane.scrollTop,moduleScroll);assert.equal(shown('#desktop-member-workspace'),false);
 w.document.querySelector('#desktop-tab-members').focus();w.document.querySelector('#desktop-tab-members').dispatchEvent(new w.KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true}));assert.equal(w.document.querySelector('#desktop-tabpanel-modules').hidden,false);assert.equal(w.document.activeElement,w.document.querySelector('#desktop-tab-modules'));await waitFor(actionIdle,'keyboard settings tab');
 w.document.querySelector('#desktop-tab-modules').dispatchEvent(new w.KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true}));assert.equal(w.document.querySelector('#desktop-tabpanel-distribution').hidden,false);assert.equal(w.document.activeElement,w.document.querySelector('#desktop-tab-distribution'));await waitFor(actionIdle,'keyboard distribution tab');
 w.document.querySelector('#desktop-tab-distribution').dispatchEvent(new w.KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true}));assert.equal(w.document.querySelector('#desktop-tabpanel-licenses').hidden,false);assert.equal(w.document.activeElement,w.document.querySelector('#desktop-tab-licenses'));assert.equal(mainPane.scrollTop,99);await waitFor(actionIdle,'keyboard inventory tab');
 rows[2].status='AVAILABLE';
 w.document.querySelector('#desktop-tab-licenses').click();assert.equal(w.document.querySelector('#desktop-tabpanel-licenses').hidden,false);assert.equal(w.document.querySelector('#desktop-tabpanel-modules').hidden,true);
 // Pure one-use issuance has no duration/expiry controls or request fields.
 w.document.querySelector('#desktop-license-create').click();await waitFor(()=>shown('[data-modal-field="label"]')&&!modalClosed(),'issue form');assert.equal(shown('[data-modal-field="term"],[data-modal-field="days"],[data-modal-field="expiresAt"],[data-modal-field="validDays"]'),false);assert.equal(w.document.querySelectorAll('[data-modal-field]').length,3);assert.equal(w.document.querySelector('#modal-confirm').disabled,true);assert.equal(w.document.querySelector('[data-modal-field="productId"]').disabled,true);selectProduct('cleaner.pubg');assert.equal(w.document.querySelector('#modal-confirm').disabled,false);assert.ok(w.document.querySelector('.desktop-game-directory a[href*="nexon.com"]'));assert.ok(!w.document.querySelector('[data-modal-field="productCategory"] option[value=nexon]'));field('productCategory','epic-games').dispatchEvent(new w.Event('change',{bubbles:true}));assert.equal(w.document.querySelector('[data-modal-field="productId"]').value,'cleaner.pubg');assert.equal(w.document.querySelector('#modal-confirm').disabled,false);field('productCategory','raon-entertainment').dispatchEvent(new w.Event('change',{bubbles:true}));assert.equal(w.document.querySelector('[data-modal-field="productId"]').value,'');assert.equal(w.document.querySelector('#modal-confirm').disabled,true);assert.equal(w.document.querySelector('[data-modal-field="productId"]').options.length,2);selectProduct('cleaner.talesrunner');field('label','실제 고객');w.document.querySelector('#modal-confirm').click();await waitFor(()=>shown('#desktop-issued-key'),'new license receipt');
 assert.equal(w.document.querySelector('#desktop-issued-key').value,key);assert.ok(!Object.keys(w.localStorage).some(name=>String(w.localStorage.getItem(name)).includes(key)));
 w.document.querySelector('#desktop-key-copy').click();await waitFor(()=>copied===key,'clipboard write');assert.equal(copied,key);
 assert.match(w.document.querySelector('#modal-body').textContent,/발급 화면에서만/);assert.doesNotMatch(w.document.querySelector('#modal-body').textContent,/KEY:|\*로/);assert.match(w.document.querySelector('#modal-body').textContent,/B가 열리면 키를 복사하고 지구를 누릅니다/);assert.match(key,/^[A-F0-9]{64}$/);assert.match(w.document.querySelector('#modal-body').textContent,/TalesRunner · Raon Entertainment/);
 await closeModal();assert.equal(w.document.querySelector('#desktop-issued-key'),null);assert.ok(!w.document.body.textContent.includes(key));
 // Newly issued key is also absent from its detail.
 const detailSearch=w.document.querySelector('#desktop-license-search');detailSearch.value=issuedId;w.document.querySelector('#desktop-license-search-form').dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true}));await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===1&&actionIdle(),'issued row search');
 w.document.querySelector('[data-desktop-action="detail"]').click();await waitFor(()=>shown('#desktop-machine-security-title')&&!modalClosed(),'issued key detail');assert.equal(shown('#desktop-detail-key'),false);assert.equal(detailRequests().at(-1).url,'/api/desktop/workspace/licenses/'+issuedId);assert.match(w.document.querySelector('#modal-body').textContent,/TalesRunner · Raon Entertainment/);await closeModal();
 w.document.querySelector('#desktop-license-clear').click();await waitFor(()=>w.document.querySelectorAll('#desktop-license-records tbody tr').length===25&&actionIdle(),'clear after issued key detail');
 // A lost response retries the same request identifier, never a fresh issuance.
 issueFail=true;w.document.querySelector('#desktop-license-create').click();await waitFor(()=>shown('[data-modal-field="label"]')&&!modalClosed(),'retry fixture issue form');selectProduct('cleaner.overwatch');field('label','재시도');w.document.querySelector('#modal-confirm').click();await waitFor(()=>modalClosed()&&actionIdle()&&!issueFail,'failed issuance response');
 const failed=requests.filter(r=>r.method==='POST'&&r.url==='/api/desktop/licenses').at(-1);
 w.document.querySelector('#desktop-license-create').click();await waitFor(()=>!modalClosed()&&w.document.querySelector('#modal-title').textContent.includes('이전 발급'),'retry confirmation');assert.match(w.document.querySelector('#modal-title').textContent,/이전 발급/);w.document.querySelector('#modal-confirm').click();await waitFor(()=>shown('#desktop-issued-key'),'retried issuance receipt');
 const retried=requests.filter(r=>r.method==='POST'&&r.url==='/api/desktop/licenses').at(-1);assert.deepEqual(retried.body,failed.body);assert.equal(retried.body.productId,'cleaner.overwatch');await closeModal();
 revokeFail=true;w.document.querySelector('[data-desktop-action="revoke"]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'revoke form');field('reason','사용자 요청');await closeModal();
 const failedRevoke=requests.filter(r=>r.method==='POST'&&r.url.endsWith('/revoke')).at(-1);assert.equal(failedRevoke.body.requestVersion,2);
 await w.renderCurrent();assert.ok(shown('[data-desktop-action="revoke-retry"]'),'pending result stays reachable after revoked row loses its revoke button');
 w.document.querySelector('[data-desktop-action="revoke-retry"]').click();await waitFor(()=>!modalClosed()&&w.document.querySelector('#modal-title').textContent.includes('이전 폐기'),'pending revoke confirmation');await closeModal();
 const retriedRevoke=requests.filter(r=>r.method==='POST'&&r.url.endsWith('/revoke')).at(-1);assert.equal(retriedRevoke.url,failedRevoke.url);assert.deepEqual(retriedRevoke.body,failedRevoke.body);assert.equal(shown('[data-desktop-action="revoke-retry"]'),false);
 // A response-lost request belongs to one admin session and is dropped after replacement.
 revokeFail=true;w.document.querySelector('[data-desktop-action="revoke"]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'owner-bound revoke form');field('reason','세션 테스트');await closeModal();assert.equal(vm.runInContext('!!desktopPendingRevoke',dom.getInternalVMContext()),true);
 const previousAdminWorkspace=w.document.querySelector('.desktop-workspace'); vm.runInContext("session={...session,csrf:'NEW_ADMIN_SESSION'}",dom.getInternalVMContext());await w.renderCurrent();assert.equal(vm.runInContext('desktopPendingRevoke',dom.getInternalVMContext()),null);assert.notEqual(w.document.querySelector('.desktop-workspace'),previousAdminWorkspace);assert.equal(vm.runInContext('desktopPanels.has("bootstrap")',dom.getInternalVMContext()),false);assert.equal(shown('[data-desktop-action="revoke-retry"]'),false);vm.runInContext("session={...session,csrf:'DOM_CSRF'}",dom.getInternalVMContext());
 w.document.querySelector('[data-desktop-action="revoke"]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'revoke replacement during form');field('reason','보내지 않을 요청');const beforeOwnerChange=requests.length;vm.runInContext("session={...session,csrf:'NEW_ADMIN_SESSION'}",dom.getInternalVMContext());await closeModal(false);assert.equal(requests.length,beforeOwnerChange);vm.runInContext("session={...session,csrf:'DOM_CSRF'}",dom.getInternalVMContext());

 assert.ok(requests.some(r=>r.url.endsWith('/revoke')&&r.csrf==='DOM_CSRF'));
 w.document.querySelector('[data-desktop-action="reissue"]').click();await waitFor(()=>shown('[data-modal-field="reason"]')&&!modalClosed(),'reissue form');assert.equal(w.document.querySelectorAll('[data-modal-field]').length,4);assert.equal(shown('[data-modal-field="term"],[data-modal-field="days"]'),false);assert.equal(w.document.querySelector('#modal-confirm').disabled,true);selectProduct('cleaner.pubg');field('reason','장비 교체');w.document.querySelector('#modal-confirm').click();await waitFor(()=>shown('#desktop-issued-key'),'replacement receipt');assert.equal(w.document.querySelector('#desktop-issued-key').value,key);await closeModal();
 // Bulk scope changes invalidate both completed and in-flight preview plans.
 const workspacePromise=w.showDesktopWorkspace('jobs');await waitFor(()=>shown('#desktop-workspace-modal'),'bulk product picker');
 const category=w.document.querySelector('#desktop-job-product-category'),product=w.document.querySelector('#desktop-job-product'),preview=w.document.querySelector('#desktop-job-preview'),commit=w.document.querySelector('#desktop-job-commit');
 const chooseBulk=id=>{const row=licensedProducts.Require(id);category.value=row.category;category.dispatchEvent(new w.Event('change',{bubbles:true}));product.value=id;product.dispatchEvent(new w.Event('change',{bubbles:true}));};
 const beforeEmpty=requests.filter(r=>r.url==='/api/desktop/workspace/jobs/preview').length;preview.click();await waitFor(()=>w.document.querySelector('#desktop-job-plan').textContent.includes('선택'),'empty bulk product refusal');assert.equal(requests.filter(r=>r.url==='/api/desktop/workspace/jobs/preview').length,beforeEmpty);
 chooseBulk('cleaner.lost-saga');preview.click();await waitFor(()=>!commit.disabled,'scoped bulk preview');assert.equal(requests.filter(r=>r.url==='/api/desktop/workspace/jobs/preview').at(-1).body.productId,'cleaner.lost-saga');
 chooseBulk('cleaner.pubg');assert.equal(commit.disabled,true);assert.equal(product.options.length,5);
 const beforeBulkFetch=w.fetch;let finishBulkPreview;
 w.fetch=(url,options)=>url==='/api/desktop/workspace/jobs/preview'?new Promise(resolve=>{finishBulkPreview=()=>resolve(beforeBulkFetch(url,options));}):beforeBulkFetch(url,options);
 preview.click();await waitFor(()=>!!finishBulkPreview,'in-flight bulk preview');chooseBulk('cleaner.overwatch');finishBulkPreview();await new Promise(resolve=>setTimeout(resolve,25));assert.equal(commit.disabled,true,'a stale product preview cannot re-enable execution');w.fetch=beforeBulkFetch;
 w.document.querySelector('#modal-confirm').click();await workspacePromise;assert.equal(modalClosed(),true);assert.equal(w.document.querySelector('#desktop-workspace-modal').childElementCount,0);
 assert.ok(requests.filter(r=>r.method==='POST').every(r=>r.csrf==='DOM_CSRF'));
 assert.ok(!requests.some(r=>/^\/api\/(clients|qr-auth|licenses|member|support)/.test(r.url)));
 const issuedDownload={launcherId,downloadName:launcherName,downloadUrl:'/api/desktop/bootstrap/launchers/'+launcherId+'/download'};
 const beforeInvalidName=requests.length;await assert.rejects(()=>w.downloadDesktopLauncher({...issuedDownload,downloadName:'A.exe'},'DOM_CSRF'),/파일 이름/);assert.equal(requests.length,beforeInvalidName);
 downloadHeaderName='f'.repeat(32)+'.exe';await assert.rejects(()=>w.downloadDesktopLauncher(issuedDownload,'DOM_CSRF'),/일치하지/);downloadHeaderName=launcherName;
 // Other views retain controls while still applying fresh security records.
 w.switchView('audit');await w.renderCurrent();const auditSelect=w.document.querySelector('#audit-type');auditSelect.focus();const beforeAuditRefresh=requests.length;
 auditDetail='감사 기록 fixture · 새 보안 상태';source.listeners.get('service-state')({data:JSON.stringify({enabled:true})});await waitFor(()=>requests.length>beforeAuditRefresh&&actionIdle(),'audit refresh while dropdown remains focused');assert.equal(w.document.activeElement,auditSelect);assert.equal(w.document.querySelector('#audit-type'),auditSelect);assert.match(contentText(),/새 보안 상태/);
 const pendingAuditSelect=w.document.querySelector('#audit-type'),pendingAuditOption=pendingAuditSelect.options[0],auditFetch=w.fetch,auditMain=w.document.querySelector('.main'),auditContent=w.document.querySelector('#content'),auditTable=w.document.querySelector('#content .table-wrap');let releaseAudit=null;
 w.fetch=(url,options)=>url.startsWith('/api/audit?')?new Promise(resolve=>{releaseAudit=()=>resolve(auditFetch(url,options));}):auditFetch(url,options);
 const pendingAudit=w.renderCurrent(true);await waitFor(()=>releaseAudit!==null,'audit request before dropdown focus');auditMain.scrollTop=807;auditContent.scrollTop=278;auditTable.scrollLeft=57;auditMain.dispatchEvent(new w.Event('scroll'));auditContent.dispatchEvent(new w.Event('scroll'));auditTable.dispatchEvent(new w.Event('scroll'));pendingAuditSelect.focus();releaseAudit();await pendingAudit;w.fetch=auditFetch;
 assert.equal(vm.runInContext('activeGenericRefresh===null',dom.getInternalVMContext()),true);assert.equal(w.document.querySelector('#audit-type'),pendingAuditSelect);assert.equal(pendingAuditSelect.options[0],pendingAuditOption);assert.equal(w.document.activeElement,pendingAuditSelect);assert.equal(auditMain.scrollTop,807);assert.equal(auditContent.scrollTop,278);assert.equal(auditTable.scrollLeft,57);
 pendingAuditSelect.blur();const draft=w.document.querySelector('#audit-search');draft.value='미전송 검색 초안';draft.dispatchEvent(new w.Event('input',{bubbles:true}));draft.focus();auditDetail='감사 기록 fixture · 수동 갱신 완료';await w.renderCurrent();assert.equal(w.document.querySelector('#audit-search'),draft);assert.equal(draft.value,'미전송 검색 초안');assert.match(contentText(),/수동 갱신 완료/);assert.equal(auditMain.scrollTop,807);assert.equal(auditContent.scrollTop,278);assert.equal(w.document.querySelector('#content .table-wrap').scrollLeft,57);
 w.switchView('system');await w.renderCurrent();const genericMain=w.document.querySelector('.main'),genericContent=w.document.querySelector('#content'),systemFetch=w.fetch;let releaseSystem=null;genericMain.scrollTop=401;genericContent.scrollTop=88;
 w.fetch=(url,options)=>url==='/api/system'?new Promise(resolve=>{releaseSystem=()=>resolve(systemFetch(url,options));}):systemFetch(url,options);
 const systemRefresh=w.renderCurrent(true);await waitFor(()=>releaseSystem!==null,'system request in flight');genericMain.scrollTop=702;genericContent.scrollTop=167;genericMain.dispatchEvent(new w.Event('scroll'));genericContent.dispatchEvent(new w.Event('scroll'));releaseSystem();await systemRefresh;w.fetch=systemFetch;assert.equal(genericMain.scrollTop,702);assert.equal(genericContent.scrollTop,167);assert.ok(w.document.querySelector('#version-protocol'));
 const beforeOwnerReplacement=w.document.querySelector('#version-protocol'),ownerFetch=w.fetch;let releaseOwner=null;
 w.fetch=(url,options)=>url==='/api/system'?new Promise(resolve=>{releaseOwner=()=>resolve(ownerFetch(url,options));}):ownerFetch(url,options);
 const obsoleteSystemRefresh=w.renderCurrent(true);await waitFor(()=>releaseOwner!==null,'generic request before session replacement');vm.runInContext("session={...session,csrf:'REPLACED_SESSION'}",dom.getInternalVMContext());releaseOwner();await obsoleteSystemRefresh;w.fetch=ownerFetch;assert.equal(w.document.querySelector('#version-protocol'),beforeOwnerReplacement);assert.equal(vm.runInContext('activeGenericRefresh===null',dom.getInternalVMContext()),true);vm.runInContext("session={...session,csrf:'DOM_CSRF'}",dom.getInternalVMContext());
 // Explicit output views follow the bottom only while the user is already there.
 w.switchView('terminal');await w.renderCurrent();await new Promise(r=>setTimeout(r,25));const terminalOutput=w.document.querySelector('#command-terminal-output'),terminalInput=w.document.querySelector('#command-terminal-input'),terminalHelp=w.document.querySelector('#terminal-help-btn');
 Object.defineProperty(terminalOutput,'scrollHeight',{value:2000,configurable:true});Object.defineProperty(terminalOutput,'clientHeight',{value:400,configurable:true});terminalOutput.scrollTop=233;terminalInput.value='아직 실행하지 않은 명령';terminalInput.dispatchEvent(new w.Event('input',{bubbles:true}));terminalHelp.focus();await w.renderCurrent(true);assert.equal(w.document.querySelector('#command-terminal-output'),terminalOutput);assert.equal(terminalOutput.scrollTop,233);assert.equal(terminalInput.value,'아직 실행하지 않은 명령');assert.equal(w.document.activeElement,terminalHelp);
 vm.runInContext('consoleHistoryLoaded=true;liveConsoleEvents=[{time:1,type:"TEST",detail:"기록"}]',dom.getInternalVMContext());w.switchView('console');await w.renderCurrent();const liveOutput=w.document.querySelector('#live-console-list');Object.defineProperty(liveOutput,'scrollHeight',{value:2000,configurable:true});Object.defineProperty(liveOutput,'clientHeight',{value:400,configurable:true});liveOutput.scrollTop=321;await w.renderCurrent(true);assert.equal(w.document.querySelector('#live-console-list'),liveOutput);assert.equal(liveOutput.scrollTop,321);
 w.switchView('desktop-licenses');await w.renderCurrent();
 // A detail response arriving after logout/session replacement must not reveal
 // the key in a new session, even though the original request was authorized.
 const normalFetch=w.fetch;let finishDetail=null;
 w.fetch=(url,options)=>url==='/api/desktop/licenses/'+issuedId?new Promise(resolve=>{finishDetail=resolve;}):normalFetch(url,options);
 const abandonedDetail=w.showDesktopLicenseDetail(issuedId);await waitFor(()=>finishDetail!==null,'pending detail request');
 vm.runInContext("session={role:'viewer',csrf:'VIEWER'}",dom.getInternalVMContext());finishDetail({ok:true,status:200,text:async()=>JSON.stringify({ok:true,license:{id:issuedId,status:'AVAILABLE'},licenseKey:key})});await abandonedDetail;w.fetch=normalFetch;
 assert.equal(shown('#desktop-detail-key'),false);assert.ok(!w.document.body.textContent.includes(key));
 const beforeForbidden=requests.length;await assert.rejects(()=>w.downloadDesktopLauncher({launcherId,downloadUrl:'/api/desktop/bootstrap/launchers/'+launcherId+'/download'},'DOM_CSRF'),/관리자/);assert.equal(requests.length,beforeForbidden);
 await assert.rejects(()=>w.showDesktopLicenseDetail(issuedId),/관리자/);assert.equal(requests.length,beforeForbidden);await assert.rejects(()=>w.showDesktopIntegrityPolicy(),/관리자/);assert.equal(requests.length,beforeForbidden);assert.equal(shown('#desktop-detail-key'),false);
 assert.equal(errors.length,0,errors.join('\n'));
 console.log('DESKTOP ADMIN UI PASS: actual script shell, retired navigation, retained operations, escaped rows, paging/filters, USED status/counts, no detail key reveal, issuance-only copy/close scrub, raw legacy IDs preserved in API paths with prefix-free display, pure one-use issuance without expiry request fields, receipt scrub, v2 stable issuance/revoke/reissue request IDs, revoke response-loss recovery after row refresh, session-owner replacement refusal, CSRF, A/B binary File uploads with retry preservation, random-name provisioned A download with strict name/header checks, launcher idempotency, linked license state, session revoke, global counts under filters, PC fingerprint/CRC64/SHA512 evidence, automatic PC lock, admin-only CSRF unblock, product/category selection with stable request scope and manual KEY license-window instructions, server integrity diagnostics and trusted module baseline upload, policy off by default, confirm/cancel and validation, missing baseline server rejection, normalized configurable mandatory DLLs, CSRF policy enable/disable, module export coverage advisory and complete/incomplete snapshot status, separate EAT expected/observed SHA512 and CRC64 rejection evidence with unchanged code hashes, old baseline EAT upgrade requirement, preserved drafts, native select/option identity, queued filter changes during in-flight requests, separate member-scoped diagnostics, policy-only global workspace and four-tab keyboard navigation, opt-in extended policy and same-file baseline upgrades, XXH3-128/BLAKE3 expected/observed and unmeasured states, retained disclosure nodes and main/nested scroll, in-flight user scrolling and prepended-record anchors through real SSE/poll/manual refresh, duplicate unknown module rows, fresh audit content while focused/edited controls persist (including focus after request start, native option identity, drafts and latest scroll), and current main-pane scroll through a system request.');
 }finally{w.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
