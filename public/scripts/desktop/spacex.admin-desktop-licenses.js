'use strict';
// License keys are shown only at issuance. Detail, list and live events never expose keys.
let desktopLicenseQuery = '';
let desktopLicenseStatus = 'ALL';
let desktopLicensePage = 0;
let desktopLicenseTab = 'members';
let desktopCachedLicensePage=null,desktopCachedLicenseOwner='';
const desktopTabScroll = new Map();
let desktopRenderedQuery = null;
let desktopRenderedStatus = null;
let desktopLicenseRows = new Map();
let desktopLicenseActionPending = false;
let desktopPendingIssue = null;
let desktopPendingRevoke = null;
let desktopPendingLauncher = null;
let desktopBootstrap = null;
let desktopIntegrityPolicy = null;
let desktopMachineRows = new Map();
let desktopBootstrapSessions = new Map();
const desktopStatusLabels = {AVAILABLE:'사용 전',USED:'사용됨',REVOKED:'폐기됨',EXPIRED:'만료됨'};
function desktopStatus(status) {
  if (['ACTIVE','RELEASED'].includes(status)) status='USED';
  return `<span class="desktop-status desktop-status-${esc(String(status).toLowerCase())}"><i aria-hidden="true"></i>${esc(desktopStatusLabels[status] || status)}</span>`;
}
// Preserve the original identifier for API paths; only its presentation changes.
function desktopDisplayId(value) { return String(value || '').replace(/^(?:DL|LA|BF|DS|DA|BA|FLOW)[_-]/i,'').replace(/-/g,''); }
function desktopDate(value) { return value ? esc(fmtTime(value)) : '—'; }
function desktopLicenseDevice(row) {
  const device = String(row.deviceName || '').trim();
  const id = String(row.deviceId || '').trim();
  return device || id ? `<strong>${esc(device || '등록된 PC')}</strong><span class="code muted" title="${esc(id)}">${esc(id ? id.slice(0,18)+(id.length>18?'…':'') : '—')}</span>` : '<span class="muted">아직 연결되지 않음</span>';
}
// Keep native controls and disclosure nodes mounted through every refresh. A
// selected option, text draft, open details and nested scroller belong to the user.
function desktopNodeKey(node) { return node.nodeType===1?(node.id||node.dataset.desktopKey||node.dataset.uiKey||''):''; }
function desktopSiblingKeys(parent){
 const nodes=[...parent.childNodes],candidates=new Map(),counts=new Map();
 for(const node of nodes){
  let key=desktopNodeKey(node);
  if(!key&&node.nodeType===1){
   const classes=node.getAttribute('class')||'',heading=node.querySelector(':scope > .section-head > h3,:scope > .section-head > div > h3,:scope > .stat-label,:scope > summary');
   if(classes)key='structure:'+node.nodeName+'|'+classes+'|'+(heading?.textContent.trim()||'');
  }
  if(key){candidates.set(node,key);counts.set(key,(counts.get(key)||0)+1);}
 }
 return new Map([...candidates].filter(([,key])=>counts.get(key)===1));
}
function desktopPatchNode(previous,next,silent,mode='desktop') {
  if(previous.nodeType!==1){if(previous.nodeValue!==next.nodeValue)previous.nodeValue=next.nodeValue;return;}
  const control=previous.matches('input,textarea,select');
  if(control){
    if(mode==='desktop'){
      if(previous.matches('input[data-monitor-detection-id]')){
        previous.disabled=next.disabled;
        previous.checked=next.checked;
        return;
      }
      const committed=previous.id==='desktop-license-search'?desktopRenderedQuery!==desktopLicenseQuery:previous.id==='desktop-license-filter'?desktopRenderedStatus!==desktopLicenseStatus:previous.id==='desktop-member-search'?desktopMemberRenderedQuery!==desktopMemberQuery:previous.id==='desktop-member-filter'?desktopMemberRenderedStatus!==desktopMemberStatus:false;
      if(committed&&previous.value!==next.value)previous.value=next.value;
    }else{
      const preserve=previous===document.activeElement||adminEditedControls.has(previous),value=previous.value,checked=previous.checked;
      // Permissions and readonly state remain server-owned even while editing.
      for(const name of ['disabled','readonly','required','min','max','maxlength','aria-invalid']){if(next.hasAttribute(name))previous.setAttribute(name,next.getAttribute(name));else previous.removeAttribute(name);}
      if(previous.tagName==='SELECT'&&!preserve){
        // Reconcile options instead of detaching the native select itself.
        const options=new Map([...previous.options].map(option=>[option.value,option]));
        for(const wanted of [...next.options]){let option=options.get(wanted.value);if(!option){option=wanted.cloneNode(true);previous.append(option);}else{option.textContent=wanted.textContent;option.disabled=wanted.disabled;}options.delete(wanted.value);}
        for(const option of options.values())option.remove();
      }
      if(!preserve){if(previous.type!=='file')previous.value=next.value;if('checked'in previous)previous.checked=next.checked;}
      else{if(previous.type!=='file'&&previous.value!==value)previous.value=value;if('checked'in previous)previous.checked=checked;}
    }
    return;
  }
  for(const attribute of [...previous.attributes])if(!next.hasAttribute(attribute.name)&&!(previous.tagName==='DETAILS'&&attribute.name==='open'))previous.removeAttribute(attribute.name);
  for(const attribute of [...next.attributes])if(previous.getAttribute(attribute.name)!==attribute.value&&!(previous.tagName==='DETAILS'&&attribute.name==='open'))previous.setAttribute(attribute.name,attribute.value);
  const oldKeys=desktopSiblingKeys(previous),newKeys=desktopSiblingKeys(next),wantedKeys=new Set(newKeys.values());
  const keyed=new Map([...oldKeys].map(([node,key])=>[key,node]));
  // Remove obsolete keyed siblings before reconciliation. Merely deleting a
  // transient loading message must not move a live disclosure or native select.
  for(const [node,key]of oldKeys)if(!wantedKeys.has(key))node.remove();
  let cursor=previous.firstChild;
  for(const wanted of [...next.childNodes]){
    const key=newKeys.get(wanted)||'';
    let existing=key?keyed.get(key):cursor;
    if(!existing||existing.parentNode!==previous||existing.nodeType!==wanted.nodeType||existing.nodeName!==wanted.nodeName||(!key&&oldKeys.has(existing))){existing=wanted.cloneNode(true);previous.insertBefore(existing,cursor);}
    else {if(existing!==cursor)previous.insertBefore(existing,cursor);desktopPatchNode(existing,wanted,silent,mode);}
    cursor=existing.nextSibling;
  }
  while(cursor){const stale=cursor;cursor=cursor.nextSibling;stale.remove();}
}
function desktopScrollElements() {
  const nodes=[...content.querySelectorAll('.table-wrap,.desktop-integrity-list,.event-list,.live-console,.terminal-output,.command-terminal-output'),content];
  for(let parent=content.parentElement;parent;parent=parent.parentElement)nodes.push(parent);
  if(document.scrollingElement)nodes.push(document.scrollingElement);
  return [...new Set(nodes)];
}
function desktopCaptureScroll() {
  return desktopScrollElements().map(element=>{
    const rect=element.getBoundingClientRect();
    const anchor=[...element.querySelectorAll('details[data-desktop-key],tr[data-desktop-key]')].find(node=>{
      if(node.closest('[hidden]'))return false;
      const box=node.getBoundingClientRect();return box.height>0&&box.bottom>rect.top&&box.top<rect.bottom;
    });
    return {element,top:element.scrollTop,left:element.scrollLeft,anchor,anchorTop:anchor?.getBoundingClientRect().top};
  });
}
function desktopRestoreScroll(state,anchor=true) {
  for(const saved of state){
    if(!saved.element.isConnected)continue;
    const delta=anchor&&saved.anchor?.isConnected?saved.anchor.getBoundingClientRect().top-saved.anchorTop:0;
    saved.element.scrollTop=saved.top+delta;saved.element.scrollLeft=saved.left;
  }
}
function desktopSelectTab(tab) {
  if(!['members','licenses','distribution','modules'].includes(tab)||tab===desktopLicenseTab)return;
  if(tab!=='members'&&typeof desktopMemberCloseMatching==='function')desktopMemberCloseMatching();
  desktopTabScroll.set(desktopLicenseTab,desktopCaptureScroll());desktopLicenseTab=tab;
  content.querySelectorAll('[data-desktop-tab]').forEach(button=>{const active=button.dataset.desktopTab===tab;button.setAttribute('aria-selected',String(active));button.tabIndex=active?0:-1;});
  content.querySelectorAll('[data-desktop-tab-panel]').forEach(panel=>{panel.hidden=panel.dataset.desktopTabPanel!==tab;});
  const saved=desktopTabScroll.get(tab);if(saved)desktopRestoreScroll(saved,false);
  else for(const element of desktopScrollElements())if(!content.contains(element)||element===content){element.scrollTop=0;element.scrollLeft=0;}
}
const desktopPanels=new Map();
let desktopPanelOwner='',desktopPanelTimer=null,desktopListGeneration=0;
function desktopInvalidatePanels(...keys){
 for(const key of keys.length?keys:[...desktopPanels.keys()]){
  const entry=desktopPanels.get(key);
  if(entry)desktopPanels.set(key,{data:entry.data,at:0,pending:false,error:null});
 }
}
function desktopRequestPanel(key,url,owner){
 if(desktopPanelOwner!==owner){desktopPanels.clear();desktopPanelOwner=owner;}
 let entry=desktopPanels.get(key);if(entry?.pending||entry&&Date.now()-entry.at<10000)return;
 entry={...entry,pending:true,at:Date.now(),error:null};desktopPanels.set(key,entry);
 api(url).then(data=>{if(session?.csrf===owner&&desktopPanelOwner===owner&&desktopPanels.get(key)===entry){entry.data=data;entry.error=null;}}).catch(error=>{if(session?.csrf===owner&&desktopPanels.get(key)===entry)entry.error=error;}).finally(()=>{
  entry.pending=false;if(desktopPanels.get(key)!==entry||session?.csrf!==owner||currentView!=='desktop-licenses')return;
  clearTimeout(desktopPanelTimer);desktopPanelTimer=setTimeout(()=>{if(session?.csrf===owner&&currentView==='desktop-licenses')renderCurrent(true);},80);
 });
}
function desktopPanelMarkup(keys,markup){
 const missing=keys.filter(k=>!desktopPanels.get(k)?.data),bad=keys.filter(k=>desktopPanels.get(k)?.error);
 const status=bad.length?`<div class="desktop-panel-pending" role="status">${esc(bad.join(', '))} 조회 실패 · 이전 자료는 최신 상태가 아닙니다. <button type="button" data-desktop-action="retry-panels">이 영역 다시 조회</button></div>`:missing.length?'<div class="desktop-panel-pending" role="status">이 영역을 별도로 불러오는 중입니다.</div>':'';
 const state=bad.length?'error':missing.length?'loading':'ready';
 return `<div data-desktop-key="panel-status-${esc(keys.join('-'))}" data-panel-keys="${esc(keys.join(','))}" data-panel-state="${state}" data-panel-empty="${missing.length?'true':'false'}">${status}</div>`+(missing.length?'':markup);
}
function desktopFirstPanelContent(previous,next,tab){
 const before=[...previous.querySelectorAll('[data-desktop-tab-panel]')].find(panel=>panel.dataset.desktopTabPanel===tab&&!panel.hidden);
 const after=[...next.querySelectorAll('[data-desktop-tab-panel]')].find(panel=>panel.dataset.desktopTabPanel===tab&&!panel.hidden);
 if(!before||!after)return false;
 const incoming=new Map([...after.querySelectorAll('[data-panel-keys][data-panel-state]')].map(marker=>[marker.dataset.panelKeys,marker]));
 return [...before.querySelectorAll('[data-panel-keys][data-panel-state]')].some(marker=>marker.dataset.panelEmpty==='true'&&incoming.get(marker.dataset.panelKeys)?.dataset.panelEmpty==='false');
}
let desktopWorkspaceRenderedOwner='';
async function renderDesktopLicenses(silent = false) {
  if (!roleIsAdmin()) { content.innerHTML='<div class="empty">관리자만 라이선스를 관리할 수 있습니다.</div>'; return; }
  const requestedQuery=desktopLicenseQuery,requestedStatus=desktopLicenseStatus,generation=++desktopListGeneration;
  desktopWorkflowOwner();
  if(desktopPendingRevoke&&desktopPendingRevoke.owner!==session?.csrf)desktopPendingRevoke=null;
  const query = new URLSearchParams({q:requestedQuery,page:String(desktopLicensePage),pageSize:'25'});
  if (desktopLicenseStatus !== 'ALL') query.set('status', desktopLicenseStatus);
  const owner = session?.csrf;
  // The inventory has no side-panel request. Bind its hidden workspace caches
  // explicitly so a new administrator never inherits the previous session's rows.
  if(desktopPanelOwner!==owner){desktopPanels.clear();desktopPanelOwner=owner;}
  desktopMemberResetOwner(owner);
  if(desktopLicenseTab==='members')desktopMemberRequestPanels(owner);
  if(desktopCachedLicenseOwner!==owner){desktopCachedLicenseOwner=owner;desktopCachedLicensePage=null;}
  if(desktopLicenseTab==='distribution'){
    desktopRequestPanel('bootstrap','/api/desktop/bootstrap',owner);
    desktopRequestPanel('machines','/api/desktop/machines',owner);
  }
  if(desktopLicenseTab==='modules'){
    desktopRequestPanel('baselines','/api/desktop/bootstrap/module-baselines',owner);
    desktopRequestPanel('policy','/api/desktop/bootstrap/integrity-policy',owner);
  }
  const fetchedLicenses=desktopLicenseTab==='licenses';
  const data=fetchedLicenses?await api('/api/desktop/workspace/licenses?'+query):desktopCachedLicensePage||{items:[],counts:{},page:0,pageSize:25,pages:1,filteredCount:0,totalCount:0,serverTime:0};
  if(generation!==desktopListGeneration)return;
  const bootstrapData=desktopPanels.get('bootstrap')?.data||{},baselineData=desktopPanels.get('baselines')?.data||{},machineData=desktopPanels.get('machines')?.data||{},policyData=desktopPanels.get('policy')?.data||{};
  if (currentView !== 'desktop-licenses' || !session || session.csrf !== owner) return;
  if(requestedQuery!==desktopLicenseQuery||requestedStatus!==desktopLicenseStatus)return;
  if(fetchedLicenses)desktopCachedLicensePage=data;
  if(silent&&(desktopLicenseActionPending||!modalEl.classList.contains('hidden')))return;
  desktopBootstrap = bootstrapData.bootstrap || {};
  desktopIntegrityPolicy = policyData.policy || null;
  desktopMachineRows = new Map((machineData.items||[]).map(row=>[row.machineId,row]));
  desktopBootstrapSessions = new Map((desktopBootstrap.sessions || []).map(row=>[String(row.id),row]));
  const rows = Array.isArray(data.items) ? data.items : [];
  desktopLicenseRows = new Map(rows.map(row=>[String(row.id),row]));
  const pageSize=data.pageSize,pages=data.pages,filteredCount=data.filteredCount;
  desktopLicensePage=data.page;
  const counts=data.counts || {};
  const countLabel=status=>Number.isSafeInteger(counts[status])?counts[status].toLocaleString():'—';
  const totalLabel=Number.isSafeInteger(data.totalCount)?data.totalCount.toLocaleString():'—';
  const filtered=!!desktopLicenseQuery || desktopLicenseStatus!=='ALL';
  const tabs=[
    ['members','1대1 매칭','M12 5a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm-6 14v-1a6 6 0 0 1 12 0v1'],
    ['licenses','라이선스','M5 6h14v12H5zM8 10h5m-5 4h8'],
    ['distribution','A/B/O 배포','M14 4c2-2 5-2 6-1 1 5-2 9-7 12l-4-4c1-3 3-5 5-7ZM9 11H5l-2 4 6 0m4 0v4l-4 2v-6m8-7h.01'],
    ['modules','보안 · 검사','m12 3 7 3v5c0 5-7 9-7 9s-7-4-7-9V6Zm-3 9 2 2 4-4']
  ];
  const html=`<div class="desktop-workspace">
    <nav class="desktop-tabs aurora-desktop-tabs" role="tablist" aria-label="회원 · 프로그램 관리">${tabs.map(([tab,label,icon])=>`<button type="button" id="desktop-tab-${tab}" role="tab" data-desktop-tab="${tab}" aria-controls="desktop-tabpanel-${tab}" aria-selected="${desktopLicenseTab===tab}" tabindex="${desktopLicenseTab===tab?0:-1}"><span class="aurora-desktop-tab-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icon}"/></svg></span><span>${label}</span></button>`).join('')}</nav>
    <div id="desktop-tabpanel-members" class="desktop-tab-panel" role="tabpanel" aria-labelledby="desktop-tab-members" data-desktop-tab-panel="members" ${desktopLicenseTab==='members'?'':'hidden'}>${desktopMembersMarkup()}</div>
    <div id="desktop-tabpanel-licenses" class="desktop-tab-panel" role="tabpanel" aria-labelledby="desktop-tab-licenses" data-desktop-tab-panel="licenses" ${desktopLicenseTab==='licenses'?'':'hidden'}>
      <div class="aurora-license-workspace">
      <section class="section-card desktop-license-list" data-desktop-key="license-inventory"><div class="section-head"><div><h3>전체 라이선스 <span class="desktop-record-meta">${totalLabel}</span></h3><p class="small-note" id="desktop-license-result-summary">전체 ${totalLabel}개 · 검색 결과 ${filteredCount.toLocaleString()}개${filtered?` · 필터 적용: ${esc(desktopStatusLabels[desktopLicenseStatus]||'전체 상태')}${desktopLicenseQuery?' · 검색어 '+esc(desktopLicenseQuery):''}`:' · 전체 보기'} · 위 상태 수치는 전체 기준</p></div><span class="small-note" id="desktop-license-updated">최근 갱신 ${desktopDate(data.serverTime)}</span></div>
      <form id="desktop-license-search-form" class="desktop-license-toolbar desktop-list-toolbar"><label class="desktop-search"><span class="sr-only">라이선스 검색</span><input id="desktop-license-search" type="search" maxlength="120" autocomplete="off" placeholder="라이선스 · 회원 · PC · 메모 검색" value="${esc(desktopLicenseQuery)}"></label><label><span class="sr-only">상태</span><select id="desktop-license-filter"><option value="ALL">전체 상태</option>${Object.entries(desktopStatusLabels).map(([value,label])=>`<option value="${value}" ${value===desktopLicenseStatus?'selected':''}>${label}</option>`).join('')}</select></label><button type="submit">검색</button>${filtered?'<button type="button" id="desktop-license-clear" class="ghost">전체 보기</button>':''}</form>
      ${desktopPendingRevoke?'<div class="desktop-context-note" data-desktop-key="pending-license-revoke" role="status">완료를 확인하지 못한 폐기 요청이 있습니다. <button type="button" data-desktop-action="revoke-retry">이전 폐기 결과 확인</button></div>':''}
      <div class="table-wrap"><table id="desktop-license-records" class="desktop-license-table"><thead><tr><th scope="col">라이선스 · 회원</th><th scope="col">상태</th><th scope="col">연결된 PC</th><th scope="col">최초 사용</th><th scope="col">최근 인증</th><th scope="col">관리</th></tr></thead><tbody>${rows.map(row=>`<tr data-desktop-key="license-${esc(row.id)}"><td><div class="desktop-record-primary"><input type="checkbox" data-license-select="${esc(row.id)}" ${desktopSelectedLicenses.has(row.id)?'checked':''} aria-label="라이선스 ${esc(row.label||row.id)} 선택"><div class="desktop-cell"><strong>${esc(row.label||'이름 없는 라이선스')}</strong><span class="desktop-record-meta">${esc(row.memberDisplayName||'PC 인증 후 연결')}</span><small class="desktop-record-meta">${desktopProductMarkup(row)}</small><small class="code muted">${esc(desktopDisplayId(row.displayId||row.id))}</small></div></div></td><td>${desktopStatus(row.status)}</td><td><div class="desktop-cell">${desktopLicenseDevice(row)}${row.appVersion?`<small>v${esc(row.appVersion)}</small>`:''}${row.machineBlocked?'<small class="desktop-machine-blocked">새 실행 차단됨</small>':''}</div></td><td><div class="desktop-cell"><span>${desktopDate(row.activatedAt)}</span><small>${row.consumed?'1회 사용 완료':'최초 사용 대기'}</small></div></td><td>${desktopDate(row.lastVerifiedAt)}</td><td><div class="actions"><button type="button" data-desktop-action="detail" data-id="${esc(row.id)}">상세</button><details class="desktop-row-menu" data-desktop-key="license-menu-${esc(row.id)}"><summary aria-label="${esc(row.label||'라이선스')} 추가 관리">더 보기</summary><div class="actions"><button type="button" data-desktop-action="reissue" data-id="${esc(row.id)}">새 키 발급</button>${row.status!=='REVOKED'?`<button type="button" class="danger" data-desktop-action="revoke" data-id="${esc(row.id)}">라이선스 폐기</button>`:''}</div></details></div></td></tr>`).join('')||`<tr><td colspan="6"><div class="desktop-empty"><strong>${filtered?'검색 결과가 없습니다.':'아직 발급한 라이선스가 없습니다.'}</strong><p>${filtered?'검색어나 상태 조건을 바꿔 다시 확인하세요.':'라이선스를 발급한 뒤 회원에게 연결해 관리하세요.'}</p></div></td></tr>`}</tbody></table></div>
      <div class="desktop-pagination"><span>${rows.length?desktopLicensePage*pageSize+1:0}–${Math.min(filteredCount,(desktopLicensePage+1)*pageSize)} / ${filteredCount}</span><div class="actions"><button type="button" data-desktop-page="-1" ${desktopLicensePage===0?'disabled':''}>이전</button><span>${desktopLicensePage+1} / ${pages}</span><button type="button" data-desktop-page="1" ${desktopLicensePage+1>=pages?'disabled':''}>다음</button></div></div></section>
      <aside class="aurora-license-side" aria-label="라이선스 발급 및 상태">
        <section class="section-card aurora-issue-panel" data-desktop-key="license-page-header">
          <div class="section-head"><div><h3>라이선스 발급</h3><p class="small-note">스토어와 게임 기준으로 제품을 선택합니다.</p></div></div>
          <div class="actions"><button type="button" id="desktop-license-create" class="primary">+ 라이선스 발급</button><button type="button" data-desktop-action="workspace">일괄 작업 · 내보내기</button></div>
        </section>
        <section class="section-card aurora-license-statuses"><div class="section-head"><h3>전체 상태</h3></div><div class="desktop-stats desktop-summary-grid" aria-label="필터와 무관한 전체 라이선스 상태">${Object.entries(desktopStatusLabels).map(([status,label])=>`<button type="button" class="desktop-stat${desktopLicenseStatus===status?' selected':''}" data-desktop-status="${status}" aria-pressed="${desktopLicenseStatus===status}"><span>${label}</span><strong>${countLabel(status)}</strong></button>`).join('')}</div></section>
      </aside></div>
    </div>
    <div id="desktop-tabpanel-distribution" class="desktop-tab-panel" role="tabpanel" aria-labelledby="desktop-tab-distribution" data-desktop-tab-panel="distribution" ${desktopLicenseTab==='distribution'?'':'hidden'}>
      ${desktopPanelMarkup(['bootstrap'],desktopBootstrapMarkup(desktopBootstrap))}
      <details class="section-card desktop-progressive" data-desktop-key="distribution-machine-diagnostics"><summary>PC 차단 기록 · 전체 진단</summary><p class="small-note">개별 회원의 연결된 기기는 회원 상세에서 확인할 수 있습니다.</p>${desktopPanelMarkup(['machines'],desktopMachineListMarkup(machineData))}</details>
    </div>
    <div id="desktop-tabpanel-modules" class="desktop-tab-panel" role="tabpanel" aria-labelledby="desktop-tab-modules" data-desktop-tab-panel="modules" ${desktopLicenseTab==='modules'?'':'hidden'}>
      <header class="desktop-page-header" data-desktop-key="security-page-header"><div><span class="desktop-eyebrow">SECURITY & OPERATIONS</span><h2>보안 · 검사 설정</h2><p>서버 정책과 검사 기준을 관리합니다. 회원별 실행 기록은 회원 상세에서 확인하세요.</p></div><div class="actions"><button type="button" data-desktop-action="security-operations" class="primary">서버 보안 · 배포 운영</button></div></header>
      <div class="desktop-panel-grid" data-desktop-key="security-workspace-links"><section class="section-card"><div class="section-head"><div><h3>보안 검사</h3><p class="small-note">자동 시험, 탐지와 배포물 검사를 확인합니다.</p></div></div><button type="button" data-desktop-action="security-center">보안 검사 열기</button></section><section class="section-card"><div class="section-head"><div><h3>서버 작업</h3><p class="small-note">서버 통계, 일괄 작업과 저장공간을 관리합니다.</p></div></div><div class="actions"><button type="button" data-desktop-action="workspace">작업함 · 저장공간</button><button type="button" data-desktop-action="server-state">복구 · 장치 · 저장소</button></div></section></div>
      ${desktopPanelMarkup(['baselines','policy'],desktopIntegritySettingsMarkup(baselineData,desktopIntegrityPolicy))}
      <details class="section-card desktop-progressive" data-desktop-key="registration-reset-controls"><summary>웹 전체 초기화</summary><div class="section-body"><p class="small-note">키와 웹 저장 데이터를 포함해 새로 시작합니다. 현재 수량·삭제 범위·유지 항목을 다음 화면에서 확인하세요.</p><div class="actions"><button type="button" class="danger" data-desktop-action="web-reset">${typeof desktopPendingWebReset!=='undefined'&&desktopPendingWebReset?'웹 초기화 결과 확인':'웹 전체 초기화 · 키 포함'}</button><button type="button" data-desktop-action="registration-reset">${desktopPendingRegistrationReset?'등록 초기화 결과 확인':'등록·발급 데이터만 초기화'}</button></div></div></details>
    </div>
  </div>`;
  const previous=content.querySelector('.desktop-workspace');
  if(previous&&desktopWorkspaceRenderedOwner===owner){
    // Capture at commit time: a user can scroll while the request is in flight.
    const scroll=desktopCaptureScroll(),template=document.createElement('template');template.innerHTML=html;
    // A first response inserts an entire panel above the loading disclosure.
    // Keep the user's numeric position for that insertion; later report/list
    // updates still follow their stable anchors, including prepended records.
    const firstPanelLoad=desktopFirstPanelContent(previous,template.content.firstElementChild,desktopLicenseTab);
    desktopPatchNode(previous,template.content.firstElementChild,silent);desktopRestoreScroll(scroll,!firstPanelLoad);
  }else content.innerHTML=html;
  desktopWorkspaceRenderedOwner=owner;
  if(typeof rememberAdminView==='function')rememberAdminView('desktop-licenses',owner);
  desktopRenderedQuery=desktopLicenseQuery;desktopRenderedStatus=desktopLicenseStatus;
  desktopMemberRenderedQuery=desktopMemberQuery;desktopMemberRenderedStatus=desktopMemberStatus;
}
function desktopProductProjection(row) {
  if(row?.productAssigned!==true||typeof row.productName!=='string'||!row.productName.trim())return '제품 미지정';
  const channels=Array.isArray(row.productChannelNames)?row.productChannelNames.filter(name=>typeof name==='string'&&name.trim()):[];
  return channels.length?row.productName+' · '+channels.join(', '):row.productName;
}
function desktopProductMarkup(row) {return `<span class="desktop-product-scope">${esc(desktopProductProjection(row))}</span>`;}
async function desktopLoadProducts(owner) {
  const data=await api('/api/desktop/products');
  if(!roleIsAdmin()||session?.csrf!==owner)return null;
  if(data?.version!==2||!Array.isArray(data.products)||data.products.length===0||!Array.isArray(data.channels))throw Error('발급 가능한 제품 목록을 확인하지 못했습니다. 다시 조회하세요.');
  const seenProducts=new Set(),seenChannels=new Set();
  const invalid=()=>Error('발급 가능한 제품 목록의 형식이 올바르지 않습니다.');
  const channels=data.channels.map(row=>{
    if(!row||typeof row.id!=='string'||!/^[a-z][a-z0-9-]{0,39}$/.test(row.id)||seenChannels.has(row.id)||typeof row.name!=='string'||!row.name.trim()||row.name.length>80||typeof row.url!=='string')throw invalid();
    let url;try{url=new URL(row.url);}catch(_){throw invalid();}
    if(url.protocol!=='https:'||url.username||url.password)throw invalid();
    seenChannels.add(row.id);
    return {id:row.id,name:row.name,url:url.href};
  });
  const products=data.products.map(row=>{
    if(!row||typeof row.id!=='string'||!/^[a-z][a-z0-9-]{0,39}\.[a-z0-9-]{1,40}$/.test(row.id)||seenProducts.has(row.id)||typeof row.name!=='string'||!row.name.trim()||row.name.length>80||!Array.isArray(row.channels)||!row.channels.includes(row.category)||new Set(row.channels).size!==row.channels.length||row.channels.some(channel=>!seenChannels.has(channel)))throw invalid();
    seenProducts.add(row.id);
    return {id:row.id,name:row.name,category:row.category,channels:[...row.channels]};
  });
  return {products,channels};
}
function desktopProductChannelOptions({products,channels}) {
  const available=new Set(products.flatMap(row=>row.channels));
  return [{value:'',label:'스토어 · 퍼블리셔를 선택하세요'},...channels.filter(row=>available.has(row.id)).map(row=>({value:row.id,label:row.name}))];
}
function desktopProductDirectory({channels}) {
  return `<details class="desktop-game-directory"><summary>공식 스토어 · 퍼블리셔 게임 목록</summary><p class="small-note">키는 아래 선택 목록에 표시되는 지원 게임에 발급할 수 있습니다.</p><ul>${channels.map(row=>`<li><a href="${esc(row.url)}" target="_blank" rel="noopener noreferrer">${esc(row.name)}</a></li>`).join('')}</ul></details>`;
}
function desktopProductOptions(products,category) {return [{value:'',label:category?'게임을 선택하세요':'스토어 · 퍼블리셔를 먼저 선택하세요'},...products.filter(row=>row.channels.includes(category)).map(row=>({value:row.id,label:row.name}))];}
function desktopBindProductPicker(products,category,product,confirm) {
  const valid=()=>products.some(row=>row.id===product.value&&row.channels.includes(category.value));
  const controls=()=>{product.disabled=!products.some(row=>row.channels.includes(category.value));if(confirm)confirm.disabled=!valid();};
  const changed=()=>{
    const selection=product.value,options=desktopProductOptions(products,category.value);
    product.replaceChildren();
    for(const row of options){const option=document.createElement('option');option.value=row.value;option.textContent=row.label;product.append(option);}
    if(options.some(row=>row.value===selection))product.value=selection;
    controls();
  };
  category.addEventListener('change',changed);product.addEventListener('change',controls);controls();
  return ()=>{category.removeEventListener('change',changed);product.removeEventListener('change',controls);};
}
function desktopIssueFields(label,replacement,catalog,productId) {
  const {products}=catalog;
  const current=products.find(row=>row.id===productId),category=current?.category||'';
  return [{name:'productCategory',label:'스토어 · 퍼블리셔',type:'select',value:category,options:desktopProductChannelOptions(catalog)},
    {name:'productId',label:'허용할 게임 (1개)',type:'select',value:current?.id||'',options:desktopProductOptions(products,category)},
    {name:'label',label:'라이선스 이름 (선택, 최대 120자)',value:label},
    ...(replacement?[{name:'reason',label:'교체 사유 (3~300자)',type:'textarea',value:''}]:[])];
}
function desktopIssueBody(values,products) {
  const product=products.find(row=>row.id===values.productId&&row.channels.includes(values.productCategory));
  if(!product)throw Error('스토어 · 퍼블리셔와 허용할 게임 1개를 선택해주세요.');
  const label=String(values.label||'').trim();if(label.length>120)throw Error('라이선스 이름은 120자 이하로 입력해주세요.');
  return {label,productId:product.id};
}
function desktopReason(value) {
  const reason=String(value||'').trim();if(reason.length<3||reason.length>300)throw Error('처리 사유를 3~300자로 입력해주세요.');return reason;
}
function desktopBindKeyCopy(button,input,owner) {
  button.addEventListener('click',async()=>{
    if(!roleIsAdmin()||session?.csrf!==owner||!input.isConnected||modalEl.classList.contains('hidden'))return;
    try{
      if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(input.value);
      else{input.focus();input.select();if(!document.execCommand('copy'))throw Error('복사할 키를 직접 선택해주세요.');}
      if(session?.csrf===owner)toast('라이선스 키를 복사했습니다.');
    }catch(error){if(session?.csrf===owner)toast(error.message||'복사하지 못했습니다.',true);}
  });
}
async function showDesktopLicenseDetail(id) {
  if(!roleIsAdmin()||!session)throw Error('관리자만 라이선스 상세를 볼 수 있습니다.');
  const owner=session.csrf;
  const data=await api('/api/desktop/licenses/'+encodeURIComponent(id));
  if(!roleIsAdmin()||session?.csrf!==owner||currentView!=='desktop-licenses')return;
  const row=data.license;
  if(!row||String(row.id)!==String(id))throw Error('라이선스 상세를 확인하지 못했습니다.');
  let machineAction='';
  const promise=openModal({title:row.label||'라이선스 상세',html:`${desktopMachineSecurityMarkup(row)}<div class="kv"><div>라이선스 ID</div><div class="code desktop-wrap">${esc(desktopDisplayId(row.displayId||row.id))}</div><div>상태</div><div>${desktopStatus(row.status)}</div><div>허용 제품</div><div>${desktopProductMarkup(row)}</div><div>발급</div><div>${desktopDate(row.issuedAt)}</div><div>최초 등록</div><div>${desktopDate(row.activatedAt)}</div><div>사용 정책</div><div>1회 등록 · 등록 즉시 사용됨 · 재사용 불가</div>${row.expiresAt?'<div>이전 발급 기한</div><div>'+desktopDate(row.expiresAt)+'</div>':''}<div>최초 사용</div><div>${row.consumed?'완료 · 다시 사용 불가':'대기 중'}</div><div>PC</div><div>${esc(row.deviceName||'—')}</div><div>기기 식별자</div><div class="code desktop-wrap">${esc(row.deviceId||'—')}</div><div>버전</div><div>${esc(row.appVersion||'—')}</div><div>최근 인증</div><div>${desktopDate(row.lastVerifiedAt)}</div><div>실행 세션 인증 기한</div><div>${desktopDate(row.leaseExpiresAt)}</div><div>실행 종료</div><div>${desktopDate(row.releasedAt)}</div><div>관리자 폐기</div><div>${desktopDate(row.revokedAt)}</div><div>사유</div><div class="desktop-wrap">${esc(row.reason||'—')}</div></div>`,confirmLabel:'닫기'});
  const machineButton=document.getElementById('desktop-machine-action');
  if(machineButton)machineButton.addEventListener('click',()=>{
    if(!roleIsAdmin()||session?.csrf!==owner||!machineButton.isConnected)return;
    machineAction='unblock';modalConfirm.click();
  });
  try{await promise;}finally{if(session?.csrf===owner)modalBody.replaceChildren();}
  if(machineAction&&roleIsAdmin()&&session?.csrf===owner&&currentView==='desktop-licenses')await showDesktopMachineAction(row,machineAction,owner);
}
function desktopMachineSecurityMarkup(row) {
  const fingerprint=/^[A-F0-9]{64}$/.test(row.machineId||'')?row.machineId:'',blocked=!!row.machineBlocked;
  const digest=/^[a-fA-F0-9]{128}$/.test(row.binarySha512||'')?row.binarySha512:'',crc=/^[A-F0-9]{16}$/.test(row.binaryCrc64||'')?row.binaryCrc64:'';
  return `<section class="desktop-machine-security" aria-labelledby="desktop-machine-security-title"><h3 id="desktop-machine-security-title">PC 접근 · 파일 무결성</h3><div class="kv"><div>PC 지문 (해시)</div><div class="code desktop-wrap">${esc(fingerprint||'연결 후 확인 가능')}</div><div>PC 접근 정책</div><div class="${blocked?'desktop-machine-blocked':''}">${blocked?(row.machinePolicy?.source==='SINGLE_USE'?'1회 사용으로 새 실행 자동 차단':'관리자 차단 기록'):'새 실행 허용'}</div>${row.machinePolicy?`<div>정책 변경</div><div>${desktopDate(row.machinePolicy.changedAt)}</div><div>변경 사유</div><div class="desktop-wrap">${esc(row.machinePolicy.reason||'—')}</div>`:''}<div>B SHA-512</div><div class="code desktop-wrap">${esc(digest||'연결 후 확인 가능')}</div><div>B CRC64</div><div class="code desktop-wrap">${esc(crc||'연결 후 확인 가능')}</div></div><p class="small-note">라이선스를 사용하면 이 PC의 다음 실행이 자동 차단됩니다. 현재 인증된 실행은 계속되며, 관리자 해제 후에는 새 A와 새 키가 필요합니다. 해제해도 사용된 키와 이전 세션은 복구되지 않습니다. 아래 파일 값은 등록된 B 기준이며 실제 검사 결과는 무결성 기록에서 확인하세요.</p>${fingerprint&&blocked?'<button type="button" id="desktop-machine-action">이 PC 차단 해제</button>':''}</section>`;
}
async function showDesktopMachineAction(row,action,owner) {
  if(!roleIsAdmin()||!session||session.csrf!==owner)throw Error('관리자 로그인을 확인해주세요.');
  if(!/^[A-F0-9]{64}$/.test(row.machineId||'')||action!=='unblock')throw Error('해제할 PC 식별 정보를 확인하지 못했습니다.');
  const values=await openModal({title:'이 PC 접근 차단 해제',message:'새 A와 새 키를 이용한 다음 실행을 허용합니다. 현재 실행을 포함한 이전 세션은 폐기되며 사용된 키는 복구되지 않습니다.',html:`<div class="code desktop-wrap desktop-machine-confirm">${esc(row.machineId)}</div>`,fields:[{name:'reason',label:'처리 사유 (3~300자)',type:'textarea',value:''}],confirmLabel:'차단 해제'});
  if(!values||!roleIsAdmin()||session?.csrf!==owner)return;
  await api('/api/desktop/machines/'+encodeURIComponent(row.machineId)+'/unblock',{method:'POST',body:{reason:desktopReason(values.reason),requestId:crypto.randomUUID()}});
  if(!roleIsAdmin()||session?.csrf!==owner)return;
  toast('이 PC 차단을 해제했습니다. 새 A와 새 키가 필요합니다.');
  desktopInvalidatePanels('machines','bootstrap');
  if(currentView==='desktop-licenses')await renderCurrent();
}
async function showDesktopLicenseReceipt(data) {
  if(typeof data.licenseKey!=='string'||!data.licenseKey)throw Error('발급 응답에 라이선스 키가 없습니다. 관리자 기록을 확인해주세요.');
  const id=desktopDisplayId(data.license?.id||'license');
  const promise=openModal({title:'라이선스 발급 완료',message:'키 원문은 발급 화면에서만 확인할 수 있습니다. 아래 KEY를 사용자에게 별도로 전달하세요. A 실행 후 B가 열리면 키를 복사하고 지구를 누릅니다. A 발급 전에 라이선스를 연결할 필요는 없습니다.',html:`<div class="desktop-key-receipt"><p class="desktop-context-note">${desktopProductMarkup(data.license)}</p><label for="desktop-issued-key">새 라이선스 키</label><textarea id="desktop-issued-key" class="code" readonly spellcheck="false" autocomplete="off">${esc(data.licenseKey)}</textarea><div class="actions"><button type="button" id="desktop-key-copy">키 복사</button><button type="button" id="desktop-key-download">텍스트 저장</button></div><p class="small-note">등록이 성공하는 즉시 사용됨으로 처리되며 다시 등록할 수 없습니다. 실행을 마친 뒤 다시 이용하려면 새 실행 파일과 새 키가 필요합니다.</p></div>`,confirmLabel:'저장했어요'});
  const input=document.getElementById('desktop-issued-key');
  const copy=document.getElementById('desktop-key-copy'),download=document.getElementById('desktop-key-download');
  desktopBindKeyCopy(copy,input,session?.csrf);
  download.addEventListener('click',()=>{const blob=new Blob([`SpaceX Windows64\n라이선스 ID: ${id}\n${input.value}\n`],{type:'text/plain;charset=utf-8'}),url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download='SpaceX-License-'+id.replace(/[^a-zA-Z0-9_-]/g,'')+'.txt';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
  try{await promise;}finally{input.value='';if(document.getElementById('desktop-issued-key')===input)modalBody.replaceChildren();}
}
function desktopBootstrapStatus(status) {
  const labels={AVAILABLE:'발급 완료 · 실행 대기',CONSUMED:'다운로드 시작 · 사용됨',STARTED:'A 연결됨',DOWNLOADED:'B 다운로드 완료',CLAIMED:'B 인증 중',EXPIRED:'만료됨',CLOSED:'연결 종료',REVOKED:'폐기됨'};
  return esc(labels[status]||status||'—');
}
function desktopMatchRecordButton(kind,id) {
  return id ? `<button type="button" data-member-action="record-match" data-member-kind="${kind}" data-member-target="${esc(id)}">1대1 매칭</button>` : '';
}
const desktopPracticeDriverName = 'SpaceXPractice.sys';
const desktopPracticeDriverMaxBytes = 4 * 1024 * 1024;
const desktopPracticeDriverSha256 = /^[a-f0-9]{64}$/;
function desktopPracticeDriverReference(data) {
  const reference = data?.practiceDriverReference;
  return reference && typeof reference.sha256 === 'string' && desktopPracticeDriverSha256.test(reference.sha256) &&
    Number.isSafeInteger(reference.revision) && reference.revision > 0 ? reference : null;
}
function desktopPracticeDriverMarkup(data) {
  const reference = desktopPracticeDriverReference(data);
  return `<section id="desktop-practice-driver" class="section-card" aria-labelledby="desktop-practice-driver-title" data-desktop-key="distribution-practice-driver">
    <div class="section-head"><div><h3 id="desktop-practice-driver-title">${desktopPracticeDriverName}</h3><p class="small-note">실습 드라이버 · SHA-256 기준을 등록하고 선택한 파일과 비교합니다.</p></div><span class="desktop-status ${reference?'desktop-status-used':'desktop-status-expired'}">${reference?'기준 등록됨':'기준 미등록'}</span></div>
    ${reference?`<dl class="kv"><dt>기준 SHA-256</dt><dd class="code desktop-wrap">${esc(reference.sha256)}</dd><dt>등록 시각</dt><dd>${desktopDate(reference.updatedAt)}</dd></dl>`:''}
    <div class="actions"><button type="button" data-desktop-action="practice-driver-reference">${reference?'기준 SHA-256 변경':'기준 SHA-256 등록'}</button><button type="button" data-desktop-action="practice-driver-compare">로컬 파일 확인</button></div>
  </section>`;
}
function desktopBootstrapMarkup(data) {
  const artifacts=data.artifacts||{},sessions=Array.isArray(data.sessions)?data.sessions:[],launchers=Array.isArray(data.launchers)?data.launchers:[];
  const ready=!!artifacts.A&&!!artifacts.B;
  const flowBySession=new Map(sessions.filter(row=>row.component!=='O').map(row=>[row.id,row]));
  const roles={A:{name:'일회용 실행기',purpose:'고객에게 전달할 일회용 A의 원본 템플릿'},B:{name:'메인 프로그램',purpose:'A가 내려받아 실행하는 사용자 프로그램'},O:{name:'선택 오버레이',purpose:'인증된 B에서 선택해 실행하는 오버레이'}};
  return `<div id="desktop-bootstrap-panel" class="desktop-distribution-workspace">
    <header class="desktop-page-header" data-desktop-key="distribution-page-header"><div><span class="desktop-eyebrow">PROGRAM DISTRIBUTION</span><h2>A / B / O 실행 파일 배포</h2><p>후보 준비부터 운영 게시, 일회용 A 발급까지 순서대로 진행하세요.</p></div><button type="button" id="desktop-launcher-create" class="primary" ${ready?'':'disabled'}>+ 일회용 A 발급</button></header>
    <section class="section-card" data-desktop-key="distribution-active-artifacts"><div class="section-head"><div><h3>현재 운영 파일</h3><p class="small-note">새 후보를 등록해도 현재 운영 파일은 유지됩니다. 검증 후 게시한 파일만 여기에 표시됩니다.</p></div><button type="button" data-desktop-action="security-operations">운영 조합 확인</button></div>
    <div id="desktop-bootstrap-artifacts" class="desktop-role-grid" role="list">${['A','B','O'].map(component=>{
      const artifact=artifacts[component],role=roles[component];
      return `<article class="desktop-role-card" role="listitem" data-desktop-key="artifact-${component}"><div class="section-head"><span class="desktop-role-letter" aria-hidden="true">${component}</span><span class="desktop-status ${artifact?'desktop-status-used':'desktop-status-expired'}">${artifact?'운영 중':'아직 미게시'}</span></div><h3>${component} · ${role.name}</h3><p>${role.purpose}</p><div class="desktop-record-primary"><strong>${artifact?'v'+esc(artifact.version):'게시된 파일 없음'}</strong></div><p class="desktop-record-meta">${artifact?desktopDate(artifact.createdAt)+' · '+Number(artifact.size||0).toLocaleString()+' bytes':'역할에 맞는 파일을 후보로 등록하세요.'}</p>${component==='B'&&artifact?.backgroundVersion===1?'<p class="desktop-context-note">이전 자동 인증 B입니다. KEY 입력을 지원하는 B 후보를 게시하세요.</p>':''}<button type="button" data-desktop-action="artifact-upload" data-component="${component}">${artifact?'새 후보 등록':'후보 등록'}</button>${artifact?`<details class="desktop-artifact-details" data-desktop-key="artifact-digests-${component}"><summary>파일 식별 · 무결성</summary><dl class="kv"><dt>파일 ID</dt><dd class="code desktop-wrap">${esc(desktopDisplayId(artifact.id))}</dd><dt>SHA-512</dt><dd class="code desktop-wrap">${esc(artifact.sha512||'—')}</dd><dt>CRC64</dt><dd class="code desktop-wrap">${esc(artifact.crc64||'—')}</dd></dl></details>`:''}</article>`;
    }).join('')}</div></section>
    ${desktopPracticeDriverMarkup(data)}
    <section class="section-card aurora-release-steps" data-desktop-key="distribution-timeline"><div class="section-head"><h3>배포 절차</h3></div>
    <ol class="desktop-stage-list" aria-label="배포 순서" data-desktop-key="distribution-workflow"><li class="desktop-stage-item"><span>01</span><div><strong>후보 준비</strong><p>운영 파일 카드에서 새 후보를 등록합니다.</p></div></li><li class="desktop-stage-item"><span>02</span><div><strong>보호 결과 연결</strong><p>변환한 최종 파일과 공개 승인 자료를 연결합니다.</p></div></li><li class="desktop-stage-item"><span>03</span><div><strong>검증 · 운영 게시</strong><p>A/B/O 조합을 확인한 뒤 게시합니다.</p></div></li><li class="desktop-stage-item"><span>04</span><div><strong>일회용 A 발급</strong><p>게시한 템플릿으로 사용자용 A를 발급합니다.</p></div></li></ol></section>
    <div class="desktop-panel-grid" data-desktop-key="distribution-next-actions"><section class="section-card"><div class="section-head"><div><h3>보호할 파일 준비</h3><p class="small-note">서버 정책 연결 또는 외부 보호 작업을 진행합니다.</p></div></div><button type="button" data-desktop-action="executable-protection">패킹 · 암호화 · 난독화</button></section><section class="section-card"><div class="section-head"><div><h3>최종 보호 결과 등록</h3><p class="small-note">같은 보호 작업에서 받은 A/B/O와 공개 승인 JSON을 선택합니다.</p></div></div><div class="actions"><button type="button" data-desktop-action="packed-release">보호 결과 등록</button><button type="button" data-desktop-action="security-operations">조합 검증 · 운영 게시</button></div></section></div>
    <details class="section-card desktop-progressive" data-desktop-key="distribution-issued-records"><summary>일회용 A 발급 기록 <span class="desktop-record-meta">${launchers.length}개</span></summary><p class="small-note">한 번 사용한 A는 다시 사용할 수 없습니다. 아래 기한은 미사용 실행기의 보안 기한입니다.</p>
      <div class="table-wrap"><table id="desktop-bootstrap-launchers" class="desktop-license-table"><thead><tr><th scope="col">발급 이름 · 파일</th><th scope="col">상태</th><th scope="col">발급 시각</th><th scope="col">실행 보안 기한</th><th scope="col">1대1 매칭</th></tr></thead><tbody>${launchers.map(row=>`<tr data-desktop-key="launcher-${esc(row.id)}"><td><div class="desktop-cell"><strong>${esc(row.label||'이름 없는 A')}</strong><small class="code desktop-wrap">${esc(row.downloadName||'—')}</small><details data-desktop-key="launcher-identifiers-${esc(row.id)}"><summary>발급 식별자</summary><p class="code desktop-wrap">A ${esc(desktopDisplayId(row.displayId||row.id))}</p><p class="code desktop-wrap">흐름 ${esc(desktopDisplayId(row.flowId)||'실행 대기')}</p></details></div></td><td>${desktopBootstrapStatus(row.status)}</td><td>${desktopDate(row.issuedAt)}</td><td>${desktopDate(row.expiresAt)}</td><td>${desktopMatchRecordButton('LAUNCHER',row.id)}</td></tr>`).join('')||'<tr><td colspan="5" class="empty">아직 발급한 A가 없습니다. 운영 파일 준비 후 상단에서 발급하세요.</td></tr>'}</tbody></table></div>
    </details>
    <details class="section-card desktop-progressive" data-desktop-key="distribution-session-records"><summary>A → B 실행 기록 <span class="desktop-record-meta">${sessions.length}개</span></summary><p class="small-note">개별 회원의 실행과 무결성 기록은 회원 상세에서 확인할 수 있습니다. 세션 기한은 실행 연결의 보안 기한입니다.</p>
      <div class="table-wrap"><table id="desktop-bootstrap-sessions" class="desktop-license-table"><thead><tr><th scope="col">실행 · PC</th><th scope="col">상태 · B 버전</th><th scope="col">연결된 라이선스</th><th scope="col">최근 인증</th><th scope="col">관리</th></tr></thead><tbody>${sessions.map(row=>`<tr data-desktop-key="session-${esc(row.id)}"><td><div class="desktop-cell"><strong class="code desktop-wrap">${esc(desktopDisplayId(row.flowId||row.id))}</strong><span class="desktop-record-meta desktop-wrap">${esc(row.deviceId||'PC 연결 대기')}</span><small>A ${esc(desktopDisplayId(row.launcherId)||'—')} · ${desktopDate(row.createdAt)}</small></div></td><td><div class="desktop-cell"><strong>${row.status==='CLAIMED'&&['USED','ACTIVE'].includes(row.licenseStatus)?'실행 중':desktopBootstrapStatus(row.status)}</strong><small>${row.version?'B v'+esc(row.version):'B 연결 대기'}</small>${row.codeIntegrityStatus==='REJECTED'?`<small class="desktop-machine-blocked">${row.reason==='INTEGRITY_CRC_COVERAGE_INCOMPLETE'?'필수 CRC 검사 범위 부족 · 실행 거부':'무결성 불일치 · 실행 거부'}</small>`:''}${row.reason?`<small>${esc(row.reason)}</small>`:''}</div></td><td><div class="desktop-cell"><span class="code">${esc(desktopDisplayId(row.licenseId)||'연결 전')}</span>${row.licenseStatus?desktopStatus(row.licenseStatus):'<span class="muted">라이선스 연결 대기</span>'}</div></td><td><div class="desktop-cell"><span>${desktopDate(row.licenseLastVerifiedAt||row.lastVerifiedAt)}</span><small>세션 만료 ${desktopDate(row.expiresAt)}</small></div></td><td><div class="actions">${desktopMatchRecordButton('FLOW',row.component==='O'?flowBySession.get(row.parentSessionId)?.flowId:row.flowId)}${['REVOKED','CLOSED','EXPIRED'].includes(row.status)?'':`<button type="button" class="danger" data-desktop-action="session-revoke" data-id="${esc(row.id)}">실행 폐기</button>`}</div></td></tr>`).join('')||'<tr><td colspan="5" class="empty">아직 실행 기록이 없습니다.</td></tr>'}</tbody></table></div>
    </details>
  </div>`;
}
async function showDesktopPracticeDriverReference() {
  if(!roleIsAdmin()||!session)throw Error('관리자만 기준 SHA-256을 등록할 수 있습니다.');
  const owner = session.csrf, reference = desktopPracticeDriverReference(desktopBootstrap);
  const promise = openModal({title:'SpaceXPractice.sys 기준 SHA-256',message:'서명이 완료된 배포 파일의 SHA-256을 입력하세요. 서버에 저장하는 값은 64자리 해시입니다.',
    html:'<label>기준 SHA-256<input id="desktop-practice-driver-sha256" maxlength="64" spellcheck="false" autocomplete="off"></label><p id="desktop-practice-driver-reference-status" role="status"></p>',confirmLabel:'기준 저장'});
  const input = document.getElementById('desktop-practice-driver-sha256');
  const status = document.getElementById('desktop-practice-driver-reference-status');
  const finish = modalConfirm.onclick;
  const active = () => session?.csrf === owner && document.getElementById(input.id) === input && !modalEl.classList.contains('hidden');
  input.value = reference?.sha256 || '';
  let saving = null, saved = false;
  modalConfirm.onclick = () => {
    if(saving||!active())return;
    const sha256 = input.value.trim().toLowerCase();
    if(!desktopPracticeDriverSha256.test(sha256)){
      status.textContent = 'SHA-256을 16진수 64자리로 입력해주세요.';
      input.focus();
      return;
    }
    modalConfirm.disabled = true;
    input.disabled = true;
    status.textContent = '기준 SHA-256을 저장하는 중입니다.';
    saving = api('/api/desktop/bootstrap/practice-driver-reference',{method:'POST',body:{sha256,expectedRevision:reference?.revision||0}})
      .then(() => { saved = true; if(active())finish(); })
      .catch(error => { if(active())status.textContent = error.message || '기준 SHA-256을 저장하지 못했습니다.'; })
      .finally(() => {
        saving = null;
        if(active()){
          input.disabled = false;
          modalConfirm.disabled = false;
        }
      });
  };
  await promise;
  if(saving)await saving;
  if(document.getElementById(input.id) === input)modalBody.replaceChildren();
  if(saved&&session?.csrf===owner){
    toast('SpaceXPractice.sys 기준 SHA-256을 등록했습니다.');
    desktopInvalidatePanels('bootstrap');
    await renderCurrent();
  }
}
async function showDesktopPracticeDriverComparison() {
  if(!roleIsAdmin()||!session)throw Error('관리자만 실습 드라이버 파일을 확인할 수 있습니다.');
  const owner = session.csrf, reference = desktopPracticeDriverReference(desktopBootstrap);
  const promise = openModal({title:'SpaceXPractice.sys 로컬 파일 확인',message:'이 브라우저에서 선택한 파일의 SHA-256을 계산합니다. 커널 서명과 Windows 설치 여부는 별도로 확인하세요.',
    html:`<label>로컬 파일 (.sys, 최대 4 MiB)<input id="desktop-practice-driver-file" type="file" accept=".sys"></label><dl class="kv"><dt>비교 기준 SHA-256</dt><dd class="code desktop-wrap">${reference?esc(reference.sha256):'미등록'}</dd></dl><p id="desktop-practice-driver-compare-status" role="status"></p><p id="desktop-practice-driver-computed" class="code desktop-wrap" hidden></p>`,confirmLabel:'SHA-256 확인'});
  const input = document.getElementById('desktop-practice-driver-file');
  const status = document.getElementById('desktop-practice-driver-compare-status');
  const computed = document.getElementById('desktop-practice-driver-computed');
  const active = () => session?.csrf === owner && document.getElementById(input.id) === input && !modalEl.classList.contains('hidden');
  const reset = () => {
    status.textContent = '';
    computed.textContent = '';
    computed.hidden = true;
  };
  input.onchange = reset;
  let checking = false;
  modalConfirm.onclick = async () => {
    if(checking||!active())return;
    reset();
    const file = input.files?.[0];
    if(!file||file.name.toLowerCase()!==desktopPracticeDriverName.toLowerCase()||file.size<1||file.size>desktopPracticeDriverMaxBytes){
      status.textContent = '비어 있지 않은 4 MiB 이하의 SpaceXPractice.sys 파일을 선택해주세요.';
      return;
    }
    if(!globalThis.crypto?.subtle){
      status.textContent = '이 브라우저에서 SHA-256을 계산할 수 없습니다. HTTPS로 접속해주세요.';
      return;
    }
    checking = true;
    modalConfirm.disabled = true;
    input.disabled = true;
    status.textContent = '파일의 SHA-256을 계산하는 중입니다.';
    try {
      const buffer = await file.arrayBuffer();
      const digest = await globalThis.crypto.subtle.digest('SHA-256',buffer);
      if(!active()||input.files?.[0]!==file)return;
      const sha256 = Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,'0')).join('');
      status.textContent = reference ? (sha256===reference.sha256?'SHA-256 일치':'SHA-256 불일치') : '비교 기준 미등록';
      computed.textContent = '계산한 SHA-256 · '+sha256;
      computed.hidden = false;
    } catch (_) {
      if(active())status.textContent = '파일의 SHA-256을 계산하지 못했습니다. 다시 시도해주세요.';
    } finally {
      checking = false;
      if(active()){
        input.disabled = false;
        modalConfirm.disabled = false;
      }
    }
  };
  await promise;
  if(document.getElementById(input.id) === input)modalBody.replaceChildren();
}
async function showDesktopArtifactUpload(component) {
  if(!roleIsAdmin()||!session)throw Error('관리자만 실행 파일을 등록할 수 있습니다.');
  if(!['A','B','O'].includes(component))throw Error('등록할 구성 요소를 확인해주세요.');
  const owner=session.csrf,maxBytes=desktopBootstrap?.limits?.maxArtifactBytes||67108864;
  const promise=openModal({title:component+' 실행 파일 등록',message:component==='A'?'일회용 A 발급에 사용할 Windows64 실행기 템플릿을 등록합니다.':component==='O'?'인증된 B를 통해 발급할 Windows64 Overlay 후보를 등록합니다.':'A가 내려받을 사용자용 Windows64 B 후보를 등록합니다. 운영 게시 전에는 현재 버전이 바뀌지 않습니다.',html:`<label>실행 파일 (.exe)<input id="desktop-artifact-file" type="file" accept=".exe,application/octet-stream"></label><p class="small-note">최대 ${Math.floor(maxBytes/1048576)}MB · 등록은 후보 저장만 수행하며 현재 운영 A/B/O는 바꾸지 않습니다.</p><label>공개 배포 승인 (.approval.json, 선택)<input id="desktop-artifact-approval" type="file" accept=".json,application/json"></label><p class="small-note">개인키를 업로드하지 마세요. 후보 등록 후 서버 보안 · 배포 운영에서 A/B/O를 검증하고 게시하세요.</p><label>이 최종 EXE의 배포 명세 ID (선택, 명세 강제 정책이면 필수)<input id="desktop-artifact-manifest" type="text" maxlength="128" autocomplete="off"></label><p class="small-note">명세 ID는 이 EXE의 최종 해시와 일치해야 합니다. 패킹 전 원본 명세 ID는 패킹 결과에 사용할 수 없습니다.</p><button type="button" id="desktop-artifact-packed-register">패킹한 A/B/O는 보호 결과 등록으로 연결</button><p id="desktop-artifact-status" role="status" aria-live="polite"></p>`,fields:[{name:'version',label:'버전',value:desktopBootstrap?.artifacts?.[component]?.version||'1.0.0'}],confirmLabel:'후보 등록'});
  const fileInput=document.getElementById('desktop-artifact-file'),versionInput=modalBody.querySelector('[data-modal-field="version"]'),status=document.getElementById('desktop-artifact-status'),finish=modalConfirm.onclick;
  let uploaded=false,busy=false,nextPacked=false;
  document.getElementById('desktop-artifact-packed-register').onclick=()=>{if(!busy&&session?.csrf===owner){nextPacked=true;modalCancel.click();}};
  modalConfirm.onclick=async()=>{
    if(busy||!session||session.csrf!==owner)return;
    try {
      const file=fileInput.files?.[0],version=versionInput.value.trim();
      if(!file||!file.size||!/\.exe$/i.test(file.name))throw Error('비어 있지 않은 .exe 실행 파일을 선택해주세요.');
      if(file.size>maxBytes)throw Error('실행 파일이 서버의 업로드 크기 제한을 초과합니다.');
      if(!/^\d+(?:\.\d+){0,3}$/.test(version))throw Error('버전을 1.0.0 형식으로 입력해주세요.');
      const approvalFile=document.getElementById('desktop-artifact-approval').files?.[0],headers={};
      if(approvalFile){
        if(approvalFile.size>16384)throw Error('공개 승인 파일은 16KiB 이하여야 합니다.');
        const text=await approvalFile.text();if(text.includes('PRIVATE KEY'))throw Error('개인키는 업로드할 수 없습니다.');
        const info=JSON.parse(text),a=info.approval;
        if(info.component!==component||info.version!==version||!a||!/^[a-f0-9]{64}$/.test(a.keyId)||!/^[A-Za-z0-9+/]{86}==$/.test(a.signature))throw Error('구성 요소·버전·공개 승인 자료를 확인해주세요.');
        headers['x-game-release-key-id']=a.keyId;headers['x-game-release-signature']=a.signature;
      }
      if(!session||session.csrf!==owner)return;
      busy=true;modalConfirm.disabled=true;fileInput.disabled=true;versionInput.disabled=true;
      status.textContent='실행 파일을 업로드하고 서버에서 검증하고 있습니다.';
      const releaseManifestId=document.getElementById('desktop-artifact-manifest').value.trim();
      if(releaseManifestId&&!/^[a-f0-9]{128}$/.test(releaseManifestId))throw Error('배포 명세 ID는 소문자 16진수 128자리여야 합니다.');
      const query=new URLSearchParams({component,version,fileName:file.name,...(releaseManifestId?{releaseManifestId}:{})});
      await api('/api/desktop/bootstrap/artifacts?'+query,{method:'POST',rawBody:file,headers});
      uploaded=true;
      if(session?.csrf===owner&&document.getElementById('desktop-artifact-file')===fileInput&&!modalEl.classList.contains('hidden')){toast(component+' 후보를 등록했습니다. 서버 보안 · 배포 운영에서 A/B/O를 게시하세요.');finish();}
    } catch(error) { if(document.getElementById('desktop-artifact-file')===fileInput)status.textContent=(error.code==='SECURITY_MANIFEST_ARTIFACT_MISMATCH'?'선택한 명세와 최종 EXE가 일치하지 않습니다. 패킹 결과라면 [패킹한 A/B/O는 보호 결과 등록으로 연결]에서 최종 결과용 새 명세를 연결하세요.':error.message||'업로드하지 못했습니다. 같은 파일로 다시 시도해주세요.')+(error.code?' · 오류 코드: '+error.code:''); }
    finally {busy=false;if(document.getElementById('desktop-artifact-file')===fileInput){modalConfirm.disabled=false;fileInput.disabled=false;versionInput.disabled=false;}}
  };
  try {await promise;} finally {if(document.getElementById('desktop-artifact-file')===fileInput)modalBody.replaceChildren();}
  if(nextPacked&&session?.csrf===owner)await showDesktopPackedRelease();
  if((uploaded||nextPacked)&&session?.csrf===owner){desktopInvalidatePanels();await renderCurrent();}
}
async function downloadDesktopLauncher(data,owner) {
  if(!roleIsAdmin()||!session||session.csrf!==owner)throw Error('관리자 로그인을 확인해주세요.');
  const id=String(data.launcherId||''),path='/api/desktop/bootstrap/launchers/'+encodeURIComponent(id)+'/download';
  if(!id||data.downloadUrl!==path)throw Error('A 다운로드 경로를 확인하지 못했습니다.');
  const downloadName=String(data.downloadName||'');
  if(!/^[a-f0-9]{32}\.exe$/.test(downloadName))throw Error('서버가 발급한 실행 파일 이름을 확인하지 못했습니다.');
  const response=await fetch(path,{method:'GET',credentials:'same-origin',headers:{Accept:'application/octet-stream'}});
  if(response.status===401){showLogin();throw Error('로그인이 만료되었습니다.');}
  if(!response.ok){let error;try{error=await response.json();}catch(_){}throw Error(error?.message||readableApiError(error?.error||'HTTP_'+response.status));}
  const disposition=response.headers?.get('Content-Disposition');
  if(disposition!==('attachment; filename=\"'+downloadName+'\"'))throw Error('실행 파일 이름이 발급 내역과 일치하지 않습니다.');
  const blob=await response.blob();
  if(!session||session.csrf!==owner)return;
  const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=downloadName;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function showDesktopLauncherReceipt(data,owner) {
  const promise=openModal({title:'일회용 A 발급 완료',message:'발급한 실행 파일을 사용자에게 전달하세요. A 실행 후 B가 열리면 전달받은 키를 복사하고 지구를 누르세요. 이 A에 라이선스를 미리 연결하지 않습니다. 관리자 진단은 웹에서 확인하세요.',html:`<div class="kv"><div>A 발급 ID</div><div class="code desktop-wrap">${esc(desktopDisplayId(data.launcherId))}</div><div>파일 이름</div><div class="code desktop-wrap">${esc(data.downloadName)}</div><div>미사용 실행 보안 기한</div><div>${desktopDate(data.expiresAt)}</div></div><button type="button" id="desktop-launcher-download" class="primary wide">실행 파일 다운로드</button><p id="desktop-launcher-download-status" role="status" aria-live="polite"></p>`,confirmLabel:'닫기'});
  const button=document.getElementById('desktop-launcher-download'),status=document.getElementById('desktop-launcher-download-status');
  button.onclick=async()=>{button.disabled=true;status.textContent='A 실행 파일을 준비하고 있습니다.';try{await downloadDesktopLauncher(data,owner);if(session?.csrf===owner){status.textContent='다운로드를 시작했습니다. 발급한 이름 그대로 실행할 PC에 전달하세요.';button.textContent='다시 다운로드';}}catch(error){status.textContent=error.message||'다운로드하지 못했습니다. 다시 시도해주세요.';}finally{button.disabled=false;}};
  try{await promise;}finally{if(document.getElementById('desktop-launcher-download')===button)modalBody.replaceChildren();}
}
async function createDesktopLauncher() {
  if(!roleIsAdmin()||!session)throw Error('관리자만 A를 발급할 수 있습니다.');
  if(desktopPendingLauncher&&desktopPendingLauncher.owner!==session.csrf)desktopPendingLauncher=null;
  if(desktopPendingLauncher){
    const confirm=await openModal({title:'이전 A 발급 결과 확인',message:'응답을 받지 못한 요청을 동일한 발급 ID로 다시 확인합니다.',confirmLabel:'결과 다시 확인'});if(!confirm)return;
  } else {
    const values=await openModal({title:'사용자용 일회용 A 발급',message:'라이선스를 미리 발급하거나 A에 연결하지 않습니다. 사용자가 A를 실행하면 키를 복사하고 B의 지구를 누릅니다. KEY 발급과 전달은 별도로 진행하세요.',fields:[{name:'label',label:'발급 이름 (선택, 최대 120자)',value:''}],confirmLabel:'A 발급'});if(!values)return;
    const label=String(values.label||'').trim();if(label.length>120)throw Error('발급 이름은 120자 이하로 입력해주세요.');
    desktopPendingLauncher={owner:session.csrf,body:{requestId:crypto.randomUUID(),label}};
  }
  const pending=desktopPendingLauncher;if(!pending||session?.csrf!==pending.owner)return;
  let data;try{data=await api('/api/desktop/bootstrap/launchers',{method:'POST',body:pending.body});}catch(error){if(error.status&&error.status<500)desktopPendingLauncher=null;throw error;}
  desktopPendingLauncher=null;if(session?.csrf!==pending.owner)return;
  await showDesktopLauncherReceipt(data,pending.owner);desktopInvalidatePanels('bootstrap');await renderCurrent();
}
async function handleDesktopLicenseAction(event) {
  const target=event.target.closest('button');if(!target)return false;
  if(target.dataset.memberAction)return handleDesktopMemberAction(target);
  if(target.dataset.desktopTab){desktopSelectTab(target.dataset.desktopTab);await renderCurrent(true);return true;}
  if(target.dataset.desktopStatus){desktopLicenseStatus=target.dataset.desktopStatus;desktopLicensePage=0;await renderCurrent();return true;}
  if(target.dataset.desktopPage){desktopLicensePage+=Number(target.dataset.desktopPage);await renderCurrent();return true;}
  if(target.id==='desktop-license-clear'){desktopLicenseQuery='';desktopLicenseStatus='ALL';desktopLicensePage=0;document.getElementById('desktop-license-search').value='';document.getElementById('desktop-license-filter').value='ALL';await renderCurrent();return true;}
  const action=target.id==='desktop-integrity-policy-edit'?'integrity-policy':target.id==='desktop-module-baseline-add'?'baseline-upload':target.dataset.desktopMachine?'machine-unblock':target.id==='desktop-license-create'?'create':target.id==='desktop-launcher-create'?'launcher-create':target.dataset.desktopAction;
  if(!action)return false;if(!roleIsAdmin())throw Error('관리자만 사용할 수 있습니다.');
  if(desktopLicenseActionPending)return true;
  const row=action==='machine-unblock'?desktopMachineRows.get(target.dataset.desktopMachine):action==='session-revoke'?desktopBootstrapSessions.get(target.dataset.id):desktopLicenseRows.get(target.dataset.id);
  if(!['create','artifact-upload','practice-driver-reference','practice-driver-compare','launcher-create','baseline-upload','integrity-policy','security-operations','security-center','server-state','registration-reset','web-reset','workspace','executable-protection','packed-release','retry-panels','revoke-retry'].includes(action)&&!row)throw Error('목록을 새로고침한 후 다시 선택해주세요.');
  const actionOwner=session?.csrf;
  desktopLicenseActionPending=true;target.disabled=true;
  try{
    if(action==='retry-panels'){for(const x of desktopPanels.values())if(x.error)x.at=0;await renderCurrent();return true;}
    if(action==='web-reset'){await showDesktopWebReset();if(session?.csrf===actionOwner){desktopInvalidatePanels();await renderCurrent();}return true;}
    if(action==='registration-reset'){await showDesktopRegistrationReset();if(session?.csrf===actionOwner){desktopInvalidatePanels();await renderCurrent();}return true;}
    if(action==='workspace'){await showDesktopWorkspace();return true;}
    if(action==='packed-release'){await showDesktopPackedRelease();desktopInvalidatePanels();await renderCurrent();return true;}
    if(action==='executable-protection'){await showDesktopExecutableProtection();desktopInvalidatePanels();await renderCurrent();return true;}
    if(action==='server-state'){await showDesktopServerState();desktopInvalidatePanels();await renderCurrent();return true;}
    if(action==='security-center'){await showDesktopSecurityCenter();return true;}
    if(action==='security-operations'){await showDesktopSecurityOperations();desktopInvalidatePanels();await renderCurrent();return true;}
    if(action==='integrity-policy'){await showDesktopIntegrityPolicy();return true;}
    if(action==='baseline-upload'){await showDesktopBaselineUpload();return true;}
    if(action==='machine-unblock'){await showDesktopMachineAction(row,'unblock',session.csrf);return true;}
    if(action==='artifact-upload'){await showDesktopArtifactUpload(target.dataset.component);return true;}
    if(action==='practice-driver-reference'){await showDesktopPracticeDriverReference();return true;}
    if(action==='practice-driver-compare'){await showDesktopPracticeDriverComparison();return true;}
    if(action==='launcher-create'){await createDesktopLauncher();return true;}
    if(action==='session-revoke'){
      const values=await openModal({title:'A → B 실행 폐기',message:`${desktopDisplayId(row.flowId||row.id)}\n이 실행의 서버 인증을 종료합니다. 기록은 유지됩니다.`,fields:[{name:'reason',label:'폐기 사유 (3~300자)',type:'textarea',value:''}],danger:true,confirmLabel:'실행 폐기'});
      if(!values)return true;
      await api('/api/desktop/bootstrap/sessions/'+encodeURIComponent(row.id)+'/revoke',{method:'POST',body:{reason:desktopReason(values.reason)}});toast('실행 인증을 폐기했습니다.');desktopInvalidatePanels('bootstrap');await renderCurrent();return true;
    }
    if(action==='detail'){await showDesktopUnifiedDetail(row.id);return true;}
    if(action==='revoke'||action==='revoke-retry'){
      if(desktopPendingRevoke&&desktopPendingRevoke.owner!==actionOwner)desktopPendingRevoke=null;
      if(desktopPendingRevoke){
        const pending=desktopPendingRevoke;
        const confirm=await openModal({title:'이전 폐기 결과 확인',message:`${pending.label}\n응답을 받지 못한 폐기 요청의 결과를 같은 요청으로 확인합니다.`,confirmLabel:'결과 다시 확인'});
        if(!confirm||!roleIsAdmin()||session?.csrf!==pending.owner)return true;
      }else{
        if(!row)return true;
        const values=await openModal({title:'라이선스 폐기',message:`${row.label||desktopDisplayId(row.id)}\n이 라이선스의 인증을 종료합니다. 사용 기록은 유지되며 되돌릴 수 없습니다.`,fields:[{name:'reason',label:'폐기 사유 (3~300자)',type:'textarea',value:''}],danger:true,confirmLabel:'폐기'});
        if(!values||!roleIsAdmin()||session?.csrf!==actionOwner)return true;
        desktopPendingRevoke={owner:actionOwner,label:row.label||desktopDisplayId(row.id),url:'/api/desktop/licenses/'+encodeURIComponent(row.id)+'/revoke',body:{requestVersion:2,requestId:crypto.randomUUID(),reason:desktopReason(values.reason)}};
      }
      const pending=desktopPendingRevoke;
      try{await api(pending.url,{method:'POST',body:pending.body});}catch(error){if(error.status&&error.status<500&&desktopPendingRevoke===pending)desktopPendingRevoke=null;throw error;}
      if(desktopPendingRevoke===pending)desktopPendingRevoke=null;
      if(!roleIsAdmin()||session?.csrf!==pending.owner)return true;
      toast('라이선스를 폐기했습니다.');desktopInvalidatePanels('bootstrap','machines');await renderCurrent();return true;
    }
    if(action==='create'||action==='reissue'){
      if(desktopPendingIssue && desktopPendingIssue.owner !== session.csrf) desktopPendingIssue=null;
      if(desktopPendingIssue){
        const pending=desktopPendingIssue;
        const confirm=await openModal({title:'이전 발급 결과 확인',message:'응답을 받지 못한 발급 요청이 있습니다. 중복 발급 없이 동일한 요청의 결과를 다시 확인합니다.',confirmLabel:'결과 다시 확인'});
        if(!confirm)return true;
        if(!roleIsAdmin()||session?.csrf!==pending.owner)return true;
        let data;try{data=await api(pending.url,{method:'POST',body:pending.body});}catch(error){if(error.status&&error.status<500&&desktopPendingIssue===pending)desktopPendingIssue=null;throw error;}desktopPendingIssue=null;if(!session||session.csrf!==pending.owner)return true;await showDesktopLicenseReceipt(data);await renderCurrent();return true;
      }
      const replacement=action==='reissue';
      const catalog=await desktopLoadProducts(actionOwner);if(!catalog)return true;
      const {products}=catalog;
      const prompt=openModal({title:replacement?'기존 키를 폐기하고 새 게임 키 발급':'게임 라이선스 발급',message:replacement?'기존 라이선스는 즉시 폐기됩니다. 선택한 게임 1개를 허용하는 새 키를 발급합니다.':'선택한 게임을 허용하는 키를 발급합니다. 키는 1회 등록 후 재사용할 수 없습니다.',html:desktopProductDirectory(catalog),fields:desktopIssueFields(row?.label||'',replacement,catalog,row?.productId||''),danger:replacement,confirmLabel:replacement?'교체 발급':'발급'});
      const unbind=desktopBindProductPicker(products,modalBody.querySelector('[data-modal-field="productCategory"]'),modalBody.querySelector('[data-modal-field="productId"]'),modalConfirm);
      let values;try{values=await prompt;}finally{unbind();}
      if(!values||!roleIsAdmin()||session?.csrf!==actionOwner)return true;const body=desktopIssueBody(values,products);if(replacement)body.reason=desktopReason(values.reason);
      body.requestVersion=2;body.requestId=crypto.randomUUID();
      desktopPendingIssue={owner:session.csrf,url:'/api/desktop/licenses'+(replacement?'/'+encodeURIComponent(row.id)+'/reissue':''),body};
      const owner=session.csrf;
      let data;try{data=await api(desktopPendingIssue.url,{method:'POST',body});}catch(error){if(error.status && error.status<500)desktopPendingIssue=null;throw error;}
      desktopPendingIssue=null;
      if(!session||session.csrf!==owner)return true;
      await showDesktopLicenseReceipt(data);await renderCurrent();return true;
    }
    return false;
  }finally{desktopLicenseActionPending=false;if(target.isConnected)target.disabled=false;}
}
content.addEventListener('keydown',event=>{
  const tab=event.target.closest('[data-desktop-tab]');if(!tab||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
  event.preventDefault();const tabs=['members','licenses','distribution','modules'],at=tabs.indexOf(desktopLicenseTab),next=event.key==='Home'?tabs[0]:event.key==='End'?tabs[tabs.length-1]:tabs[(at+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length];desktopSelectTab(next);renderCurrent(true);document.getElementById('desktop-tab-'+next)?.focus({preventScroll:true});
});
content.addEventListener('submit',async event=>{
  if(event.target.id!=='desktop-license-search-form')return;event.preventDefault();
  desktopLicenseQuery=document.getElementById('desktop-license-search').value.trim();desktopLicenseStatus=document.getElementById('desktop-license-filter').value;desktopLicensePage=0;await renderCurrent();
});
content.addEventListener('change',async event=>{
  if(event.target.id!=='desktop-license-filter')return;desktopLicenseStatus=event.target.value;desktopLicensePage=0;await renderCurrent();
});
function desktopMachineListMarkup(data) {
 const rows=(data.items||[]).slice(0,100);
 return `<section id="desktop-machine-panel" class="section-card"><div class="section-head"><div><h3>PC 자동 차단 기록</h3><p class="small-note">키 사용 즉시 다음 실행이 차단됩니다. 현재 인증된 실행은 허용하며, 해제는 관리자만 가능합니다.</p></div></div><div class="table-wrap"><table><thead><tr><th>PC 지문</th><th>정책</th><th>변경 시각</th><th>관리</th></tr></thead><tbody>${rows.map(row=>`<tr data-desktop-key="machine-${esc(row.machineId)}"><td class="code desktop-wrap">${esc(row.machineId)}</td><td>${row.blocked?(row.source==='SINGLE_USE'?'1회 사용 · 새 실행 차단':'관리자 차단 기록'):'새 실행 허용'}<small class="desktop-block">${esc(row.reason||'')}</small></td><td>${desktopDate(row.changedAt)}</td><td>${row.blocked?`<button type="button" data-desktop-machine="${esc(row.machineId)}">차단 해제</button>`:'—'}</td></tr>`).join('')||'<tr><td colspan="4">아직 차단 기록이 없습니다.</td></tr>'}</tbody></table></div></section>`;
}
function desktopIntegrityPolicyMarkup(policy) {
 if(!policy)return '<div class="desktop-integrity-policy"><strong>서버 검사 정책을 확인하지 못했습니다.</strong></div>';
 const names=Array.isArray(policy.requiredModules)?policy.requiredModules:[],missing=Array.isArray(policy.missingBaselines)?policy.missingBaselines:[];
 const missingExtended=Array.isArray(policy.missingExtendedBaselines)?policy.missingExtendedBaselines:[];
 const unsupported=Array.isArray(policy.unsupportedRequiredModules)?policy.unsupportedRequiredModules:names.filter(name=>String(name).length>64);
 return `<div class="desktop-integrity-policy"><div class="desktop-integrity-policy-head"><div><strong>필수 모듈 서버 기준 검사 · ${policy.enabled?'켜짐':'꺼짐'}</strong><p class="small-note">기본값은 꺼짐입니다. 켜면 전체 모듈 목록의 측정 완료와 필수 DLL의 등록 기준 일치를 확인해야 다음 인증을 허용합니다.</p></div><button type="button" id="desktop-integrity-policy-edit">정책 설정</button></div><div class="desktop-integrity-policy-info"><span>필수 DLL <b class="code">${esc(names.join(', ')||'없음')}</b></span><span>확장 해시 필수 검증 <b>${policy.requireExtendedHashes?'켜짐':'꺼짐 · 기본값'}</b></span><span>정책 버전 ${Number(policy.revision)||0} · ${desktopDate(policy.updatedAt)}</span><span>허용 측정 간격 A ${Math.round(Number(policy.freshnessMs?.A||0)/1000)}초 / B ${Math.round(Number(policy.freshnessMs?.B||0)/1000)}초 / O ${Math.round(Number(policy.freshnessMs?.O||0)/1000)}초</span></div>${unsupported.length?'<p class="small-note desktop-machine-blocked">지원하지 않는 이전 필수 DLL 이름 (확장자 포함 64자 초과): '+unsupported.map(name=>esc(name)).join(', ')+'</p>':''}<p class="small-note ${missing.length?'desktop-machine-blocked':''}">${missing.length?'내보내기 테이블(EAT) 기준이 없는 필수 DLL: '+esc(missing.join(', ')):'필수 DLL 이름의 실행 코드·EAT 기준 등록 완료 · 접속 PC의 실제 파일 버전까지 일치해야 통과합니다.'}</p>${missingExtended.length?'<p class="small-note">XXH3-128 / BLAKE3 기준 보완 필요: '+esc(missingExtended.join(', '))+' · 같은 신뢰할 DLL 원본을 재등록하세요.</p>':''}<p class="small-note">정상 PC도 Windows 업데이트로 DLL 버전이 달라지면 거부될 수 있습니다. 사용하는 각 Windows 버전의 신뢰할 원본을 먼저 등록하세요. 파일 기준만 있는 이전 등록 DLL은 같은 원본을 다시 등록해 EAT와 XXH3-128 / BLAKE3 기준을 추가해야 합니다. 정책 변경 후에는 새 정책에 맞는 측정이 필요하며, 꺼도 이미 폐기된 세션은 복구되지 않습니다.</p></div>`;
}
function desktopModuleCoverage(module) {
 const names={SECTION_HASHED:'읽기 전용 실행 섹션으로 검사',NO_EXPORTS:'내보내기 없음',INVALID_EXPORT_TABLE:'내보내기 정보 오류',NOT_MEASURED:'내보내기 정보 미측정'};
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'—';
 return `<small class="desktop-block">API 범위 안내: ${esc(names[module.exportCoverage]||'정보 없음')}<br>실행 섹션 ${count(module.executableSections)} · 내보내기 ${count(module.exportCount)} · 코드 내보내기 ${count(module.codeExportCount)} · 전달 내보내기 ${count(module.forwardedExportCount)}</small>`;
}
function desktopExportTableStatus(value) {
 const states={MEASURED:'측정 완료',NO_EXPORTS:'내보내기 없음',UNSUPPORTED_EXPORT_LAYOUT:'지원하지 않는 내보내기 배치',READ_ERROR:'측정 실패'};
 return states[value]||'측정 정보 없음';
}
function desktopExtendedHashMarkup(title,expectedXxh3_128,observedXxh3_128,expectedBlake3,observedBlake3,verified,comparisonStatus='') {
 const measured=!!observedXxh3_128&&!!observedBlake3,registered=!!expectedXxh3_128&&!!expectedBlake3;
 const notReached=comparisonStatus==='NOT_REACHED',missing=notReached?'당시 값 저장 안 됨':'미측정';
 const mismatch=!notReached&&measured&&registered&&(String(expectedXxh3_128).toLowerCase()!==String(observedXxh3_128).toLowerCase()||String(expectedBlake3).toLowerCase()!==String(observedBlake3).toLowerCase());
 const status=notReached?(measured?'비교 단계 미도달 · 값만 보관':'비교 단계 미도달 · 당시 값 저장 안 됨'):!measured?'미측정 · 검증 안 됨':!registered?'서버 기준 미등록 · 검증 안 됨':mismatch?'서버 기준 불일치':verified===true?'서버 확장 해시 기준 일치':'서버 검증 안 됨';
 return `<div class="desktop-extended-hashes"><strong class="${mismatch?'desktop-machine-blocked':''}">${esc(title)} · ${status}</strong><span class="code desktop-wrap">XXH3-128 기준: ${esc(expectedXxh3_128||(notReached?'당시 기준 저장 안 됨':'미등록'))}<br>XXH3-128 측정: ${esc(observedXxh3_128||missing)}<br>BLAKE3 기준: ${esc(expectedBlake3||(notReached?'당시 기준 저장 안 됨':'미등록'))}<br>BLAKE3 측정: ${esc(observedBlake3||missing)}</span></div>`;
}
function desktopOwnExtendedHashesMarkup(row){
 const comparison=row.hashComparisonStatus==='NOT_REACHED'||row.status==='REJECTED'&&/^(?:POINTER_GRAPH_|RUNTIME_GRAPH_)/.test(row.reason||'')?'NOT_REACHED':'';
 return desktopExtendedHashMarkup('파일 확장 해시',row.expectedFileXxh3_128,row.observedFileXxh3_128,row.expectedFileBlake3,row.observedFileBlake3,row.fileExtendedVerified??row.extendedHashesVerified,comparison)+desktopExtendedHashMarkup('코드 확장 해시',row.expectedXxh3_128,row.observedXxh3_128,row.expectedBlake3,row.observedBlake3,row.codeExtendedVerified??row.extendedHashesVerified,comparison);
}
function desktopCrcRolesMarkup(comparison){
 if(!comparison||!Array.isArray(comparison.signals))return '';
 const names={ecma182:'CRC64/ECMA-182',nvme:'CRC64/NVME',jones:'CRC64/JONES',xz:'CRC64/XZ',we:'CRC64/WE',iso:'CRC64/ISO',crc32c:'CRC32C',crc16_arc:'CRC16/ARC',crc8_smbus:'CRC8/SMBUS'};
 const labels={MATCH:'기준 일치',MISMATCH:'불일치',PARTIAL:'일부 범위만 측정',UNAVAILABLE:'측정 범위 미제공',FAILED:'측정 실패'};
 return `<div class="desktop-crc-roles"><strong>독립 CRC 측정 · ${comparison.complete?'전체 범위':'일부 범위 미제공'}</strong><div class="table-wrap"><table><thead><tr><th>검사 계층</th><th>서버 비교</th></tr></thead><tbody>${comparison.signals.map(row=>`<tr><td>${esc(names[row.role]||row.role)}</td><td class="${['MISMATCH','FAILED'].includes(row.status)?'desktop-machine-blocked':''}">${esc(labels[row.status]||row.status)}${row.reason?'<small class="desktop-block">'+esc(row.reason)+'</small>':''}</td></tr>`).join('')}</tbody></table></div></div>`;
}
function desktopExportTableMarkup(module) {
 const comparable=!!module.expectedExportTableSha512&&!!module.expectedExportTableCrc64;
 const mismatch=comparable&&module.exportTableStatus!==undefined&&(module.exportTableStatus!=='MEASURED'||module.exportTableSha512!==module.expectedExportTableSha512||module.exportTableCrc64!==module.expectedExportTableCrc64);
 const result=module.exportTableVerified?'서버 EAT 기준 일치':mismatch?'서버 EAT 기준 불일치':comparable?'서버 EAT 확인 안 됨':'서버 EAT 기준 없음 · 검증 안 됨';
 return `<div class="desktop-export-table"><strong class="${mismatch?'desktop-machine-blocked':''}">내보내기 테이블(EAT) · ${esc(result)}</strong><small class="desktop-block">${esc(desktopExportTableStatus(module.exportTableStatus))}</small><span class="code desktop-wrap">측정 SHA-512: ${esc(module.exportTableSha512||'없음')}<br>측정 CRC64: ${esc(module.exportTableCrc64||'없음')}<br>서버 SHA-512: ${esc(module.expectedExportTableSha512||'미등록')}<br>서버 CRC64: ${esc(module.expectedExportTableCrc64||'미등록')}</span>${desktopExtendedHashMarkup('EAT 확장 해시',module.expectedExportTableXxh3_128,module.exportTableXxh3_128,module.expectedExportTableBlake3,module.exportTableBlake3,module.exportTableExtendedVerified)}</div>`;
}
function desktopOwnedRuntimeMarkup(graph){
 if(!graph||typeof graph!=='object')return '';
 const supported=graph.version===1&&graph.scope==='REGISTERED_APP_OBJECTS';
 const profiles={BOOTSTRAP_CLIENT_V1:'A 실행기',LICENSE_API_V1:'B 라이선스 세션',OVERLAY_CLIENT_V1:'O 오버레이'};
 const reasons={STABLE:'전후 연결 일치',RUNTIME_GRAPH_CHANGED:'측정 중 연결 변경',RUNTIME_OBJECT_RETIRED:'등록 객체 수명 종료',RUNTIME_BINDING_INVALID:'등록 관계 불일치',RUNTIME_GRAPH_REQUIRED:'등록 구조 없음',CANCELLED:'측정 취소',DEADLINE_EXCEEDED:'측정 시간 초과',MEASUREMENT_FAILED:'측정 실패'};
 const measured=supported&&graph.status==='MEASURED'&&graph.stable===true;
 const snapshot=graph.after,revision=snapshot&&typeof snapshot.revision==='string'&&/^[0-9]{1,20}$/.test(snapshot.revision)?snapshot.revision:'—';
 const count=value=>Array.isArray(value)&&value.length<=32?value.length:'—';
 const state=!supported?'규격 미확인':measured?'연결 일치 보고':'미완료 보고';
 return `<div class="desktop-owned-runtime"><strong>등록된 실행 객체 연결 · 클라이언트 측정 · ${state}</strong><p class="small-note">${esc(Object.hasOwn(profiles,graph.profile)?profiles[graph.profile]:'역할 미확인')} · 객체 ${count(snapshot?.nodes)}개 · 연결 ${count(snapshot?.edges)}개 · 세대 ${esc(revision)} · ${esc(Object.hasOwn(reasons,graph.reason)?reasons[graph.reason]:'사유 미확인')}</p><p class="small-note">프로그램이 등록한 객체 연결의 보고입니다. 전체 메모리 검사나 서버가 직접 관측한 실행 증거가 아닙니다.</p></div>`;
}
function desktopApiPointerGraphMarkup(graph,comparison,verified=false){
 if(!graph&&!comparison)return '';
 const summary=value=>{
  if(!value||typeof value!=='object')return null;
  const bounds={slots:[1,1024],nodes:[4,3073],edges:[3,3072],depth:[0,16]};
  if(Object.entries(bounds).some(([key,[min,max]])=>!Number.isSafeInteger(value[key])||value[key]<min||value[key]>max)||typeof value.sha512!=='string'||!/^[a-f0-9]{128}$/.test(value.sha512)||typeof value.crc64!=='string'||!/^[A-F0-9]{16}$/.test(value.crc64))return null;
  return Object.fromEntries([...Object.keys(bounds),'sha512','crc64'].map(key=>[key,value[key]]));
 };
 const stored=comparison?.version===1&&comparison.scope==='SEALED_API_ARENA';
 const expected=summary(stored?comparison.expected:null),observed=summary(stored?comparison.observed:null)||summary(graph?.version===1&&graph.scope==='SEALED_API_ARENA'?graph:null);
 const counts=(title,value)=>`<tr><td>${title}</td>${['slots','nodes','edges','depth'].map(key=>`<td>${esc(value?.[key]??'—')}</td>`).join('')}</tr>`;
 return `<div class="desktop-api-pointer-graph"><strong>봉인된 API 포인터 그래프 · SEALED_API_ARENA</strong><p class="small-note">${verified===true?'당시 서버 기준 비교 완료':'서버 검증 완료로 판정하지 않은 보고'}${!expected?' · 당시 서버 기준이 저장되지 않은 기록입니다.':''}</p><div class="table-wrap"><table><thead><tr><th>기준 / 보고</th><th>API 슬롯</th><th>노드</th><th>연결</th><th>깊이</th></tr></thead><tbody>${counts('당시 서버 기준',expected)}${counts('클라이언트 보고',observed)}</tbody></table></div><p class="code desktop-wrap">서버 SHA-512: ${esc(expected?.sha512||'당시 기록 없음')}<br>보고 SHA-512: ${esc(observed?.sha512||'유효한 측정값 기록 없음')}<br>서버 CRC64: ${esc(expected?.crc64||'당시 기록 없음')}<br>보고 CRC64: ${esc(observed?.crc64||'유효한 측정값 기록 없음')}</p><p class="small-note">API 슬롯 수와 구조를 비교하는 검사입니다. 아래 프로그램 객체의 연결 검사와는 별도입니다.</p></div>`;
}
function desktopOwnMeasurementMarkup(meta,report={}){
 if(!meta)return '';
 const names={MEASURED:'측정 완료',NOT_MEASURED:'미측정',FILE_CHANGED:'측정 중 변경',READ_ERROR:'읽기 실패',COVERAGE_INSUFFICIENT:'범위 부족',CANCELLED:'취소',DEADLINE_EXCEEDED:'시간 초과'};
 const ticks=Number.isSafeInteger(meta.startedTick)&&Number.isSafeInteger(meta.finishedTick)?meta.finishedTick-meta.startedTick:null;
 return `<div class="desktop-own-measurement"><strong>파일·코드·CRC 측정 묶음 · ${meta.coverage==='FULL'?'전체 측정':'부분 측정'}</strong><p class="small-note">파일: ${esc(names[meta.fileStatus]||meta.fileStatus)} · 코드: ${esc(names[meta.codeStatus]||meta.codeStatus)} · CRC: ${esc(names[meta.crcStatus]||meta.crcStatus)} · 전후 이미지 ${meta.imageStable?'일치':'확인 안 됨'}${ticks!==null?' · '+esc(ticks)+' ms':''}</p>${desktopApiPointerGraphMarkup(meta.pointerGraph,report.pointerGraphComparison,report.status!=='REJECTED'&&report.pointerGraphVerified===true)}${desktopOwnedRuntimeMarkup(meta.ownedGraph)}<p class="small-note">동일 코드 사본의 해시와 CRC 및 전후 파일 검사를 연결한 클라이언트 보고입니다. 원자적 메모리 스냅샷이나 하드웨어 인증이 아닙니다.</p></div>`;
}
function desktopSnapshotDiagnosticsMarkup(d){
 if(!d||d.version!==1)return '';
 const phases={UNKNOWN:'세부 단계 미보고',MODULE_PATH:'모듈 경로 조회',OPEN_FILE:'파일 핸들 확보',FILE_SIZE_BUDGET:'파일 크기/누적 한도',FILE_MEASUREMENT:'파일 측정',PE_PLAN:'PE 구조 해석',CODE_SIZE_BUDGET:'코드 누적 한도',CODE_MEASUREMENT:'메모리 코드 읽기',EXPORT_MEASUREMENT:'내보내기 테이블 읽기/형식',FINAL_BUDGET:'마지막 시간/취소 검사'};
 const list=Array.isArray(d.incomplete)?d.incomplete.slice(0,16):[];
 return `<div class="desktop-snapshot-diagnostics"><strong>전체 배치의 누락/실패 모듈 요약</strong><p>실패 ${esc(d.failedModuleCount)}개 · 생략 ${esc(d.omittedFailureCount)}개 · 수집 ${esc(d.elapsedMs??'—')} ms · 로더 ${esc(d.generation)}</p>${list.map(x=>`<p><code>${esc(x.name)}</code> · ${esc(phases[x.phase]||x.phase)} · ${esc(x.status)} / ${esc(x.codeStatus)} / ${esc(x.exportStatus)}</p>`).join('')}<p class="small-note">수집 오류의 위치를 설명하는 진단이며 정상 실행을 인증하지 않습니다.</p></div>`;
}
function desktopSnapshotMarkup(row,policy) {
 if(!row.snapshotId)return '';
 const states={RECEIVING:'묶음 수신 중',COMPLETE_PASS:'전체 묶음 수신 완료',COMPLETE_REJECTED:'전체 묶음 수신 · 거부',INCOMPLETE:'불완전한 측정',TIMED_OUT:'측정 수신 시간 초과'};
 const reasons={REQUIRED_MODULE_MISSING:'필수 모듈 누락',REQUIRED_MODULE_UNVERIFIED:'필수 모듈 기준 미등록 또는 버전 불일치',REQUIRED_MODULE_READ_FAILED:'필수 모듈 측정 실패',REQUIRED_MODULE_CODE_MISMATCH:'필수 모듈 코드·내보내기 테이블 불일치',INCOMPLETE_SNAPSHOT:'일부 모듈 측정 생략',INVALID_SNAPSHOT_COUNTS:'측정 개수 불일치',POLICY_CHANGED:'이후 서버 정책 변경',BASELINE_MATCH:'등록 기준 일치'};
 const state=states[row.snapshotStatus]||'서버 완료 판정 없음';
 const received=Number.isSafeInteger(row.snapshotReceivedBatches)?row.snapshotReceivedBatches:'—';
 const batch=Number.isInteger(row.batchIndex)&&Number.isInteger(row.batchCount)?`${row.batchIndex+1}/${row.batchCount}`:'최종 집계';
 const count=value=>Number.isSafeInteger(value)&&value>=0?value:'—';
 const final=policy?.enabled&&Number(row.strictPolicyRevision)!==Number(policy.revision)?' · 현재 정책으로 재측정 필요':'';
 const planText=({COHERENT_PLAN_V1:'규격 1 · 동일 측정 묶음',PLAN_V1_COMPATIBLE:'이전 호환 보고 · 규격 태그 없음',LEGACY_UNVERSIONED:'이전 보고 · 새 규격 검증 아님'})[row.planAssurance]||'이전 보고 · 규격 미확인';
 const coverageText=({FULL:'필수 범위 전체',PARTIAL:'부분 측정',SAMPLED:'표본 측정'})[row.coverage]||'범위 미지정';
 return `<div class="desktop-snapshot-status"><strong>${esc(state)}${row.snapshotStatus==='COMPLETE_PASS'&&row.status==='VERIFIED'?' · 당시 필수 기준 일치':''}${final}</strong><p class="small-note">스냅샷 ${esc(row.snapshotId)} · 이 기록 ${batch} · 서버 수신 ${received}개 · 정책 ${Number(row.strictPolicyRevision)||0}</p><p class="small-note">${esc(planText)} · ${esc(coverageText)} · 서버 요구 규격 ${Number(row.requiredMeasurementPlanVersion)||0}. 측정의 일관성과 실행 환경 전체의 정상성 증명은 다릅니다.</p><p class="small-note">측정 집계: ${row.complete?'측정 완료':'일부 측정'}${row.truncated?' · 한도 초과로 생략 있음':''} · 총 ${count(row.totalModules)}개 / 측정 ${count(row.measuredModules)}개</p>${Array.isArray(row.snapshotReasons)&&row.snapshotReasons.length?'<p class="small-note">'+row.snapshotReasons.map(reason=>esc(reasons[reason]||reason)).join(' · ')+'</p>':''}${desktopSnapshotDiagnosticsMarkup(row.snapshotDiagnostics)}${Array.isArray(row.requiredModuleResults)?'<ul class="desktop-required-module-results">'+row.requiredModuleResults.map(result=>'<li><span class="code">'+esc(result.name)+'</span> · '+esc(reasons[result.reason]||result.reason)+'</li>').join('')+'</ul>':''}</div>`;
}
function desktopIntegrityRecordsMarkup(rows,policy,prefix='report-') {
 const labels={RUNTIME_GRAPH_REQUIRED:'등록 객체 측정 규격 필요 (RUNTIME_GRAPH_REQUIRED)',RUNTIME_GRAPH_BUILD_COMPONENT_REQUIRED:'등록 파일의 A/B/O 역할 확인 필요 (RUNTIME_GRAPH_BUILD_COMPONENT_REQUIRED)',RUNTIME_GRAPH_INCOMPLETE:'등록 객체 연결 측정 미완료 (RUNTIME_GRAPH_INCOMPLETE)',RUNTIME_GRAPH_PROFILE_MISMATCH:'실행 역할과 등록 객체 규격 불일치 (RUNTIME_GRAPH_PROFILE_MISMATCH)',VERIFIED:'등록 기준 일치',REJECTED:'불일치 · 거부',CLIENT_DIAGNOSTIC:'클라이언트 진단',MATCH_REGISTERED_BASELINE:'등록 기준 일치',REGISTERED_BASELINE_MISMATCH:'등록 기준 불일치',UNVERIFIED_BASELINE:'미등록 기준 · 검증 안 됨',LOCAL_DIFFERENCE:'로컬 파일과 차이',READ_ERROR:'읽기 실패',FILE_CHANGED:'측정 중 파일 변경',COVERAGE_INSUFFICIENT:'측정 범위 부족',CANCELLED:'측정 취소',DEADLINE_EXCEEDED:'측정 시간 초과',MEASUREMENT_UNAVAILABLE:'측정 불가',SKIPPED_LIMIT:'측정 한도',NAME_TOO_LONG:'모듈 이름 64자 초과 · 측정 미지원',FILE_UNAVAILABLE:'파일 없음',MATCH_LOCAL_FILE:'로컬 파일 일치',INTEGRITY_SNAPSHOT_REQUIRED:'필수 모듈 측정 필요',INTEGRITY_SNAPSHOT_STALE:'모듈 측정 유효 시간 초과',INTEGRITY_SNAPSHOT_POLICY_CHANGED:'서버 정책 변경 · 재측정 필요',KNOWN_MODULE_CODE_MISMATCH:'등록 모듈 코드·내보내기 테이블 불일치',CRC_COVERAGE_INCOMPLETE:'필수 CRC 검사 범위 부족 (CRC_COVERAGE_INCOMPLETE)'};
 const label=value=>esc(labels[value]||value||'—'),digest=(title,expected,observed)=>expected||observed?`<div>${title}</div><div class="code desktop-wrap">기준: ${esc(expected||'미등록')}<br>측정: ${esc(observed||'없음')}</div>`:'';
 return rows.map(row=>`<details data-desktop-key="${esc(prefix)}${esc(row.id||[row.at,row.stage,row.check,row.snapshotId,row.batchIndex].join(':'))}" class="desktop-integrity-record ${row.status==='REJECTED'?'desktop-integrity-rejected':''}"><summary><strong>${esc(row.stage)} · ${row.status==='REJECTED'&&row.reason==='CRC_COVERAGE_INCOMPLETE'?'검사 범위 부족 · 거부':label(row.status)}</strong><span>${esc(row.check)} · ${desktopDate(row.at)}</span></summary><div class="kv"><div>범위 · 사유</div><div>${esc(row.check)} · ${label(row.reason)}${row.measurementStatus?`<small class="desktop-block">측정 상태: ${label(row.measurementStatus)}</small>`:''}</div><div>세션</div><div class="code desktop-wrap">${esc(desktopDisplayId(row.sessionId)||'A 시작 전')}</div><div>PC 지문</div><div class="code desktop-wrap">${esc(row.machineId||'확인 전')}</div>${digest('SHA-512',row.expectedSha512,row.observedSha512)}${digest('CRC64',row.expectedCrc64,row.observedCrc64)}</div>${row.check==='OWN_CODE'?desktopOwnExtendedHashesMarkup(row):''}${desktopCrcRolesMarkup(row.crcComparison)}${desktopOwnMeasurementMarkup(row.ownMeasurement,row)}${desktopSnapshotMarkup(row,policy)}${row.modules?`<div class="table-wrap"><table><thead><tr><th>모듈 · 실행 코드 범위</th><th>서버 비교 / 클라이언트 상태</th><th>파일 · 코드 측정값</th></tr></thead><tbody>${row.modules.map((m,moduleIndex)=>`<tr data-desktop-key="module-${esc(m.name)}-${esc(m.fileSha512)}-${moduleIndex}"><td>${esc(m.name)}${desktopModuleCoverage(m)}</td><td>${label(m.serverComparison)}<small class="desktop-block">${label(m.status)} / ${label(m.codeStatus)}</small></td><td class="code desktop-wrap">파일 SHA-512: ${esc(m.fileSha512||'없음')}<br>파일 CRC64: ${esc(m.fileCrc64||'없음')}<br>코드 SHA-512: ${esc(m.codeSha512||'없음')}<br>코드 CRC64: ${esc(m.codeCrc64||'없음')}${m.expectedCodeSha512?`<br>서버 코드 기준: ${esc(m.expectedCodeSha512)}<br>서버 CRC64 기준: ${esc(m.expectedCodeCrc64)}`:''}${desktopExtendedHashMarkup('파일 확장 해시',m.expectedFileXxh3_128,m.fileXxh3_128,m.expectedFileBlake3,m.fileBlake3,m.fileExtendedVerified)}${desktopExtendedHashMarkup('코드 확장 해시',m.expectedCodeXxh3_128,m.codeXxh3_128,m.expectedCodeBlake3,m.codeBlake3,m.codeExtendedVerified)}${desktopExportTableMarkup(m)}</td></tr>`).join('')}</tbody></table></div>`:''}</details>`).join('')||'<div class="desktop-empty">검사 기록이 없습니다. 기록 없음은 검사 성공을 의미하지 않습니다. 새 A / B / O로 실행한 뒤 확인하세요.</div>';
}
function desktopIntegritySettingsMarkup(baselineData,policy) {
 const baselines=baselineData?.items||[];
 return `<section id="desktop-integrity-panel" class="section-card"><div class="section-head"><div><h3>무결성 정책 · 모듈 기준</h3><p class="small-note">서버 등록 파일과 읽기 전용 실행 코드의 측정값을 비교합니다. 클라이언트가 보낸 측정값이며 하드웨어 인증은 아닙니다. 쓰기 가능한 데이터와 모든 메모리를 검사하는 기능은 아닙니다.</p></div><button type="button" id="desktop-module-baseline-add">모듈 기준 등록</button></div>${desktopIntegrityPolicyMarkup(policy)}<p class="small-note">Windows API 코드는 해당 DLL의 읽기 전용 실행 섹션 안에서 함께 검사됩니다. Kernel32.ReadFile처럼 다른 DLL로 전달되는 API는 실제 코드가 있는 KernelBase 등의 기준도 필요합니다. 서버 기준이 있는 DLL은 내보내기 테이블(EAT)의 측정값도 비교합니다. 아래 내보내기 개수는 범위 안내이며, 실행 코드·EAT 검사는 개별 API의 동작이나 전체 호출 경로를 인증한 결과는 아닙니다.</p><p class="small-note">시스템 모듈은 신뢰할 수 있는 동일 Windows 버전의 DLL을 관리자가 등록한 경우에만 서버 기준과 비교합니다. 미등록 DLL은 정상 판정하지 않습니다. 등록 기준 ${baselines.length}개</p><p class="small-note">실행별 무결성 기록은 회원 목록에서 해당 회원의 상세 관리 → 모듈 · CRC · 무결성에서 확인하세요.</p>${baselines.length?`<details id="desktop-module-baselines"><summary>등록한 모듈 기준 ${baselines.length}개</summary><div class="table-wrap"><table><thead><tr><th>파일 · 버전 메모</th><th>서버 파일 기준</th><th>내보내기 테이블(EAT) 기준</th><th>등록</th></tr></thead><tbody>${baselines.map(b=>`<tr data-desktop-key="baseline-${esc(b.name)}-${esc(b.fileSha512)}"><td>${esc(b.name)}${String(b.name||'').length>64?'<small class="desktop-machine-blocked desktop-block">이전 등록 · 64자 초과 이름은 현재 클라이언트에서 지원하지 않음</small>':''}<small class="desktop-block">${esc(b.label)}</small></td><td class="code desktop-wrap">SHA-512: ${esc(b.fileSha512)}<br>CRC64: ${esc(b.fileCrc64)}<br>XXH3-128: ${esc(b.fileXxh3_128||'미등록 · 원본 재등록 필요')}<br>BLAKE3: ${esc(b.fileBlake3||'미등록 · 원본 재등록 필요')}<br>코드 XXH3-128: ${esc(b.codeXxh3_128||'미등록')}<br>코드 BLAKE3: ${esc(b.codeBlake3||'미등록')}</td><td><strong>${esc(b.exportTableStatus==='MEASURED'?'EAT 기준 등록됨':b.exportTableStatus?'EAT 기준 사용 불가':'EAT 기준 미등록 · 원본 재등록 필요')}</strong><small class="desktop-block">${esc(desktopExportTableStatus(b.exportTableStatus))}</small><span class="code desktop-wrap">${esc(b.exportTableSha512||'—')}<br>${esc(b.exportTableCrc64||'—')}<br>XXH3-128: ${esc(b.exportTableXxh3_128||'미등록')}<br>BLAKE3: ${esc(b.exportTableBlake3||'미등록')}</span></td><td>${desktopDate(b.createdAt)}</td></tr>`).join('')}</tbody></table></div></details>`:''}</section>`;
}
function desktopIntegrityMarkup(_data,baselineData,policy) { return desktopIntegritySettingsMarkup(baselineData,policy); }
async function showDesktopIntegrityPolicy() {
 if(!roleIsAdmin()||!session)throw Error('관리자만 서버 검사 정책을 변경할 수 있습니다.');
 const owner=session.csrf,data=await api('/api/desktop/bootstrap/integrity-policy');
 if(!roleIsAdmin()||session?.csrf!==owner||currentView!=='desktop-licenses')return;
 const policy=data.policy;if(!policy||!Array.isArray(policy.requiredModules))throw Error('서버 검사 정책을 확인하지 못했습니다.');
 const promise=openModal({title:'필수 모듈 서버 검사 정책',message:'강제 검증을 켜면 미등록 Windows DLL 버전, 누락된 측정, 오래된 측정으로 실행이 거부될 수 있습니다. 대상 PC의 신뢰할 DLL 원본을 먼저 등록한 뒤 적용하세요. 예전에 파일 기준만 등록했다면 같은 원본을 다시 등록해 내보내기 테이블(EAT) 기준을 추가해야 합니다. 클라이언트 자체가 변조된 경우까지 보장하는 원격 하드웨어 인증은 아닙니다.',html:`<label class="desktop-extended-option"><input id="desktop-policy-extended-hashes" type="checkbox" ${policy.requireExtendedHashes?'checked':''}> XXH3-128 / BLAKE3 확장 해시 필수 검증 (기본값 꺼짐)</label><p class="small-note">켜면 파일·코드·EAT의 확장 해시 기준과 새 측정값이 모두 필요합니다. SHA-512 / CRC64 검사도 유지됩니다. 이전 DLL은 같은 원본을 재등록해 확장 기준을 보완하세요.</p><p id="desktop-integrity-policy-status" role="status" aria-live="polite"></p>`,fields:[{name:'enabled',label:'필수 모듈 강제 검증',type:'select',value:String(policy.enabled),options:[{value:'false',label:'꺼짐 · 등록 기준 비교 기록 유지'},{value:'true',label:'켜짐 · 필수 모듈 검증 후 인증 허용'}]},{name:'requiredModules',label:'필수 DLL 이름 (쉼표 또는 줄바꿈으로 구분, 1~16개, 확장자 포함 64자 이하)',type:'textarea',value:policy.requiredModules.join(', ')}],danger:true,confirmLabel:'위 조건을 확인하고 정책 적용'});
 const extended=document.getElementById('desktop-policy-extended-hashes'),mode=modalBody.querySelector('[data-modal-field="enabled"]'),names=modalBody.querySelector('[data-modal-field="requiredModules"]'),status=document.getElementById('desktop-integrity-policy-status'),finish=modalConfirm.onclick;
 let busy=false,saved=false;
 modalConfirm.onclick=async()=>{
  if(busy||!roleIsAdmin()||session?.csrf!==owner||!names.isConnected)return;
  try{
   const requiredModules=[...new Set(names.value.split(/[,\r\n]+/).map(name=>name.trim().toLowerCase()).filter(Boolean))];
   if(requiredModules.length<1||requiredModules.length>16||requiredModules.some(name=>name.length>64||!/^[-a-z0-9_.]{1,60}\.dll$/.test(name)))throw Error('경로를 제외하고 확장자를 포함해 64자 이하인 DLL 이름을 1~16개 입력하세요.');
   if(!['true','false'].includes(mode.value))throw Error('검사 정책 상태를 선택하세요.');
   busy=true;modalConfirm.disabled=true;mode.disabled=true;names.disabled=true;extended.disabled=true;status.textContent='서버 기준을 확인하고 정책을 적용하고 있습니다.';
   await api('/api/desktop/bootstrap/integrity-policy',{method:'POST',body:{enabled:mode.value==='true',requireExtendedHashes:extended.checked,requiredModules}});saved=true;
   if(roleIsAdmin()&&session?.csrf===owner&&names.isConnected){toast('서버 검사 정책을 적용했습니다.');finish();}
  }catch(error){if(names.isConnected)status.textContent=error.code==='INTEGRITY_POLICY_BASELINE_MISSING'?'필수 DLL의 실행 코드·EAT 또는 필수 확장 해시 서버 기준이 없습니다. 모듈 기준을 먼저 등록하세요. 이전에 등록한 DLL도 같은 신뢰할 원본을 다시 등록해야 할 수 있습니다.':error.message||'정책을 적용하지 못했습니다.';}
  finally{busy=false;if(names.isConnected){modalConfirm.disabled=false;mode.disabled=false;names.disabled=false;extended.disabled=false;}}
 };
 try{await promise;}finally{if(document.getElementById('desktop-integrity-policy-status')===status)modalBody.replaceChildren();}
 if(saved&&roleIsAdmin()&&session?.csrf===owner&&currentView==='desktop-licenses'){desktopInvalidatePanels('policy','integrity','baselines');await renderCurrent();}
}
async function showDesktopBaselineUpload() {
 if(!roleIsAdmin()||!session)throw Error('관리자만 모듈 기준을 등록할 수 있습니다.');const owner=session.csrf;
 const promise=openModal({title:'신뢰할 수 있는 모듈 기준 등록',message:'해당 Windows 버전의 정상 DLL을 선택하세요. 서버가 파일·실행 코드·내보내기 테이블(EAT) 해시를 계산하며 DLL 원본은 저장하지 않습니다. 같은 DLL 원본을 다시 올리면 기존 등록에 없던 EAT와 XXH3-128 / BLAKE3 기준을 보완합니다. SHA-512 / CRC64 기준도 유지됩니다. 서로 다른 파일 버전은 별도 기준으로 등록됩니다.',html:'<label>Windows 64비트 DLL<input id="desktop-baseline-file" type="file" accept=".dll"></label><p class="small-note">최대 32MB · 파일 이름은 확장자 포함 64자 이하 · 경로와 메모리 원문은 수집하지 않습니다.</p><p id="desktop-baseline-status" role="status"></p>',fields:[{name:'label',label:'Windows 버전 · 설명 (선택)',value:''}],confirmLabel:'기준 등록'});
 const input=document.getElementById('desktop-baseline-file'),status=document.getElementById('desktop-baseline-status'),note=modalBody.querySelector('[data-modal-field="label"]'),finish=modalConfirm.onclick;let busy=false,uploaded=false;
 modalConfirm.onclick=async()=>{if(busy||session?.csrf!==owner)return;try{const file=input.files?.[0];if(!file||!file.size||file.size>33554432||!/\.dll$/i.test(file.name))throw Error('32MB 이하의 비어 있지 않은 DLL을 선택하세요.');if(file.name.length>64)throw Error('DLL 파일 이름은 확장자를 포함해 64자 이하여야 합니다.');if(note.value.length>120)throw Error('설명은 120자 이하여야 합니다.');busy=true;modalConfirm.disabled=true;input.disabled=true;status.textContent='서버에서 모듈 기준을 계산하고 있습니다.';await api('/api/desktop/bootstrap/module-baselines?'+new URLSearchParams({fileName:file.name,label:note.value}),{method:'POST',rawBody:file});uploaded=true;if(session?.csrf===owner&&input.isConnected){toast('모듈 기준을 등록했습니다. 다음 측정부터 비교합니다.');finish();}}catch(error){if(input.isConnected)status.textContent=error.message||'등록하지 못했습니다.';}finally{busy=false;if(input.isConnected){modalConfirm.disabled=false;input.disabled=false;}}};
 try{await promise;}finally{if(document.getElementById('desktop-baseline-file')===input)modalBody.replaceChildren();}if(uploaded&&session?.csrf===owner){desktopInvalidatePanels();await renderCurrent();}
}
