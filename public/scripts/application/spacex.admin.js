'use strict';

const loginScreen = document.getElementById('login-screen');
const app = document.getElementById('app');
const loginForm = document.getElementById('login-form');
const loginRole = document.getElementById('login-role');
const loginPassword = document.getElementById('login-password');
const loginError = document.getElementById('login-error');
const content = document.getElementById('content');
const pageTitle = document.getElementById('page-title');
const pageSubtitle = document.getElementById('page-subtitle');
const roleLabel = document.getElementById('role-label');
const nav = document.getElementById('nav');
const refreshBtn = document.getElementById('refresh-btn');
const logoutBtn = document.getElementById('logout-btn');
const liveState = document.getElementById('live-state');
const toastEl = document.getElementById('toast');
const modalEl = document.getElementById('modal');
const modalTitle = document.getElementById('modal-title');
const modalBody = document.getElementById('modal-body');
const modalCancel = document.getElementById('modal-cancel');
const modalConfirm = document.getElementById('modal-confirm');
const notificationBadge = document.getElementById('notification-badge');
const navFilter = document.getElementById('nav-filter');
const installPwaBtn = document.getElementById('install-pwa-btn');
const webVersionLabel = document.getElementById('web-version-label');
const WEB_UI_REVISION = 'spacex-v58-driver-reference';
const menuToggle = document.getElementById('menu-toggle');
function closeMobileMenu() {
  app.classList.remove('menu-open');
  if (menuToggle) menuToggle.setAttribute('aria-expanded', 'false');
}
if (menuToggle) menuToggle.addEventListener('click', () => {
  const open = app.classList.toggle('menu-open');
  menuToggle.setAttribute('aria-expanded', String(open));
  if (open) nav.querySelector('button.active')?.focus();
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && app.classList.contains('menu-open')) {
    closeMobileMenu(); menuToggle?.focus();
  }
});
app.addEventListener('click', event => {
  if (event.target === app && app.classList.contains('menu-open')) closeMobileMenu();
});

let session = null;
let currentView = 'dashboard';
let eventSource = null;
let eventPollTimer = null;
let rendering = false;
let desktopRefreshQueued = null;
let deferredAutoRefreshView = null;
let activeGenericRefresh = null;
const ADMIN_REFRESH_DEFERRED = Symbol('admin-refresh-deferred');
let toastTimer = null;
let auditQuery = '';
let auditType = 'ALL';
let activityQuery = '';
let liveConsoleEvents = [];
let consoleHistoryLoaded = false;
let consolePaused = false;
let traceQuery = '';
let traceRows = new Map();
let failoverRows = new Map();
let failoverServers = [];
let recoveryQuery = '';
let statsRange = '1H';
let paletteTimer = null;
let terminalLines = [];
let terminalHistory = [];
let terminalHistoryIndex = -1;
let deferredInstallPrompt = null;
const titles = {
  simulator: ['B/O 시뮬레이션', 'B와 O 화면의 배치를 편집하고 게시합니다.'],
  'desktop-licenses': ['회원 · 프로그램', 'PC 1대1 매칭, 라이선스와 A/B/O 배포'],
  dashboard: ['운영 개요', '서버와 프로그램의 운영 상태'],
  console: ['실시간 이벤트', "중계 서버 이벤트가 실시간으로 스트리밍됩니다."],
  trace: ['요청 추적', "요청 식별자 기준으로 전달/다시 시도/처리 응답 처리 과정을 추적합니다."],
  monitor: ['연결 상태', "서버 왕복 지연과 연결 상태를 실시간으로 감시합니다."],
  terminal: ['관리 명령', "허용된 중계 서버 관리 명령만 실행합니다. OS Shell은 연결되지 않습니다."],
  recovery: ['요청 복구', "실패한 요청과 대기열을 확인하고 복구합니다."],
  notifications: ['알림', '중요 운영 경고와 시스템 이벤트를 확인합니다.'],
  processors: ['처리 정책', "처리 현황을 확인하고 요청 허용 범위를 관리합니다."],
  reports: ['푸시 · 보고서', "웹 앱 푸시 알림 구독과 날짜별 중계 서버 상태 리포트를 관리합니다."],
  production: ['운영 보안', '배포 무결성, 패스키, 감사 체인과 운영 복원력을 통합 관리합니다.'],
  servers: ['서버 기기', 'SpaceX 서버 연결과 상태를 관리합니다.'],
  releases: ['Windows 배포', "자동 업데이트, 배포 채널, 단계별 배포을 관리합니다."],
  features: ['기능 설정', "전역 기능과 서버별 설정을 관리합니다."],
  confighistory: ['설정 이력', "설정 변경을 확인하고 필요한 버전으로 되돌립니다."],
  enrollment: ['서버 등록', "새 서버의 최초 등록 승인 정책을 관리합니다."],
  protocol: ['프로토콜', "프로토콜 v3 준비도, 기기 HMAC, 이벤트 이벤트 순서 상태를 확인합니다."],
  security: ['보안 상태', "HMAC 검증, 기기 등록, 기기 인증키 수명과 인증 이상을 한 화면에서 확인합니다."],
  audit: ['감사 기록', '최근 서버 이벤트와 관리 작업 기록입니다.'],
  activity: ['관리자 활동', "웹 관리자에서 수행된 관리 작업과 결과를 추적합니다."],
  sessions: ['로그인 세션', "현재 웹 관리자 로그인 세션을 확인하고 종료합니다."],
  backups: ['백업 · 복원', "중계 서버 데이터베이스 백업과 복원을 관리합니다."],
  health: ['시스템 상태', "실행 환경 / 데이터베이스 / 백업 / 감사 기록 / 중계 서버 상태를 진단합니다."],
  ha: ['이중화 관리', "중계 서버 A/B 활성/대기, 상태 복제 및 승격 상태를 확인합니다."],
  storage: ['저장소', '실제 SQLite 기본 저장소, JSON 자동 이관 및 복구 미러 상태를 확인합니다.'],
  system: ['시스템 관리', '서비스, 유지보수 및 최소 버전 정책을 관리합니다.'],
  danger: ["주의가 필요한 작업", '복구 영향이 큰 작업만 별도로 실행합니다.']
};

const requestedStartupView = new URLSearchParams(location.search).get('view');
if (requestedStartupView && Object.prototype.hasOwnProperty.call(titles, requestedStartupView)) currentView = requestedStartupView;

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function fmtTime(value) {
  const n = Number(value || 0);
  if (!n) return '-';
  return new Date(n).toLocaleString(document.documentElement.lang || 'ko-KR', { hour12: false });
}

function fmtDuration(ms) {
  ms = Math.max(0, Number(ms || 0));
  const d = Math.floor(ms / 86400000);
  const h = Math.floor(ms / 3600000) % 24;
  const m = Math.floor(ms / 60000) % 60;
  if (d) return `${d}일 ${h}시간`;
  if (h) return `${h}시간 ${m}분`;
  return `${m}분`;
}

function fmtBytes(value) {
  let n = Number(value || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function accessTypeName(value) {
  const type = String(value || 'TYPE1').trim().toUpperCase();
  if (type === 'TYPE2') return uiText('R2Beat');
  if (type === 'TYPE3') return uiText('Lostsaga');
  return uiText('TalesRunner');
}

function accessTypeBadge(value) {
  return `<span class="badge good">${esc(accessTypeName(value))}</span>`;
}

function processorDisplayName(value) {
  return String(value || '')
    .replace(/^TYPE1(?=\/|$)/i, '테일즈런너')
    .replace(/^TYPE2(?=\/|$)/i, '알투비트')
    .replace(/^TYPE3(?=\/|$)/i, '로스트사가').replace(/DEFAULT/g, '기본');
}

function badge(value) {
  const text = String(value || 'UNKNOWN').toUpperCase();
  let cls = text.toLowerCase();
  if (['GOOD', 'ONLINE', 'BOUND', 'AVAILABLE', 'ACTIVE', 'APPROVED', 'AUTHORIZED', 'SET', 'MATCHED', 'READY'].includes(text)) cls = 'good';
  else if (['SLOW', 'UNSTABLE', 'DRAINING', 'KICKED', 'FLAPPING', 'WARNING', 'STANDBY', 'CANDIDATE', 'PENDING', 'FULL'].includes(text)) cls = 'warn';
  else if (['OFFLINE', 'DISABLED', 'EXPIRED', 'SUSPENDED', 'CRITICAL', 'REJECTED', 'SUPERSEDED', 'LOCKED', 'REVOKED', 'FAILED', 'MISMATCH'].includes(text)) cls = 'bad';
  else if (text === 'NONE') cls = 'none';
  return `<span class="badge ${esc(cls)}">${esc(uiText(text))}</span>`;
}

function toast(message, error = false) {
  clearTimeout(toastTimer);
  toastEl.textContent = uiText(message);
  toastEl.className = `toast${error ? ' error' : ''}`;
  toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 3200);
}

function resourceDiskDetails(resource) {
  if (!resource || !['availableBytes','minFreeBytes','reservedDiskBytes','requestedDiskBytes','shortfallBytes'].every(k => Number.isSafeInteger(resource[k]) && resource[k] >= 0)) return '';
  const mib = n => (n / (1024 * 1024)).toFixed(2) + ' MiB';
  return `가용 ${mib(resource.availableBytes)} · 안전 여유 ${mib(resource.minFreeBytes)} · 새 작업 ${mib(resource.requestedDiskBytes)} · 기존 예약 ${mib(resource.reservedDiskBytes)} · 부족 ${mib(resource.shortfallBytes)}`;
}

function readableApiError(code) {
  if (code === 'ARTIFACT_EXPOSURE_BLOCKED') return "배포물에서 비밀 또는 개발 정보 노출이 발견됐습니다. 보안 자동 시험 · 탐지 · 배포물 검사에서 규칙과 위치를 확인하고, 개발 자료·비밀을 제외한 새 최종 파일로 검증하세요.";
  if (code === 'ARTIFACT_EXPOSURE_SCAN_REQUIRED') return "이 최종 파일의 서버 검사 결과가 필요합니다. 보안 자동 시험 · 탐지 · 배포물 검사에서 선택 A/B/O를 검사한 뒤 다시 활성화하세요. 현재 실행은 자동 폐기하지 않습니다.";
  if (code === 'RESOURCE_BACKGROUND_HELD') return "새 고비용 작업이 일시 보류 중입니다. 보안 탐지 화면에서 보류 사유·남은 시간을 확인하세요.";
  if (code === 'RESOURCE_DISK_RESERVE') return "저장공간 여유분이 부족합니다. 서버 저장공간을 확보하고 볼륨 한도를 확인하세요. 감사·폐기 기록은 임의로 삭제하지 마세요.";
  if (code === 'RESOURCE_DISK_UNAVAILABLE') return "저장공간 상태를 확인하지 못했습니다. DATA_DIR 마운트와 서버 권한·상태를 확인하세요.";
  if (code === 'RESOURCE_RSS_PRESSURE') return "서버 메모리 여유분이 부족합니다. 동작 중 작업과 서버 메모리 제한을 확인하세요.";
  if (code === 'RESOURCE_MEMORY_RESERVATION') return "백그라운드 메모리 예약 한도입니다. 완료 결과의 보관 시간과 서버 메모리 예산을 확인하세요.";
  if (code === 'RESOURCE_JOB_LIMIT') return "동시 백그라운드 작업 한도입니다. 기존 작업 완료 후 다시 시도하세요.";
  if (code === 'SECURITY_RESPONSE_AUDIT_FAILED') return "보안 대응의 감사 기록을 저장하지 못했습니다. 감사 저장소 오류를 먼저 해결하세요.";

  if(code==='HISTORY_CHANGED')return '다른 곳에서 내용이 변경되었습니다. 최신 상태를 불러온 뒤 다시 시도해주세요.';
  if (code === 'LOGIN_RATE_LIMITED') return '로그인 시도가 많습니다. 잠시 후 다시 시도하세요.';
  if (code === 'ADMIN_PASSKEY_REQUIRED') return '관리자 비밀번호 또는 등록된 패스키로 재인증하세요.';
  if (code === 'PASSKEY_NOT_REGISTERED') return '등록된 패스키가 없습니다. 관리자 비밀번호를 선택하세요. 패스키 등록은 선택 사항입니다.';
  if (code === 'ADMIN_ENROLLMENT_APPROVAL_REQUIRED') return '서버 승인 복구의 승인번호를 확인하세요. 일반 패스키 등록은 관리자 비밀번호로 진행할 수 있습니다.';
  if (['ADMIN_ACTION_INVALID','ADMIN_ACTION_NOT_APPROVED','ADMIN_ACTION_ALREADY_APPROVED'].includes(code)) return '이 작업의 승인이 만료되었거나 사용되었습니다. 변경 내용을 확인하고 다시 승인하세요.';
  if (['ADMIN_ACTION_CHANGED','ADMIN_ACTION_POLICY_CHANGED'].includes(code)) return '승인 후 요청 내용이나 서버 정책이 변경되었습니다. 최신 상태에서 다시 확인하세요.';
  if (code === 'ADMIN_ACTION_CAPACITY') return '완료하지 않은 승인 요청이 많습니다. 기존 확인을 끝내거나 만료 후 다시 시도하세요.';
  if (code === 'ADMIN_REAUTH_REQUIRED') return '최근 인증이 필요합니다. 다시 로그인하거나 재인증 후 시도하세요.';
  if (code === 'PRACTICE_DRIVER_REFERENCE_INVALID') return 'SHA-256을 16진수 64자리로 입력해주세요.';
  if (code === 'PRACTICE_DRIVER_REFERENCE_CONFLICT') return '기준 SHA-256이 변경됐습니다. 목록을 새로고침한 뒤 다시 시도하세요.';
  if (code === 'ADMIN_SESSION_CAPACITY') return '관리자 세션 한도에 도달했습니다. 사용하지 않는 세션을 해제한 뒤 시도하세요.';
  if (code === 'REAUTH_FAILED') return '재인증에 실패했습니다. 관리자 인증정보를 확인하세요.';
  if (code === 'ADMIN_HTTPS_REQUIRED') return 'HTTPS 연결과 서버의 신뢰 프록시 설정을 확인하세요.';
  if (code === 'PERMISSIONS_REQUIRED') return '기기의 필수 권한을 모두 허용한 뒤 다시 승인해주세요.';
  return uiError(code);
}
let adminReauthenticationPending = null;
async function requestAdminReauthentication(action = null) {
  if (adminReauthenticationPending) { if(action)throw new Error('다른 중요 작업의 인증이 진행 중입니다. 완료 후 다시 시도하세요.'); return adminReauthenticationPending; }
  adminReauthenticationPending = (async () => {
    const owner = session?.csrf;
    const values = await openModal({isolated:true,title:action?'이 변경 한 건 승인':'관리자 재인증',message:action?'아래 작업 한 건에만 적용됩니다. 내용이 바뀌거나 사용 기한이 지나면 다시 확인해야 합니다.\n'+JSON.stringify(action.summary,null,2)+'\n요청 SHA-512: '+action.requestSha512:'관리자 비밀번호 또는 등록된 패스키 중 하나를 선택하세요. 패스키가 없어도 비밀번호로 진행할 수 있습니다.',fields:[
      {name:'method',label:'인증 방식',type:'select',value:'password',options:[{value:'password',label:'관리자 비밀번호'},{value:'passkey',label:'등록된 패스키'}]},
      {name:'password',label:'현재 관리자 비밀번호 (패스키 선택 시 비워두세요)',type:'password',maxLength:4096,inputmode:'text',autocomplete:'current-password'}
    ],confirmLabel:'재인증'});
    if (!values) throw new Error('재인증을 취소했습니다. 작업은 적용되지 않았습니다.');
    try {
      if (!owner || session?.csrf !== owner) throw new Error('로그인 상태가 변경되어 재인증을 취소했습니다.');
      if (values.method === 'passkey') await reauthenticateWithPasskey(action?.id || '');
      else if (values.method === 'password') await api('/api/session/reauthenticate',{method:'POST',body:{password:values.password,...(action?{actionId:action.id}:{})},reauthRetried:true});
      else throw new Error('인증 방식을 선택하세요.');
    } finally { values.password = ''; }
  })();
  try { return await adminReauthenticationPending; } finally { adminReauthenticationPending = null; }
}
async function api(url, options = {}) {
  const requestSession = session?.csrf;
  const requestModalAlive = typeof captureAdminModalOwner === 'function' ? captureAdminModalOwner() : null;
  const method = String(options.method || 'GET').toUpperCase();
  const headers = { Accept: 'application/json', ...(options.headers || {}) };
  if (session && !['GET', 'HEAD'].includes(method)) headers['X-CSRF-Token'] = session.csrf;
  const request = { method, headers, credentials: 'same-origin' };
  if(options.signal)request.signal=options.signal;
  if (options.rawBody !== undefined) {
    headers['Content-Type'] = 'application/octet-stream';
    request.body = options.rawBody;
  } else if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    request.body = JSON.stringify(options.body);
  }
  const response = await fetch(url, request);
  const responseText = await response.text();
  let data = null;
  if (responseText) {
    try { data = JSON.parse(responseText); }
    catch (_) {
      throw new Error(`INVALID_API_RESPONSE [${method} ${url}]`);
    }
  }
  if (response.status === 428 && data?.error === 'ADMIN_ACTION_REQUIRED' && !options.actionRetried) {
    if (!requestSession || session?.csrf !== requestSession || requestModalAlive && !requestModalAlive()) throw new Error('작업 화면 또는 로그인 상태가 변경됐습니다.');
    const action=data.action;
    if(!action || !/^[a-f0-9]{48}$/.test(action.id||'') || action.method!==method || action.path!==new URL(url,location.href).pathname)throw new Error('작업 승인 응답이 잘못되었습니다.');
    // Keep the exact serialized body/raw bytes from the first request. Do not
    // re-read a live form object after the user has reviewed this operation.
    const frozen=options.rawBody!==undefined?{rawBody:options.rawBody}:options.body!==undefined?{body:JSON.parse(request.body)}:{};
    await requestAdminReauthentication(action);
    if (session?.csrf !== requestSession || requestModalAlive && !requestModalAlive()) throw new Error('작업 화면 또는 로그인 상태가 변경됐습니다.');
    return api(url,{...options,...frozen,headers:{...options.headers,'X-Admin-Action':action.id},actionRetried:true,reauthRetried:true});
  }
  if (response.status === 428 && ['ADMIN_REAUTH_REQUIRED' ,'ADMIN_PASSKEY_REQUIRED'].includes(data?.error) && !options.reauthRetried) {
    if (!requestSession || session?.csrf !== requestSession || requestModalAlive && !requestModalAlive()) throw new Error('작업 화면 또는 로그인 상태가 변경되어 재인증 요청을 취소했습니다.');
    await requestAdminReauthentication();
    if (session?.csrf !== requestSession || requestModalAlive && !requestModalAlive()) throw new Error('작업 화면 또는 로그인 상태가 변경되어 작업을 취소했습니다.');
    return api(url, {...options, reauthRetried:true});
  }
  if (response.status === 401 && !(url === '/api/login' && method === 'POST')) {
    if (requestSession && session?.csrf === requestSession) showLogin();
    throw new Error('로그인이 만료되었습니다.');
  }
  if (!response.ok || (data && data.ok === false)) {
    const detail = data && data.detail ? ` [${data.detail}]` : '';
    const error=new Error(`${readableApiError(data && data.error || `HTTP_${response.status}`)}${detail}`);
    error.code=data?.error||`HTTP_${response.status}`;error.status=response.status;
    error.connection=data?.connection;error.serverMessage=data?.message;error.problem=data?.problem;if(error.problem)error.message=error.problem.title+' '+error.problem.next;
    if(error.code==='RESOURCE_DISK_RESERVE'){const disk=resourceDiskDetails(data?.resource);if(disk)error.message+=' '+disk;}throw error;
  }
  if (!data || typeof data !== 'object') throw new Error(`EMPTY_API_RESPONSE [${method} ${url}]`);
  if (!['GET', 'HEAD'].includes(method)) {dirtyViews.delete(currentView);adminEditedControls=new WeakSet();}
  return data;
}

function showLogin() {
  if (typeof closeAdminModals === 'function') closeAdminModals();
  if (modalEl && !modalEl.classList.contains('hidden')) modalCancel.click();
  session = null;
  if (typeof desktopPendingIssue !== 'undefined') desktopPendingIssue = null;
  if (typeof desktopPendingRevoke !== 'undefined') desktopPendingRevoke = null;
  if (typeof desktopPendingLauncher !== 'undefined') desktopPendingLauncher = null;
  if (eventPollTimer) { clearInterval(eventPollTimer); eventPollTimer = null; }
  if (eventSource) { eventSource.close(); eventSource = null; }
  app.classList.add('hidden');
  loginScreen.classList.remove('hidden');
  loginPassword.value = '';
  liveState.classList.add('off');
  if (typeof updateAuroraRail === 'function') updateAuroraRail(null);
}

function showApp() {
  loginScreen.classList.add('hidden');
  app.classList.remove('hidden');
  roleLabel.textContent = uiText(session.role.toUpperCase());
  document.querySelectorAll('[data-admin-only]').forEach(el => el.classList.toggle('hidden', session.role !== 'admin'));
  switchView(currentView);
  startEvents();
  updateNotificationBadge();

  updateWebVersion();
  if (currentView !== 'dashboard' && typeof updateAuroraRail === 'function') {
    const owner = session.csrf;
    api('/api/dashboard').then(({dashboard}) => {
      if (session?.csrf === owner) updateAuroraRail(dashboard);
    }).catch(() => {});
  }
  renderCurrent();
}

async function updateWebVersion() {
  if (!webVersionLabel) return;
  try {
    const { system } = await api('/api/system');
    webVersionLabel.textContent = `웹 v${system.webAdminVersion || '5.0.2'} · 화면 ${WEB_UI_REVISION}`;
  } catch (_) {
    webVersionLabel.textContent = `웹 v5.0.2 · 화면 ${WEB_UI_REVISION}`;
  }
}

function pushLiveEvent(event) {
  if (!event || !event.type) return;
  liveConsoleEvents.push(event);
  if (liveConsoleEvents.length > 500) liveConsoleEvents.shift();
  if (consolePaused || currentView !== 'console') return;
  const list = document.getElementById('live-console-list');
  if (!list) return;
  const empty = list.querySelector('.empty');
  if (empty) empty.remove();
  const row = document.createElement('div');
  row.className = 'console-line';
  row.innerHTML = `<span class="console-time">${esc(fmtTime(event.time))}</span><span class="console-type">${esc(uiText(event.type))}</span><span class="console-detail">${esc(event.detail)}</span>`;
  list.appendChild(row);
  while (list.children.length > 300) list.removeChild(list.firstChild);
  list.scrollTop = list.scrollHeight;
}

function startEvents() {
  if (eventSource) eventSource.close();
  if (eventPollTimer) { clearInterval(eventPollTimer); eventPollTimer = null; }
  const poll = () => {
    if (!session || document.hidden || rendering) return;
    if (currentView === 'desktop-licenses') renderCurrent(true);
  };
  const disconnected = () => {
    liveState.textContent = '재연결 중 · 15초마다 갱신';
    liveState.classList.add('off');
    if (!eventPollTimer) eventPollTimer = setInterval(poll, 15000);
    poll();
  };
  if (typeof EventSource !== 'function') { disconnected(); return; }
  try { eventSource = new EventSource('/api/events'); } catch (_) { disconnected(); return; }
  eventSource.addEventListener('ready', () => {
    if (eventPollTimer) { clearInterval(eventPollTimer); eventPollTimer = null; }
    poll();
    liveState.textContent = "실시간 연결";
    liveState.classList.remove('off');
  });
  eventSource.addEventListener('relay-event', event => {
    try {
      const item = JSON.parse(event.data);
      pushLiveEvent(item);
      if (/^DESKTOP_|^desktop[.:-]/i.test(String(item.type || ''))) poll();
    } catch (_) {}
  });
  eventSource.addEventListener('notification', event => {
    try {
      const item = JSON.parse(event.data);
      updateNotificationBadge();
      if (item.severity === 'CRITICAL') toast(`[${item.type}] ${item.title}`, true);
      if (currentView === 'notifications' && !rendering) renderNotifications(true);
    } catch (_) {}
  });
  eventSource.addEventListener('service-state', event => {
    try { const status = JSON.parse(event.data); if (!status.enabled) resetServiceUi(); renderCurrent(true); } catch (_) {}
  });
  eventSource.addEventListener('tick', () => {
    if (document.hidden || rendering) return;
    const liveViews = ['desktop-licenses', 'dashboard', 'monitor', 'recovery', 'servers', 'notifications', 'processors', 'reports', 'sessions', 'health', 'system', 'features', 'confighistory', 'enrollment', 'releases', 'security', 'protocol', 'storage', 'danger'];
    if (liveViews.includes(currentView)) renderCurrent(true);
    updateNotificationBadge();
  
  });
  eventSource.addEventListener('session', () => showLogin());
  eventSource.onerror = disconnected;
}

let loginPasswordStarted = false;
let loginPasswordPending = false;
async function restoreSession() {
  try {
    const data = await api('/api/session');
    if (loginPasswordStarted) return;
    session = { role: data.role, csrf: data.csrf, expiresAt: data.expiresAt };
    showApp();
  } catch (_) {
    // The initial login screen is already open. Keep any password being edited.
  }
}

loginForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (loginPasswordPending || !loginPassword.value) return;
  loginPasswordStarted = true;
  loginPasswordPending = true;
  loginError.textContent = '';
  const scene = window.spacexLoginOrbit;
  scene?.begin();
  try {
    const request = api('/api/login', {
      method: 'POST',
      body: { role: loginRole.value, password: loginPassword.value }
    });
    loginPassword.value = '';
    const data = await request;
    if (data.role !== 'admin' || typeof data.csrf !== 'string' || !data.csrf) throw Error('로그인 응답을 확인하세요.');
    session = { role: data.role, csrf: data.csrf, expiresAt: data.expiresAt };
    const owner = session;
    await scene?.accept();
    if (session !== owner) return;
    currentView = 'dashboard';
    showApp();
  } catch (error) {
    scene?.reject();
    loginError.textContent = error.message;
  } finally { loginPasswordPending = false; }
});

logoutBtn.addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST', body: {} }); } catch (_) {}
  showLogin();
});

refreshBtn.addEventListener('click', () => renderCurrent());

nav.addEventListener('click', event => {
  const button = event.target.closest('button[data-view]');
  if (button) closeMobileMenu();
  if (!button) return;
  dirtyViews.delete(currentView);
  switchView(button.dataset.view);
  nav.querySelectorAll('button').forEach(x => x.classList.toggle('active', x === button));
  renderCurrent();
});

if (navFilter) navFilter.addEventListener('input', () => {
  const query = navFilter.value.trim().toLowerCase();
  nav.querySelectorAll('.nav-group').forEach(group => {
    let visible = 0;
    group.querySelectorAll('button[data-view]').forEach(button => {
      const match = !query || button.textContent.toLowerCase().includes(query);
      button.classList.toggle('nav-filter-hidden', !match);
      if (match) visible++;
    });
    group.classList.toggle('nav-filter-hidden', visible === 0);
    if (query && visible) group.open = true;
  });
});

function roleIsAdmin() { return session && session.role === 'admin'; }
function roleCanOperate() { return session && (session.role === 'admin' || session.role === 'operator'); }

const PRESERVED_SCROLL_SELECTOR = '.table-wrap,.live-console,.event-list,.terminal-output,.command-terminal-output';
let adminEditedControls=new WeakSet(),adminEditOwner='';
const adminMountedState=new WeakMap();
function rememberAdminView(view,owner){adminMountedState.set(content,{view,owner});}
function autoRefreshHasFocusedControl() { return content.contains(document.activeElement)&&document.activeElement.matches('input,textarea,select'); }
function adminResetEditOwner(){const owner=session?.csrf||'';if(owner!==adminEditOwner){adminEditedControls=new WeakSet();adminEditOwner=owner;}}
for(const eventName of ['input','change'])content.addEventListener(eventName,event=>{if(event.target.matches?.('input,textarea,select')){adminResetEditOwner();adminEditedControls.add(event.target);}},true);
// Late responses cannot mutate a different page or administrator's mounted DOM.
// Focused controls are preserved in-place; current security facts still refresh.
function guardAdminViewCommit(view) {
 const refresh=activeGenericRefresh;
 if(refresh&&(currentView!==refresh.view||session?.csrf!==refresh.owner||view!==refresh.view))throw ADMIN_REFRESH_DEFERRED;
}

const auroraPagePanes = {
  notifications: '.cards', servers: '.cards', monitor: '.cards', recovery: '.cards', processors: '.cards',
  reports: '.cards', production: '.production-summary', enrollment: '.cards', protocol: '.cards',
  security: '.cards', confighistory: '.cards', sessions: '.cards', health: '.cards', ha: '.cards', storage: '.cards',
  backups: '.toolbar', audit: '.toolbar', activity: '.toolbar'
};

function placeAuroraPagePanes(root, view) {
 const selector = auroraPagePanes[view];
 if (!selector) return;
 const parts = [...root.children];
 const sideItems = parts.filter(part => part.matches(selector));
 if (!sideItems.length || sideItems.length === parts.length) return;
 const layout = document.createElement('div');
 layout.className = 'aurora-operational-layout';
 const primary = document.createElement('div');
 primary.className = 'aurora-operational-main';
 const side = document.createElement('aside');
 side.className = 'aurora-operational-side';
 side.setAttribute('aria-label', selector === '.toolbar' ? '검색 및 작업' : '운영 지표');
 for (const part of parts) (sideItems.includes(part) ? side : primary).append(part);
 // Search controls retain the leading keyboard order on both sizes.
 layout.append(...(selector === '.toolbar' ? [side,primary] : [primary,side]));
 root.append(layout);
}

function commitAdminViewHTML(markup){
 const view=currentView,owner=session?.csrf;guardAdminViewCommit(view);if(!owner)return;
 adminResetEditOwner();
 const mounted=adminMountedState.get(content)?.view===view&&adminMountedState.get(content)?.owner===owner;
 const scroll=mounted?desktopCaptureScroll():null,focused=mounted&&content.contains(document.activeElement)?document.activeElement:null;
 let selection=null;try{if(focused&&typeof focused.selectionStart==='number')selection=[focused.selectionStart,focused.selectionEnd,focused.selectionDirection];}catch(_){}
 const next=content.cloneNode(false);next.innerHTML=markup;
 placeAuroraPagePanes(next,view);
 if(mounted)desktopPatchNode(content,next,true,'generic');
 else content.replaceChildren(...next.childNodes);
 rememberAdminView(view,owner);
 if(focused?.isConnected&&document.activeElement!==focused&&!focused.disabled){focused.focus({preventScroll:true});if(selection)try{focused.setSelectionRange(...selection);}catch(_){}}
 if(scroll)desktopRestoreScroll(scroll);
 if(activeGenericRefresh)activeGenericRefresh.committed=true;
}
// Page renderers use this explicit commit boundary instead of replacing the
// mounted content element. Drafts and expanded details remain memory-only.
const adminViewContent={set html(markup){commitAdminViewHTML(markup);}};

function captureScrollState(view) {
  const scrolling = document.scrollingElement || document.documentElement;
  const ancestors=[];for(let element=content.parentElement;element;element=element.parentElement)ancestors.push({element,top:element.scrollTop,left:element.scrollLeft});
  return {
    view,ancestors,
    documentTop: scrolling ? scrolling.scrollTop : 0,
    documentLeft: scrolling ? scrolling.scrollLeft : 0,
    navTop: nav ? nav.scrollTop : 0,
    contentTop: content.scrollTop,
    contentLeft: content.scrollLeft,
    nodes: Array.from(content.querySelectorAll(PRESERVED_SCROLL_SELECTOR)).map((element, index) => ({
      element,
      index,
      signature: `${element.tagName}|${element.id}|${element.className}`,
      top: element.scrollTop,
      left: element.scrollLeft
    }))
  };
}

function restoreScrollState(snapshot) {
  if (!snapshot || snapshot.view !== currentView) return;
  const scrolling = document.scrollingElement || document.documentElement;
  if (scrolling) {
    scrolling.scrollTop = snapshot.documentTop;
    scrolling.scrollLeft = snapshot.documentLeft;
  }
  for(const saved of snapshot.ancestors||[])if(saved.element.isConnected){saved.element.scrollTop=saved.top;saved.element.scrollLeft=saved.left;}
  if (nav) nav.scrollTop = snapshot.navTop;
  content.scrollTop = snapshot.contentTop || 0;
  content.scrollLeft = snapshot.contentLeft || 0;
  const nodes = Array.from(content.querySelectorAll(PRESERVED_SCROLL_SELECTOR));
  for (const saved of snapshot.nodes) {
    let element = nodes[saved.index];
    const signature = element ? `${element.tagName}|${element.id}|${element.className}` : '';
    if (!element || signature !== saved.signature) {
      element = nodes.find(candidate => `${candidate.tagName}|${candidate.id}|${candidate.className}` === saved.signature);
    }
    if (!element) continue;
    element.scrollTop = saved.element ? saved.element.scrollTop : saved.top;
    element.scrollLeft = saved.element ? saved.element.scrollLeft : saved.left;
  }
}

async function renderCurrent(silent = false) {
  if (!session) return;
  if (rendering) {
    // Coalesce desktop events while preserving a user filter/search change.
    if(currentView==='desktop-licenses')desktopRefreshQueued=desktopRefreshQueued===false?false:silent;
    return;
  }
  if (silent && !modalEl.classList.contains('hidden')) {
    if (typeof desktopMemberRefreshMatching === 'function') desktopMemberRefreshMatching();
    return;
  }
  if (silent && currentView === 'desktop-licenses' && typeof desktopLicenseActionPending !== 'undefined' && desktopLicenseActionPending) return;
  deferredAutoRefreshView=null;
  adminResetEditOwner();
  const view = currentView;
  const keepDesktop = view === 'desktop-licenses' && !!content.querySelector('.desktop-workspace');
  let scrollState = view !== 'desktop-licenses' ? captureScrollState(view) : null;
  const trackScroll=()=>{if(scrollState&&view===currentView)scrollState=captureScrollState(view);};
  if(scrollState)document.addEventListener('scroll',trackScroll,true);
  rendering = true;
  activeGenericRefresh=view!=='desktop-licenses'?{view,owner:session.csrf,committed:false}:null;
  const meta = titles[currentView] || titles.dashboard;
  pageTitle.textContent = meta[0];
  pageSubtitle.textContent = meta[1];
  if (typeof updateNavigationWorkspace === 'function') updateNavigationWorkspace();
  if (!silent && !keepDesktop && (adminMountedState.get(content)?.view!==view||adminMountedState.get(content)?.owner!==session.csrf)) content.innerHTML = '<div class="empty">불러오는 중...</div>';
  try {
    if (currentView === 'desktop-licenses') await renderDesktopLicenses(silent);
    else if (currentView === 'simulator') await renderDesktopUiDesign(silent);
    else if (currentView === 'dashboard') await renderDashboard();
    else if (currentView === 'console') await renderConsole();
    else if (currentView === 'trace') await renderTrace();
    else if (currentView === 'monitor') await renderMonitor();
    else if (currentView === 'terminal') await renderTerminal();
    else if (currentView === 'recovery') await renderRecovery();
    else if (currentView === 'notifications') await renderNotifications();
    else if (currentView === 'processors') await renderProcessors();
    else if (currentView === 'reports') await renderReports();
    else if (currentView === 'production') await renderProductionHardening();
    else if (currentView === 'servers') await renderServers();
    else if (currentView === 'releases') await renderReleases();
    else if (currentView === 'features') await renderFeatureFlags();
    else if (currentView === 'confighistory') await renderConfigHistory();
    else if (currentView === 'enrollment') await renderEnrollment();
    else if (currentView === 'protocol') await renderProtocolSecurity();
    else if (currentView === 'security') await renderSecurityCenter();
    else if (currentView === 'audit') await renderAudit();
    else if (currentView === 'activity') await renderActivity();
    else if (currentView === 'sessions') await renderSessions();
    else if (currentView === 'backups') await renderBackups();
    else if (currentView === 'health') await renderSystemHealth();
    else if (currentView === 'ha') await renderHA();
    else if (currentView === 'storage') await renderStorageMigration();
    else if (currentView === 'system') await renderSystem();
    else if (currentView === 'danger') await renderDangerZone();
  } catch (error) {
    if(error===ADMIN_REFRESH_DEFERRED){ /* Retry after blur or the requested view change. */ }
    else if (!silent) {
      if(!keepDesktop)content.innerHTML = `<div class="api-error"><strong>요청을 처리하지 못했습니다.</strong><span>${esc(error.message)}</span><small>새로고침 후에도 반복되면 서버 로그의 참조 번호를 확인하세요.</small></div>`;
      toast(error.message, true);
    } else {
      console.warn(`[WEB AUTO REFRESH] ${view}: refresh failed`);
    }
  } finally {
    const committed=activeGenericRefresh?.committed;activeGenericRefresh=null;
    if (scrollState) {document.removeEventListener('scroll',trackScroll,true);if(!committed)restoreScrollState(scrollState);}
    rendering = false;
    if (view !== currentView) {desktopRefreshQueued=null;renderCurrent();}
    else if(currentView==='desktop-licenses'&&desktopRefreshQueued!==null){const queued=desktopRefreshQueued;desktopRefreshQueued=null;renderCurrent(queued);}
  }
}


function switchView(view) {
  if (!Object.hasOwn(titles, view)) view = 'dashboard';
  const target = nav.querySelector(`button[data-view="${CSS.escape(view)}"]`);
  if (!target || target.hasAttribute('data-admin-only') && !roleIsAdmin()) view = 'dashboard';
  if (currentView !== view) {
    if(currentView==='desktop-licenses'&&typeof desktopMemberCloseMatching==='function')desktopMemberCloseMatching();
    dirtyViews.delete(currentView);content.scrollTop=0;content.scrollLeft=0;
  }
  currentView = view;
  nav.querySelectorAll('button[data-view]').forEach(x => x.classList.toggle('active', x.dataset.view === view));
}

function openWorkspaceDestination(view, desktopTab) {
  switchView(view);
  if (currentView === 'desktop-licenses' && desktopTab && typeof desktopSelectTab === 'function') desktopSelectTab(desktopTab);
  closeMobileMenu();
  return renderCurrent();
}

function svgLineChart(rows, series) {
  const width = 760, height = 190, padX = 34, padY = 20;
  const all = [];
  for (const row of rows) for (const item of series) all.push(Number(row[item.key] || 0));
  const max = Math.max(1, ...all);
  const innerW = width - padX * 2, innerH = height - padY * 2;
  const points = (key) => rows.map((row, i) => {
    const x = padX + (rows.length <= 1 ? 0 : i / (rows.length - 1) * innerW);
    const y = padY + innerH - (Number(row[key] || 0) / max * innerH);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const grid = [0,.25,.5,.75,1].map(v => { const y=(padY+innerH-innerH*v).toFixed(1); return `<line x1="${padX}" y1="${y}" x2="${width-padX}" y2="${y}" class="chart-grid"/><text x="4" y="${Number(y)+3}" class="chart-axis">${Math.round(max*v)}</text>`; }).join('');
  const lines = series.map((item, i) => `<polyline points="${points(item.key)}" class="chart-line chart-line-${i}"/>`).join('');
  return `<svg class="ops-chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">${grid}${lines}</svg><div class="chart-legend">${series.map((x,i)=>`<span class="legend-${i}">${esc(x.label)}</span>`).join('')}</div>`;
}

// Remaining page renderers and actions are loaded from modular admin-*.js files.
