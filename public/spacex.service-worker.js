'use strict';

const CACHE = 'relay-admin-shell-v5.0.2-spacex-v59-command-practice';
const SHELL = [
  "/index.html",
  "/manifest.json",
  "/icons/icon-192.png",
  "/fonts/orbitron.ttf",
  "/fonts/oxanium.ttf",
  "/fonts/sora.ttf",
  "/fonts/spacemono.ttf",
  "/styles/admin.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-theme.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-navigation.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-cursors.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-appearance.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-controls.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-workspace.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-desktop.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-members.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/spacex.css?v=5.0.2-spacex-v59-command-practice",
  "/styles/admin-ui-design.css?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-controls.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-appearance-catalog.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-appearance.js?v=5.0.2-spacex-v59-command-practice",
  "/icons/spacex.svg",
  "/icons/space-pointer.png?v=5.0.2-spacex-v59-command-practice",
  "/icons/space-action.png?v=5.0.2-spacex-v59-command-practice",
  "/icons/earth.svg",
  "/icons/login-atlas.json",
  "/scripts/interface/spacex.admin-login-space.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-i18n.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/application/spacex.admin.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-navigation.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-monitoring.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/application/spacex.admin-terminal.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-traffic.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-danger.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-access.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-reports.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-pages-devices.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-deployment.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-security.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-operations.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-access.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-operations.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-traffic.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-devices.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-policy.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions-system.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-modal.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-device-actions.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-ui-design.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-licenses.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-members.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-security-center.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-security.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-server-state.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-workflow.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/desktop/spacex.admin-desktop-packed-release.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/actions/spacex.admin-actions.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/interface/spacex.admin-palette.js?v=5.0.2-spacex-v59-command-practice",
  "/scripts/pages/spacex.admin-pages-production.js?v=5.0.2-spacex-v59-command-practice",
  "/icons/icon-512.png"
];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL.map(url => new Request(url, { cache: 'no-store' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k.startsWith('relay-admin-shell-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  // Retired support links must remain network-only: never revive their page
  // or serve the cached administrator shell when an old link is opened.
  const retiredSupport = url.pathname === '/diagnostics' || url.pathname === '/diagnostics.html' ||
    url.pathname.startsWith('/scripts/diagnostics/') || url.pathname.startsWith('/styles/diagnostics') ||
    url.pathname === '/scripts/desktop/peace.admin-desktop-captures.js' || url.pathname.startsWith('/support-captures/');
  // Never cache authenticated API/SSE/health data.
  if (retiredSupport || url.pathname.startsWith('/member/') || url.pathname.startsWith('/pay/') || url.pathname.startsWith('/api/') || url.pathname === '/health' || url.pathname === '/healthz' || url.pathname === '/ui-version.json' || url.pathname === '/ui-refresh' || url.pathname === '/ui-refresh.html' || url.pathname === "/scripts/application/spacex.ui-refresh.js") {
    event.respondWith(fetch(new Request(request, { cache: 'no-store' })));
    return;
  }
  if (request.method !== 'GET') return;
  const navigation = request.mode === 'navigate';
  const cacheable = navigation || SHELL.some(item => new URL(item, self.location.origin).pathname === url.pathname);
  event.respondWith(
    fetch(new Request(request, { cache: 'no-store' })).then(response => {
      if (cacheable && response.ok) {
        const copy = response.clone();
        event.waitUntil(caches.open(CACHE).then(cache => cache.put(navigation ? '/index.html' : request, copy)).catch(() => {}));
      }
      return response;
    }).catch(async () => {
      const cache = await caches.open(CACHE);
      const hit = await cache.match(navigation ? '/index.html' : request);
      // A missing JavaScript/CSS file must never be replaced with HTML.
      return hit || new Response('인터넷 연결 후 이 화면을 다시 열어주세요.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    })
  );
});

self.addEventListener('push', event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) { data = { body: event.data ? event.data.text() : '' }; }
  const severity = String(data.severity || 'INFO').toUpperCase();
  event.waitUntil(self.registration.showNotification(data.title || '중계 서버 운영 알림', {
    body: data.body || '',
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
    tag: `${data.type || 'SYSTEM'}:${data.entityId || ''}`,
    renotify: severity === 'CRITICAL',
    requireInteraction: severity === 'CRITICAL',
    data: { url: data.url || '/', type: data.type || 'SYSTEM', entityId: data.entityId || '' }
  }));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = event.notification.data && event.notification.data.url || '/';
  event.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(windows => {
    for (const client of windows) {
      if ('focus' in client) {
        if ('navigate' in client) client.navigate(target);
        return client.focus();
      }
    }
    return clients.openWindow ? clients.openWindow(target) : undefined;
  }));
});
