'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

test('practice driver reference stores authorized metadata without extending A/B/O artifacts', async t => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'spacex-practice-reference-'));
  Object.assign(process.env, {DATA_DIR: temp, STORAGE_ENGINE: 'json', HA_ENABLED: '0'});
  t.after(() => fs.rmSync(temp, {recursive: true, force: true}));
  require('../../core/spacex.utilities').EnsureDirs();

  const reference = require('../../services/bootstrap/spacex.desktop-practice-driver-reference');
  const bootstrap = require('../../services/bootstrap/spacex.desktop-bootstrap');
  const store = require('../../services/bootstrap/spacex.desktop-bootstrap-store');
  const guard = require('../../services/authentication/spacex.desktop-admin-guard');
  const approvals = require('../../services/authentication/spacex.desktop-action-approval');
  const auth = require('../../web/authentication/spacex.web-auth');
  const router = require('../../web/routes/bootstrap/spacex.desktop-bootstrap-routes');
  const leader = require('../../services/network/spacex.ha-coordinator');
  const req = {headers: {}, socket: {remoteAddress: '127.0.0.1', encrypted: true}};
  const admin = auth.CreateSession(req, 'admin');

  async function Request(body, {session = admin, csrf = session?.csrf, permit, method = 'POST'} = {}) {
    let status, data;
    const url = new URL(reference.PATH, 'https://localhost');
    const routeRequest = {...req, headers: {'x-csrf-token': csrf}};
    const res = {writeHead(code) { status = code; }, end(value) { data = JSON.parse(value); }};
    assert.equal(await router.Handle({method, pathname: url.pathname, url, body, req: routeRequest,
      res, session, desktopAuthorization: permit}), true);
    return {status, data};
  }

  function Permit(body) {
    const challenge = guard.Authorize(admin, 'POST', reference.PATH, body, '');
    assert.equal(challenge.reason, 'ADMIN_ACTION_REQUIRED');
    auth.MarkReauthenticated(admin);
    approvals.Approve(admin, challenge.action.id);
    const approved = guard.Authorize(admin, 'POST', reference.PATH, body, '', '', challenge.action.id);
    assert.equal(approved.ok, true);
    assert.ok(approved.ticket);
    return approved;
  }

  assert.equal(guard.IsMutation(reference.PATH), true);
  assert.equal(guard.CriticalMutation(reference.PATH), true);
  const previous = bootstrap.Overview();
  assert.equal(previous.practiceDriverReference, null);
  assert.deepEqual(Object.keys(previous.artifacts).sort(), ['A', 'B', 'O']);

  const body = {sha256: 'A1'.repeat(32), expectedRevision: 0};
  assert.equal((await Request(body, {session: null})).status, 403);
  assert.equal((await Request(body, {session: {role: 'viewer'}})).status, 403);
  assert.equal((await Request(body, {csrf: ''})).data.error, 'CSRF_FAILED');
  assert.equal((await Request(body, {method: 'GET'})).status, 405);
  assert.equal((await Request(body)).data.error, 'ADMIN_ACTION_REQUIRED');
  assert.equal(reference.Read(), null);

  const permit = Permit(body);
  const canAccept = leader.CanAcceptTraffic;
  try {
    leader.CanAcceptTraffic = () => false;
    assert.equal((await Request(body, {permit})).data.error, 'RELAY_STANDBY_READ_ONLY');
  } finally {
    leader.CanAcceptTraffic = canAccept;
  }
  const saved = await Request(body, {permit});
  assert.equal(saved.status, 200);
  const record = saved.data.practiceDriverReference;
  assert.deepEqual(record, {sha256: body.sha256.toLowerCase(), updatedAt: record.updatedAt, revision: 1});
  assert.ok(record.updatedAt > 0);
  assert.deepEqual(bootstrap.Overview().practiceDriverReference, record);
  assert.deepEqual(bootstrap.Overview().artifacts, previous.artifacts);
  assert.equal((await Request(body, {permit})).data.error, 'ADMIN_ACTION_REQUIRED');
  assert.equal(JSON.parse(fs.readFileSync(path.join(store.DIR, 'authority.json'), 'utf8')).practiceDriverReference.sha256, record.sha256);

  const mutations = () => Object.values(store.Load().serverAuditOutbox || {}).filter(row => row.event.kind === 'PRACTICE_DRIVER_REFERENCE_SAVE');
  assert.equal(mutations().length, 1);
  assert.equal(mutations()[0].event.phase, 'COMMITTED');
  const retry = {sha256: record.sha256, expectedRevision: 1};
  assert.deepEqual((await Request(retry, {permit: Permit(retry)})).data.practiceDriverReference, record);
  assert.equal(mutations().length, 1);
  const stale = {sha256: 'f'.repeat(64), expectedRevision: 0};
  const conflict = await Request(stale, {permit: Permit(stale)});
  assert.equal(conflict.status, 409);
  assert.equal(conflict.data.error, 'PRACTICE_DRIVER_REFERENCE_CONFLICT');
  for (const invalid of [{...retry, name: 'Other.sys'}, {...retry, sha256: 'bad'},
    {...retry, expectedRevision: '1'}, {...retry, expectedRevision: -1}, {sha256: record.sha256}]) {
    const result = await Request(invalid, {permit: Permit(invalid)});
    assert.equal(result.status, 400);
    assert.equal(result.data.error, 'PRACTICE_DRIVER_REFERENCE_INVALID');
  }
  assert.equal(mutations().length, 1);
  assert.deepEqual(reference.Read(), record);
  assert.equal(reference.Valid({...record, version: 'unchecked'}), false);
  assert.equal(reference.Valid(record), true);
});
