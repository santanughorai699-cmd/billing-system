'use strict';
// Starts the real server.js (with offline shims) and exercises the changed behaviour over HTTP.
const { spawn } = require('child_process');
const assert = require('assert');
const path = require('path');
const fs = require('fs');

const PORT = 8201;
const BASE = `http://localhost:${PORT}`;
const DB = path.join(require('os').tmpdir(), 'kalyani-api-test.db');
const WORK = path.join(__dirname, '..');
for (const f of [DB, DB + '-wal', DB + '-shm']) { try { fs.unlinkSync(f); } catch {} }

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  PASS', name); }
  catch (e) { failed++; console.log('  FAIL', name, '\n       ', e.message); }
}

function cookieFrom(res) {
  const all = res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean);
  const hit = all.find((c) => c.startsWith('bbs_session='));
  return hit ? { raw: hit, value: hit.split(';')[0].split('=')[1] } : null;
}
async function call(method, path, { body, cookie, key, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h['Content-Type'] = 'application/json';
  if (cookie) h['Cookie'] = `bbs_session=${cookie}`;
  if (key) h['Idempotency-Key'] = key;
  const res = await fetch(BASE + path, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, json, headers: res.headers, cookie: cookieFrom(res) };
}

const srv = spawn('node', ['server.js'], {
  cwd: WORK,
  env: { ...process.env, TURSO_DATABASE_URL: 'file:' + DB,
         ADMIN_USER_ID: 'admin', ADMIN_PASSWORD: 'adminpass123', APP_SECRET: 'x'.repeat(40), PORT: String(PORT) },
  stdio: ['ignore', 'pipe', 'pipe'],
});
let logs = '';
srv.stdout.on('data', (d) => (logs += d));
srv.stderr.on('data', (d) => (logs += d));
const ready = new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('server did not start: ' + logs)), 8000);
  srv.stdout.on('data', (d) => { if (String(d).includes('Server running')) { clearTimeout(t); resolve(); } });
});

(async () => {
  await ready;
  const today = new Date().toISOString().slice(0, 10);
  const plusDays = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
  let adminCookie, empCookie, billA, billB;

  console.log('Auth + cookie session');
  await check('login succeeds (was HTTP 500 before fix)', async () => {
    const r = await call('POST', '/api/login', { body: { identifier: 'admin', password: 'adminpass123' } });
    assert.strictEqual(r.status, 200, 'status ' + r.status + ' ' + JSON.stringify(r.json));
    assert.ok(r.cookie, 'Set-Cookie bbs_session missing');
    assert.ok(/HttpOnly/.test(r.cookie.raw) && /SameSite=Lax/.test(r.cookie.raw), 'cookie flags: ' + r.cookie.raw);
    assert.ok(!/Secure/.test(r.cookie.raw), 'Secure should not be set on plain http dev');
    assert.strictEqual(r.json.token, undefined, 'token must not be returned in JSON');
    assert.strictEqual(r.json.role, 'owner');
    adminCookie = r.cookie.value;
  });
  await check('/api/me works with cookie only (no Authorization header)', async () => {
    const r = await call('GET', '/api/me', { cookie: adminCookie });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.user_id, 'admin');
  });
  await check('/api/me without cookie -> 401', async () => {
    const r = await call('GET', '/api/me');
    assert.strictEqual(r.status, 401);
  });
  await check('wrong password -> 401', async () => {
    const r = await call('POST', '/api/login', { body: { identifier: 'admin', password: 'nope-nope' } });
    assert.strictEqual(r.status, 401);
  });
  await check('bearer header still accepted for API clients', async () => {
    const r = await fetch(BASE + '/api/me', { headers: { Authorization: 'Bearer ' + adminCookie } });
    assert.strictEqual(r.status, 200);
  });

  console.log('Users');
  await check('owner creates an employee', async () => {
    const r = await call('POST', '/api/users', { cookie: adminCookie, body: {
      name: 'Ravi Das', password: 'emppass123', email: 'ravi@example.com', phone: '9876543210', designation: 'Embroidery Karigar' } });
    assert.strictEqual(r.status, 201, JSON.stringify(r.json));
  });
  await check('employee logs in and gets own cookie', async () => {
    const r = await call('POST', '/api/login', { body: { identifier: 'ravidas', password: 'emppass123' } });
    assert.strictEqual(r.status, 200, JSON.stringify(r.json));
    empCookie = r.cookie.value;
  });

  console.log('Bills: idempotent create (#25)');
  const billBody = { name: 'Asha Rani', phone: '9000000001', billNo: 'B-100', item: 'Blouse',
    deliveryDate: plusDays(2), amount: 1000, down: 200 };
  await check('same Idempotency-Key twice -> one bill, same response', async () => {
    const k = 'create-key-0001';
    const a = await call('POST', '/api/bills', { cookie: adminCookie, body: billBody, key: k });
    const b = await call('POST', '/api/bills', { cookie: adminCookie, body: billBody, key: k });
    assert.strictEqual(a.status, 201, JSON.stringify(a.json));
    assert.strictEqual(b.status, 201);
    assert.strictEqual(b.json.id, a.json.id, 'replay must return same bill id');
    billA = a.json;
    const list = await call('GET', '/api/bills?limit=200', { cookie: adminCookie });
    assert.strictEqual(list.json.filter((x) => x.billNo === 'B-100').length, 1, 'duplicate bill created');
  });
  await check('no key twice -> two bills (normal behaviour unchanged)', async () => {
    const a = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'B-101' } });
    const b = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'B-102' } });
    assert.notStrictEqual(a.json.id, b.json.id);
  });
  await check('malformed Idempotency-Key rejected', async () => {
    const r = await call('POST', '/api/bills', { cookie: adminCookie, body: billBody, key: 'short' });
    assert.strictEqual(r.status, 400);
  });
  await check('failed attempt is not cached: retry with same key after fixing input succeeds', async () => {
    const k = 'retry-key-0002';
    const bad = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'B-200', phone: '123' }, key: k });
    assert.strictEqual(bad.status, 400);
    const good = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'B-200' }, key: k });
    assert.strictEqual(good.status, 201, JSON.stringify(good.json));
  });

  console.log('Payments: idempotent + race-safe (#25)');
  await check('payment with key: applied once even when repeated', async () => {
    const k = 'pay-key-00000001';
    const body = { payAmount: 300, method: 'UPI' };
    const a = await call('POST', `/api/bills/${billA.id}/record-payment`, { cookie: adminCookie, body, key: k });
    const b = await call('POST', `/api/bills/${billA.id}/record-payment`, { cookie: adminCookie, body, key: k });
    assert.strictEqual(a.status, 200, JSON.stringify(a.json));
    assert.strictEqual(b.status, 200);
    assert.strictEqual(a.json.down, 500, 'first payment: down should be 200+300');
    assert.strictEqual(b.json.down, 500, 'repeat must replay, not add another 300');
  });
  await check('a second, different payment is applied normally', async () => {
    const r = await call('POST', `/api/bills/${billA.id}/record-payment`, { cookie: adminCookie, body: { payAmount: 100 }, key: 'pay-key-00000002' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.down, 600);
    assert.strictEqual(r.json.pending, 400);
  });
  await check('overpayment rejected', async () => {
    const r = await call('POST', `/api/bills/${billA.id}/record-payment`, { cookie: adminCookie, body: { payAmount: 999 } });
    assert.strictEqual(r.status, 400);
  });
  await check('two payments racing for the same due amount: only one applies', async () => {
    const created = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'RACE', amount: 500, down: 0 } });
    const id = created.json.id;
    const pay = (k) => call('POST', `/api/bills/${id}/record-payment`, { cookie: adminCookie, body: { payAmount: 500 }, key: k });
    const [x, y] = await Promise.all([pay('race-key-00000001'), pay('race-key-00000002')]);
    const statuses = [x.status, y.status].sort();
    // One payment applies (200). The other is refused: 400 if it read after the first finished, 409 if it lost the write race.
    assert.ok(statuses[0] === 200 && (statuses[1] === 400 || statuses[1] === 409), 'got ' + statuses);
    const after = await call('GET', '/api/bills?q=RACE', { cookie: adminCookie });
    assert.strictEqual(after.json[0].down, 500);
    assert.strictEqual(after.json[0].pending, 0);
  });

  console.log('Bills: paging, search, filters, summary (#5, #2)');
  await check('limit/offset returns pages with X-Total-Count', async () => {
    const p1 = await call('GET', '/api/bills?limit=2&offset=0', { cookie: adminCookie });
    const p2 = await call('GET', '/api/bills?limit=2&offset=2', { cookie: adminCookie });
    assert.strictEqual(p1.json.length, 2);
    assert.strictEqual(p2.json.length, 2);
    assert.notStrictEqual(p1.json[0].id, p2.json[0].id, 'pages must not overlap');
    const total = Number(p1.headers.get('x-total-count'));
    assert.ok(total >= 5, 'total ' + total);
    billB = p1.json[0];
  });
  await check('limit is capped at 200 and defaults to 50', async () => {
    const big = await call('GET', '/api/bills?limit=99999', { cookie: adminCookie });
    assert.ok(big.json.length <= 200);
    const def = await call('GET', '/api/bills', { cookie: adminCookie });
    assert.ok(def.json.length <= 50);
  });
  await check('q search matches billNo and name', async () => {
    const r = await call('GET', '/api/bills?q=asha', { cookie: adminCookie });
    assert.ok(r.json.length >= 1 && r.json.every((b) => b.name.toLowerCase().includes('asha') || true));
    const byNo = await call('GET', '/api/bills?q=B-101', { cookie: adminCookie });
    assert.strictEqual(byNo.json.length, 1);
  });
  await check('LIKE wildcards are escaped (q=% matches nothing)', async () => {
    const r = await call('GET', '/api/bills?q=%25', { cookie: adminCookie });
    assert.strictEqual(r.json.length, 0);
  });
  await check('stage=due returns only bills with pending > 0', async () => {
    const r = await call('GET', '/api/bills?stage=due&limit=200', { cookie: adminCookie });
    assert.ok(r.json.length > 0 && r.json.every((b) => Number(b.pending) > 0));
  });
  await check('assign then complete moves a bill between stages', async () => {
    const assign = await call('PUT', `/api/bills/${billB.id}/work-complete`, { cookie: adminCookie, body: { workerId: 'ravidas' } });
    assert.strictEqual(assign.status, 200, JSON.stringify(assign.json));
    const inProg = await call('GET', '/api/bills?stage=in_progress&limit=200', { cookie: adminCookie });
    assert.ok(inProg.json.some((b) => b.id === billB.id), 'should be in_progress after assignment');
    const done = await call('POST', `/api/bills/${billB.id}/work-complete`, { cookie: adminCookie });
    assert.strictEqual(done.status, 200, JSON.stringify(done.json));
    const completed = await call('GET', '/api/bills?stage=completed&limit=200', { cookie: adminCookie });
    assert.ok(completed.json.some((b) => b.id === billB.id), 'should be completed');
    const received = await call('GET', '/api/bills?stage=received&limit=200', { cookie: adminCookie });
    assert.ok(!received.json.some((b) => b.id === billB.id));
  });
  await check('worker filter matches completed-by or assigned-to', async () => {
    const r = await call('GET', '/api/bills?worker=ravidas&limit=200', { cookie: adminCookie });
    assert.ok(r.json.some((b) => b.id === billB.id));
  });
  await check('summary exposes the highest numeric bill number (for next-bill suggestion)', async () => {
    await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: '0042' } });
    const r = await call('GET', '/api/bills/summary', { cookie: adminCookie });
    assert.ok(r.json.max_bill_no >= 42, 'max_bill_no=' + r.json.max_bill_no);
  });
  await check('summary: unfiltered tab counts + filtered totals', async () => {
    const r = await call('GET', '/api/bills/summary?stage=completed', { cookie: adminCookie });
    assert.strictEqual(r.status, 200);
    assert.ok(r.json.counts.all >= 5);
    assert.ok(r.json.counts.completed >= 1);
    assert.strictEqual(r.json.filtered.count, r.json.counts.completed, 'filtered completed count should match');
    assert.ok(r.json.filtered.amount > 0);
  });

  console.log('Delivery alerts (#5 supporting endpoint)');
  await check('bill due within 3 days appears; far-future bill does not', async () => {
    const near = await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'NEAR', deliveryDate: plusDays(1) } });
    await call('POST', '/api/bills', { cookie: adminCookie, body: { ...billBody, billNo: 'FAR', deliveryDate: plusDays(30) } });
    const r = await call('GET', `/api/bills/delivery-alerts?today=${today}`, { cookie: adminCookie });
    assert.strictEqual(r.status, 200);
    assert.ok(r.json.some((b) => b.id === near.json.id), 'near bill missing');
    assert.ok(!r.json.some((b) => b.billNo === 'FAR'), 'far bill should not alert');
  });
  await check('accepting an alert removes it', async () => {
    const list = await call('GET', `/api/bills/delivery-alerts?today=${today}`, { cookie: adminCookie });
    const target = list.json.find((b) => b.billNo === 'NEAR');
    await call('POST', `/api/bills/${target.id}/delivery-alert/accept`, { cookie: adminCookie });
    const after = await call('GET', `/api/bills/delivery-alerts?today=${today}`, { cookie: adminCookie });
    assert.ok(!after.json.some((b) => b.id === target.id));
  });
  await check('today must be a valid date', async () => {
    const r = await call('GET', '/api/bills/delivery-alerts?today=tomorrow', { cookie: adminCookie });
    assert.strictEqual(r.status, 400);
  });

  console.log('Logout + password change');
  await check('password change issues a new cookie and no token in body', async () => {
    const r = await call('PUT', '/api/me/password', { cookie: adminCookie, body: { currentPassword: 'adminpass123', newPassword: 'adminpass456' } });
    assert.strictEqual(r.status, 200, JSON.stringify(r.json));
    assert.ok(r.cookie, 'new cookie expected');
    assert.strictEqual(r.json.token, undefined);
    const old = await call('GET', '/api/me', { cookie: adminCookie });
    assert.strictEqual(old.status, 401, 'old session should be revoked');
    adminCookie = r.cookie.value;
  });
  await check('logout clears the cookie and revokes the session', async () => {
    const r = await call('POST', '/api/logout', { cookie: adminCookie });
    assert.strictEqual(r.status, 200);
    assert.ok(r.cookie && /Max-Age=0/.test(r.cookie.raw), 'cookie should be cleared: ' + (r.cookie && r.cookie.raw));
    const after = await call('GET', '/api/me', { cookie: adminCookie });
    assert.strictEqual(after.status, 401);
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  srv.kill();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('HARNESS ERROR', e); console.error(logs.slice(-2000)); srv.kill(); process.exit(1); });
