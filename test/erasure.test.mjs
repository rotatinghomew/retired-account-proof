import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createErasureService, createStore } from '../erasure.mjs';
import { signJws } from '../tools/drill.mjs';

const { facts, observations } = JSON.parse(readFileSync(new URL('../data/sources.json', import.meta.url)));
const publicKeys = JSON.parse(readFileSync(new URL('../data/keys.json', import.meta.url)));
const privateKeys = JSON.parse(readFileSync(new URL('../data/synthetic-private-keys.json', import.meta.url)));
const samples = JSON.parse(readFileSync(new URL('../data/signed-samples.json', import.meta.url)));

const sample = (proof) => samples.find((entry) => entry.proof === proof);
const publicOf = (jwk) => ({ kty: jwk.kty, crv: jwk.crv, x: jwk.x });

const boot = async (context) => {
  const store = createStore({ facts, observations, publicKeys });
  const server = createErasureService(store).listen(0, '127.0.0.1');
  context.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  return { store, base: `http://127.0.0.1:${server.address().port}` };
};

const get = async (base, path) => {
  const response = await fetch(base + path);
  return { status: response.status, body: await response.json() };
};
const post = async (base, path, body) => {
  const response = await fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
};

// 构造一条与种子同样格式的签名来源消息。
const event = (issuer, kind, id, claims, arrived_at) => ({
  arrived_at,
  issuer,
  kind,
  id,
  claims,
  proof: signJws({ alg: 'EdDSA', kid: issuer }, { iss: issuer, ref: id, kind, ...claims }, privateKeys[issuer]),
});
const certFor = (kid, claims) => signJws({ alg: 'EdDSA', kid }, { iss: 'league', ...claims }, privateKeys[kid]);
const handoffFor = (kid, claims) => signJws({ alg: 'EdDSA', kid }, { iss: 'handoff', ...claims }, privateKeys[kid]);

test('种子历史入账：注销生效、身份映射已清理、证明事实保留', async (context) => {
  const { store, base } = await boot(context);
  assert.equal(store.now(), 71);
  assert.deepEqual(store.inspect().revisions, ['trust-v1', 'trust-v2', 'trust-v3']);

  const race = (await get(base, '/accounts/acct-race')).body;
  assert.equal(race.status, '已注销');
  assert.equal(race.effective_at, 42);
  // 同一人的资料保管账号是独立账号，不受参赛账号注销影响
  assert.equal((await get(base, '/accounts/acct-record')).body.status, '正常');
  assert.equal((await get(base, '/accounts/acct-other')).body.status, '正常');

  // 身份映射清理（白盒）：人员引用、会话、账号到证明的关联均已移除
  const inspect = store.inspect();
  const erased = inspect.accounts.find((account) => account.account === 'acct-race');
  assert.equal(erased.has_person, false);
  assert.equal(erased.sessions, 0);
  assert.equal(inspect.proofs.find((proof) => proof.proof === 'cert-4').has_account_link, false);
  assert.equal(inspect.proofs.find((proof) => proof.proof === 'cert-9').has_account_link, false);
  assert.equal(inspect.proofs.find((proof) => proof.proof === 'cert-11').has_account_link, true);

  // 组委会仍能回答已发出证明对应哪次赛事，且答复不含账号资料
  const cert4 = (await get(base, '/proofs/cert-4')).body;
  assert.equal(cert4.event, 'sprint-final');
  assert.equal(cert4.delivered.received_at, 13);
  assert.equal(JSON.stringify(cert4).includes('acct'), false);
  const cert9 = (await get(base, '/proofs/cert-9')).body;
  assert.equal(cert9.event, 'relay-final');
  assert.equal(cert9.delivered.received_at, 45);
  assert.equal((await get(base, '/proofs/cert-x')).status, 404);

  // 原始证据按保留时窗清理；身份类证据随注销即清
  const evidence = Object.fromEntries(store.evidenceView().entries.map((entry) => [entry.subject, entry.refs.map((ref) => ref.ref)]));
  assert.deepEqual(evidence['proof:cert-4'], ['h-1']);
  assert.deepEqual(evidence['proof:cert-9'], ['d-9']);
  assert.equal(evidence['acct:acct-race'], undefined);
});

test('验真区分已验证、证明失效与真伪未明，且不依赖账号资料', async (context) => {
  const { store, base } = await boot(context);

  // 已独立确认送达的证明：账号已注销仍验到正确的赛事和签发状态
  const cert4 = await post(base, '/verify', { certificate: sample('cert-4').certificate, delivery: sample('cert-4').delivery });
  assert.equal(cert4.body.result, '已验证');
  assert.equal(cert4.body.certificate.event, 'sprint-final');
  assert.equal(cert4.body.certificate.kid, 'league-key-2');
  assert.deepEqual([cert4.body.certificate.iat, cert4.body.certificate.exp], [5, 105]);
  assert.equal(cert4.body.delivery.received_at, 13);
  // 不出示送达声明时，以送达登记为据；cert-9 在注销生效后才完成送达，仍可验真
  const cert9 = await post(base, '/verify', { certificate: sample('cert-9').certificate });
  assert.equal(cert9.body.result, '已验证');
  assert.equal(cert9.body.delivery.source, '送达登记');
  assert.equal(cert9.body.delivery.received_at, 45);

  // 篡改签名与冒用密钥均为真伪未明
  const [head, body] = sample('cert-4').certificate.split('.');
  const forged = `${head}.${body}.${Buffer.alloc(64).toString('base64url')}`;
  assert.equal((await post(base, '/verify', { certificate: forged })).body.result, '真伪未明');
  const wrongKey = certFor('identity', { proof: 'cert-4', event: 'sprint-final', receipt: 'w-c4', iat: 5, exp: 105 });
  assert.equal((await post(base, '/verify', { certificate: wrongKey })).body.result, '真伪未明');

  // 新站入网，分批公告轮换后的签发与送达密钥
  await post(base, '/admin/stations', { station: 'rock', public_key: publicOf(privateKeys.rock) });
  assert.equal((await post(base, '/events', event('rock', 'trust-snapshot', 'pub-r1', { snapshot: 'trust-v4', issuer: 'league', key: 'league-key-3' }, 72))).body.applied, true);
  assert.equal((await post(base, '/events', event('rock', 'trust-snapshot', 'pub-r2', { snapshot: 'trust-v5', issuer: 'handoff', key: 'ratified-delivery-2' }, 73))).body.applied, true);

  // 超出主办方有效期 → 证明失效
  const now = store.now();
  const expiredReg = (await post(base, '/admin/proofs', { event: 'sprint-final', account: 'acct-other', iat: now - 50, exp: now - 1 })).body;
  const expiredCert = certFor('league-key-3', { proof: expiredReg.proof, event: 'sprint-final', receipt: expiredReg.receipt, iat: now - 50, exp: now - 1 });
  const expired = await post(base, '/verify', { certificate: expiredCert });
  assert.equal(expired.body.result, '证明失效');
  assert.match(expired.body.detail, /超出有效期/);

  // 只有有效赛事签名但尚未完成送达 → 真伪未明；独立送达确认后 → 已验证
  const reg = (await post(base, '/admin/proofs', { event: 'relay-final', account: 'acct-other' })).body;
  const cert = certFor('league-key-3', { proof: reg.proof, event: 'relay-final', receipt: reg.receipt, iat: reg.iat, exp: reg.exp });
  const pending = await post(base, '/verify', { certificate: cert });
  assert.equal(pending.body.result, '真伪未明');
  assert.match(pending.body.detail, /送达尚未完成/);
  const statement = handoffFor('ratified-delivery-2', { proof: reg.proof, receipt: reg.receipt, received_at: store.now() });
  assert.equal((await post(base, '/delivery', { statement })).body.applied, true);
  const done = await post(base, '/verify', { certificate: cert, delivery: statement });
  assert.equal(done.body.result, '已验证');
  assert.equal(done.body.delivery.source, '送达声明');
  assert.equal((await post(base, '/verify', { certificate: cert })).body.result, '已验证');
  // 验真响应不含账号与人员资料
  assert.equal(JSON.stringify(done.body).includes('acct'), false);

  // 主办方按撤销理由核验 → 证明失效
  await post(base, '/admin/revoke', { proof: 'cert-11', reason: '成绩复核取消' });
  const revoked = await post(base, '/verify', { certificate: sample('cert-11').certificate, delivery: sample('cert-11').delivery });
  assert.equal(revoked.body.result, '证明失效');
  assert.equal(revoked.body.revocation.reason, '成绩复核取消');
  assert.match(revoked.body.detail, /成绩复核取消/);
});

test('注销须先验明本人，可取消未生效申请；生效后旧凭据与晚到登录不能恢复', async (context) => {
  const { store, base } = await boot(context);

  // 未完成的核验不能支撑注销申请
  await post(base, '/events', event('identity', 'auth-started', 'as-1', { account: 'acct-record', session: 'sess-1', started_at: 72 }, 72));
  const early = await post(base, '/events', event('account-2', 'erase-request', 'er-1', { account: 'acct-record', session: 'sess-1' }, 73));
  assert.equal(early.body.applied, false);
  assert.match(early.body.reason, /重新验明/);

  // 重新验明本人后申请受理；处理中身份停止进入门户
  await post(base, '/events', event('identity', 'auth-confirmed', 'ac-1', { account: 'acct-record', session: 'sess-1', confirmed_at: 74 }, 74));
  await post(base, '/events', event('identity', 'login-succeeded', 'lg-1', { account: 'acct-record', session: 'sess-1', succeeded_at: 75 }, 75));
  const requested = await post(base, '/events', event('account-2', 'erase-request', 'er-2', { account: 'acct-record', session: 'sess-1' }, 76));
  assert.equal(requested.body.applied, true);
  const blocked = await post(base, '/events', event('identity', 'login-succeeded', 'lg-2', { account: 'acct-record', session: 'sess-1', succeeded_at: 77 }, 77));
  assert.equal(blocked.body.applied, false);
  assert.match(blocked.body.reason, /停止进入门户/);

  // 未生效可取消，取消后恢复；同一验明不可重复用于申请
  assert.equal((await post(base, '/events', event('account-2', 'erase-cancel', 'er-3', { account: 'acct-record', request: 'er-2' }, 78))).body.applied, true);
  assert.equal((await get(base, '/accounts/acct-record')).body.status, '正常');
  assert.equal((await post(base, '/events', event('identity', 'login-succeeded', 'lg-3', { account: 'acct-record', session: 'sess-1', succeeded_at: 79 }, 79))).body.applied, true);
  const reused = await post(base, '/events', event('account-2', 'erase-request', 'er-4', { account: 'acct-record', session: 'sess-1' }, 80));
  assert.equal(reused.body.applied, false);

  // 重新验明后再次申请并生效
  await post(base, '/events', event('identity', 'auth-confirmed', 'ac-2', { account: 'acct-record', session: 'sess-2', confirmed_at: 81 }, 81));
  const again = await post(base, '/events', event('account-2', 'erase-request', 'er-5', { account: 'acct-record', session: 'sess-2' }, 82));
  assert.equal(again.body.applied, true);
  const token = again.body.status_token;
  assert.equal((await post(base, '/events', event('account-2', 'erase-effective', 'er-6', { account: 'acct-record', request: 'er-5' }, 83))).body.applied, true);

  // 正式生效后：不可取消；旧凭据、晚到的核验与登录都不能恢复账号
  assert.equal((await post(base, '/events', event('account-2', 'erase-cancel', 'er-7', { account: 'acct-record', request: 'er-5' }, 84))).body.applied, false);
  for (const [kind, id, claims, at] of [
    ['login-succeeded', 'lg-4', { account: 'acct-record', session: 'sess-2', succeeded_at: 85 }, 85],
    ['login-succeeded', 'lg-5', { account: 'acct-record', session: 'sess-1', succeeded_at: 86 }, 86],
    ['auth-confirmed', 'ac-3', { account: 'acct-record', session: 'sess-3', confirmed_at: 87 }, 87],
  ]) {
    const reply = await post(base, '/events', event('identity', kind, id, claims, at));
    assert.equal(reply.body.applied, false);
    assert.match(reply.body.reason, /已注销/);
  }
  const view = (await get(base, '/accounts/acct-record')).body;
  assert.equal(view.status, '已注销');
  assert.equal(view.rejected_attempts, 7);
  assert.equal(store.inspect().accounts.find((account) => account.account === 'acct-record').has_person, false);

  // 生效后端点不再向旧账号补发新的个人证明
  const reissue = await post(base, '/admin/proofs', { event: 'sprint-final', account: 'acct-record' });
  assert.equal(reissue.status, 409);

  // 注销人凭查询凭据可见状态；另一独立账号 acct-race 的注销互不影响
  const erasure = (await get(base, `/erasure/er-5?token=${token}`)).body;
  assert.equal(erasure.status, '已生效');
  assert.equal(erasure.effective_at, 83);
  assert.equal((await get(base, '/accounts/acct-other')).body.status, '正常');
});

test('再次报名按新身份办理，新旧证明主体编号不可关联', async (context) => {
  const { base } = await boot(context);
  // 同一运动员以新身份重新报名（人员引用仅供内部，不出现在任何接口）
  const opened = await post(base, '/events', event('identity', 'account-opened', 'ao-1', { account: 'acct-new', person: 'p-7', purpose: '参赛', opened_at: 72 }, 72));
  assert.equal(opened.body.applied, true);
  await post(base, '/admin/stations', { station: 'rock', public_key: publicOf(privateKeys.rock) });
  await post(base, '/events', event('rock', 'trust-snapshot', 'pub-r1', { snapshot: 'trust-v4', issuer: 'league', key: 'league-key-3' }, 73));
  await post(base, '/events', event('rock', 'trust-snapshot', 'pub-r2', { snapshot: 'trust-v5', issuer: 'handoff', key: 'ratified-delivery-2' }, 74));

  // 新证明的主体编号与回执号随机生成，与旧证明无推导关系
  const reg = (await post(base, '/admin/proofs', { event: 'sprint-final', account: 'acct-new' })).body;
  assert.ok(!['cert-4', 'cert-9', 'cert-11'].includes(reg.proof));
  assert.ok(!['w-c4', 'w-c9', 'w-c11'].includes(reg.receipt));
  const cert = certFor('league-key-3', { proof: reg.proof, event: reg.event, receipt: reg.receipt, iat: reg.iat, exp: reg.exp });
  const statement = handoffFor('ratified-delivery-2', { proof: reg.proof, receipt: reg.receipt, received_at: 74 });
  await post(base, '/delivery', { statement });
  const verified = await post(base, '/verify', { certificate: cert, delivery: statement });
  assert.equal(verified.body.result, '已验证');
  // 验证方从响应中看不到账号与人员，无法把新证明关联到旧账号
  const text = JSON.stringify(verified.body);
  assert.equal(text.includes('acct'), false);
  assert.equal(text.includes('p-7'), false);
  // 新旧证明各自独立验真
  const old = await post(base, '/verify', { certificate: sample('cert-4').certificate, delivery: sample('cert-4').delivery });
  assert.equal(old.body.result, '已验证');
});

test('站点分批更新信任资料，注销人可见各站身份停用进度且看不到可恢复登录的资料', async (context) => {
  const { store, base } = await boot(context);
  const token = store.seedEffects.find((effect) => effect.request === 're-1').status_token;

  let view = (await get(base, `/erasure/re-1?token=${token}`)).body;
  assert.equal(view.status, '已生效');
  assert.deepEqual(view.stations.map((station) => [station.station, station.identity_use]), [['lion', '待停止'], ['jade', '待停止']]);
  // 必要事项的核实结果：cert-9 送达回执、case-V 证据保留解除
  assert.deepEqual(view.pending_matters, []);
  assert.deepEqual(view.resolved_matters.map((matter) => [matter.matter, matter.resolved_at]), [
    ['送达回执待确认', 46],
    ['证据保留待解除', 71],
  ]);
  // 视图不含会话、查询凭据、人员引用等可据以恢复旧登录的资料
  const text = JSON.stringify(view);
  assert.equal(text.includes('test-auth-11'), false);
  assert.equal(text.includes(token), false);
  assert.equal(text.includes('p-7'), false);
  assert.equal((await get(base, '/erasure/re-1')).status, 404);

  // jade 按自身批次拉取更新 → 停止身份使用
  const batch = (await get(base, '/trust?station=jade&since=trust-v2')).body;
  assert.equal(batch.revision, 'trust-v3');
  assert.deepEqual(batch.retired_accounts, [{ account: 'acct-race', at: 42 }]);
  view = (await get(base, `/erasure/re-1?token=${token}`)).body;
  assert.deepEqual(view.stations.map((station) => [station.station, station.identity_use]), [['lion', '待停止'], ['jade', '已停止']]);

  // lion 省略 since 时按自身记录批次同步，获得签发密钥与停用通知
  const lion = (await get(base, '/trust?station=lion')).body;
  assert.equal(lion.previous, 'trust-v1');
  assert.deepEqual(lion.added_issuance_keys, [{ issuer: 'league', kid: 'league-key-2' }]);
  assert.ok(lion.keys['league-key-2']);
  view = (await get(base, `/erasure/re-1?token=${token}`)).body;
  assert.ok(view.stations.every((station) => station.identity_use === '已停止'));

  assert.equal((await get(base, '/trust?station=lion&since=trust-v99')).status, 400);
  assert.equal((await get(base, '/trust?station=nowhere')).status, 404);
});

test('合规案件只保留所限证明的证据，解除后才清理且不延长其他记录', async (context) => {
  const { base } = await boot(context);
  // cert-11 的独立送达声明入账
  assert.equal((await post(base, '/delivery', { statement: sample('cert-11').delivery })).body.applied, true);
  // 立案，授权保留 cert-11 的核对证据
  await post(base, '/admin/holds', { case: 'case-W', proof: 'cert-11', from: 71, until: 200, purpose: 'evidence-review' });
  // 演练时钟前进，超窗证据到期
  await post(base, '/events', event('identity', 'auth-started', 'as-9', { account: 'acct-other', session: 'sess-9', started_at: 111 }, 111));
  const subjectsOf = (entries) => Object.fromEntries(entries.map((entry) => [entry.subject, entry.refs.map((ref) => ref.ref)]));
  let evidence = subjectsOf((await get(base, '/evidence')).body.entries);
  assert.deepEqual(evidence['proof:cert-11'], ['stmt-cert-11']);
  assert.equal((await get(base, '/evidence')).body.entries.find((entry) => entry.subject === 'proof:cert-11').held_by, 'case-W');
  // 其他证明的记录不随案件延长保留
  assert.equal(evidence['proof:cert-9'], undefined);
  assert.equal(evidence['proof:cert-4'], undefined);
  // 案件解除后才清理对应授权证据
  await post(base, '/admin/holds/release', { case: 'case-W' });
  evidence = subjectsOf((await get(base, '/evidence')).body.entries);
  assert.equal(evidence['proof:cert-11'], undefined);
  const holds = (await get(base, '/holds')).body;
  assert.equal(holds.find((hold) => hold.case === 'case-W').status, '已解除');
  assert.equal(holds.find((hold) => hold.case === 'case-V').status, '已解除');
});

test('来源消息须通过信封、签名与次序校验', async (context) => {
  const { base } = await boot(context);
  assert.equal((await post(base, '/events', observations[0])).status, 409);
  const late = event('identity', 'auth-started', 'as-2', { account: 'acct-other', session: 's', started_at: 10 }, 10);
  assert.equal((await post(base, '/events', late)).status, 400);
  const tampered = event('identity', 'auth-started', 'as-3', { account: 'acct-other', session: 's', started_at: 72 }, 72);
  tampered.claims.session = 'other';
  assert.equal((await post(base, '/events', tampered)).status, 400);
  const stranger = event('identity', 'auth-started', 'as-4', { account: 'acct-other', session: 's', started_at: 72 }, 72);
  stranger.issuer = 'stranger';
  assert.equal((await post(base, '/events', stranger)).status, 400);
  assert.equal((await post(base, '/events', event('identity', 'teleport', 'tp-1', { account: 'acct-other' }, 72))).status, 400);
});
