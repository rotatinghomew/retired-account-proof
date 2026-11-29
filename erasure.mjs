import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { matchesObservation, verifyJws } from './tools/drill.mjs';

// 本地注销与验真服务。全部资料为合成演练数据，时间是同一演练起点后的整数秒，
// 演练时钟只随来源消息的到达时刻推进。
//
// 职责边界：
// - 注销按账号办理，且只接受先完成本人重新验明（auth-confirmed）的申请；
//   同一人名下的资料保管账号与参赛账号各自独立申请，互不影响。
// - 注销生效即清理身份映射（人员引用、会话、账号到证明的关联），旧凭据、
//   未完成的核验和晚到的成功登录都不能恢复账号。
// - 验真只依赖证明与送达声明本身、信任批次和签发登记，不触碰账号资料，
//   结论为 已验证 / 证明失效 / 真伪未明 之一。
// - 原始签名证据按保留时窗清理；合规案件只保留所限定证明的最少证据，
//   案件解除后才清理对应证据，不延长其他记录的保留。

const httpError = (status, message) => Object.assign(new Error(message), { status });
const reject = (reason) => ({ applied: false, reason });

const ACCOUNT_STATUS = { active: '正常', 'erase-pending': '注销申请中', erased: '已注销' };
const ERASURE_STATUS = { pending: '待生效', cancelled: '已取消', effective: '已生效' };

export function createStore({
  facts,
  observations = [],
  publicKeys,
  authWindowSeconds = 30,
  retentionSeconds = 30,
  validitySeconds = 100,
} = {}) {
  const keyRegistry = { ...publicKeys };
  let now = 0;

  const accounts = new Map();
  for (const [id, person, purpose] of facts.accounts ?? []) {
    accounts.set(id, {
      person,
      purpose,
      status: 'active',
      request: null,
      sessions: new Map(),
      lastLogin: null,
      erasedAt: null,
      rejected: 0,
    });
  }
  const proofs = new Map();
  for (const [proof, event, account, receipt, iat, exp] of facts.proof_index ?? []) {
    proofs.set(proof, { event, account, receipt, iat, exp, signedAt: null, delivered: null, revoked: null });
  }
  const holds = new Map();
  for (const [caseId, proof, from, until, purpose] of facts.record_holds ?? []) {
    holds.set(caseId, { case: caseId, proof, from, until, purpose, ended: false, endedAt: null });
  }
  const stations = new Map();
  for (const [id, revision] of facts.stations ?? []) {
    stations.set(id, { revision, syncedAt: null });
  }

  const erasures = new Map();
  const seen = new Set();
  const log = [];
  const evidence = new Map();
  const rejectedAttempts = [];

  // 场地验证端分批领取的信任资料。trust-v1 为初始批次，含独立送达方密钥。
  // 批次为追加语义：轮换只新增密钥，历史密钥签发的证明与送达声明仍可验真。
  const revisions = [
    { name: 'trust-v1', at: 0, changes: [{ type: 'delivery-key', issuer: 'handoff', kid: 'ratified-delivery' }] },
  ];
  const issuanceKeys = new Map();
  const deliveryKeys = new Map([['handoff', new Set(['ratified-delivery'])]]);
  const retiredRevision = new Map();
  const pendingTrust = [];
  let seeding = true;

  const trustKids = (map, issuer) => map.get(issuer) ?? new Set();
  const addTrust = (map, issuer, kid) => {
    if (!map.has(issuer)) map.set(issuer, new Set());
    map.get(issuer).add(kid);
  };
  const trustedKid = (map, kid) => [...map.values()].some((kids) => kids.has(kid));

  const revisionIndex = (name) => revisions.findIndex((revision) => revision.name === name);
  const publish = (change, name = `trust-v${revisions.length + 1}`) => {
    revisions.push({ name, at: now, changes: [change] });
    if (change.type === 'retirement') retiredRevision.set(change.account, revisions.length - 1);
    return name;
  };
  const flushTrust = () => {
    while (pendingTrust.length) publish(pendingTrust.shift());
  };

  const keepEvidence = (subject, entry) => {
    const list = evidence.get(subject) ?? [];
    list.push({ ref: entry.id, kind: entry.kind, arrived_at: entry.arrived_at });
    evidence.set(subject, list);
  };

  // 保留时窗只约束证明类原始证据；案件保留中的证明不受影响，其他记录照常到期清理。
  const sweep = () => {
    for (const [subject, list] of [...evidence]) {
      if (!subject.startsWith('proof:')) continue;
      const proofId = subject.slice('proof:'.length);
      const held = [...holds.values()].some((hold) => !hold.ended && hold.proof === proofId);
      if (held) continue;
      const kept = list.filter((item) => now - item.arrived_at <= retentionSeconds);
      if (kept.length) evidence.set(subject, kept);
      else evidence.delete(subject);
    }
  };

  const resolveMatters = (predicate, how) => {
    for (const erasure of erasures.values()) {
      for (const matter of erasure.matters) {
        if (!matter.resolved && predicate(matter)) matter.resolved = { at: now, how };
      }
    }
  };

  const markDelivered = (proofId, receivedAt, receipt, via) => {
    const registered = proofs.get(proofId);
    if (!registered) return reject('证明不在签发登记内');
    if (registered.receipt !== receipt) return reject('送达回执与签发登记不符');
    const fresh = !registered.delivered;
    if (fresh) {
      registered.delivered = { received_at: receivedAt, receipt, via };
      resolveMatters((matter) => matter.proof === proofId && matter.matter === '送达回执待确认', '送达已确认');
    }
    return { applied: true, fresh };
  };

  // 正式生效：停止身份进入门户，完成身份映射清理，通知各站，留下不可恢复的墓碑。
  const finalizeErasure = (erasure) => {
    const account = accounts.get(erasure.account);
    erasure.status = 'effective';
    erasure.effective_at = now;
    account.status = 'erased';
    account.erasedAt = now;
    account.request = null;
    // 快照仍需核实的事项，供注销人日后查询；此后不再依赖账号映射。
    for (const [proofId, registered] of proofs) {
      if (registered.account === erasure.account && !registered.delivered) {
        erasure.matters.push({ proof: proofId, matter: '送达回执待确认', since: now, resolved: null });
      }
    }
    for (const hold of holds.values()) {
      if (!hold.ended && proofs.get(hold.proof)?.account === erasure.account) {
        erasure.matters.push({ case: hold.case, proof: hold.proof, matter: '证据保留待解除', since: now, resolved: null });
      }
    }
    // 身份映射清理：人员引用、会话凭据、账号到证明的关联一并移除。
    account.person = null;
    account.sessions.clear();
    for (const registered of proofs.values()) {
      if (registered.account === erasure.account) registered.account = null;
    }
    evidence.delete(`acct:${erasure.account}`);
    pendingTrust.push({ type: 'retirement', account: erasure.account, at: now });
  };

  const requireAccount = (claims) => {
    const account = accounts.get(claims.account);
    if (!account) return [null, reject('账号不存在')];
    if (account.status === 'erased') return [null, reject('账号已注销，身份不再恢复')];
    if (account.status === 'erase-pending') return [null, reject('注销申请处理中，身份已停止进入门户')];
    return [account, null];
  };

  const handlers = {
    'auth-started': ({ claims }) => {
      const [, failed] = requireAccount(claims);
      return failed ?? { applied: true };
    },
    'auth-confirmed': ({ claims }) => {
      const [account, failed] = requireAccount(claims);
      if (failed) return failed;
      account.sessions.set(claims.session, { confirmed_at: claims.confirmed_at, arrived_at: now, consumed: false });
      return { applied: true };
    },
    'login-succeeded': ({ claims }) => {
      const [account, failed] = requireAccount(claims);
      if (failed) return failed;
      if (!account.sessions.has(claims.session)) return reject('凭据无效');
      account.lastLogin = now;
      return { applied: true };
    },
    'erase-request': ({ claims, id }) => {
      const account = accounts.get(claims.account);
      if (!account) return reject('账号不存在');
      if (account.status === 'erased') return reject('账号已注销');
      if (account.status === 'erase-pending') return reject('已有待生效的注销申请');
      const session = account.sessions.get(claims.session);
      if (!session) return reject('注销申请须先完成本人重新验明');
      if (session.consumed) return reject('该次验明已用于其他申请');
      if (now - session.arrived_at > authWindowSeconds) return reject('重新验明已过期');
      session.consumed = true;
      const token = randomBytes(16).toString('hex');
      erasures.set(id, {
        request: id,
        account: claims.account,
        requested_at: now,
        status: 'pending',
        token,
        matters: [],
        effective_at: null,
        cancelled_at: null,
      });
      account.status = 'erase-pending';
      account.request = id;
      return { applied: true, request: id, status_token: token };
    },
    'erase-cancel': ({ claims }) => {
      const erasure = erasures.get(claims.request);
      if (!erasure || erasure.account !== claims.account) return reject('注销申请不存在');
      if (erasure.status !== 'pending') return reject('注销已生效，不可取消');
      erasure.status = 'cancelled';
      erasure.cancelled_at = now;
      const account = accounts.get(erasure.account);
      account.status = 'active';
      account.request = null;
      return { applied: true };
    },
    'erase-effective': ({ claims }) => {
      const erasure = erasures.get(claims.request);
      if (!erasure || erasure.account !== claims.account) return reject('注销申请不存在');
      if (erasure.status !== 'pending') return reject('注销申请已取消或已生效');
      finalizeErasure(erasure);
      return { applied: true };
    },
    'signing-completed': ({ claims }) => {
      const registered = proofs.get(claims.proof);
      if (!registered) return reject('证明不在签发登记内');
      registered.signedAt = claims.signed_at;
      return { applied: true };
    },
    received: ({ claims }) => markDelivered(claims.proof, claims.received_at, claims.receipt, '登记'),
    'trust-snapshot': ({ claims }) => {
      const expected = `trust-v${revisions.length + 1}`;
      if (claims.snapshot !== expected) return reject('信任批次编号不连续');
      if (!keyRegistry[claims.key]) return reject('信任批次指向未知密钥');
      if (claims.issuer === 'league') {
        addTrust(issuanceKeys, 'league', claims.key);
        publish({ type: 'issuance-key', issuer: 'league', kid: claims.key }, claims.snapshot);
        return { applied: true };
      }
      if (claims.issuer === 'handoff') {
        addTrust(deliveryKeys, 'handoff', claims.key);
        publish({ type: 'delivery-key', issuer: 'handoff', kid: claims.key }, claims.snapshot);
        return { applied: true };
      }
      return reject('未知签发方');
    },
    'hold-ended': ({ claims }) => {
      const hold = holds.get(claims.case);
      if (!hold) return reject('保留案件不存在');
      if (hold.ended) return reject('保留案件已解除');
      hold.ended = true;
      hold.endedAt = now;
      resolveMatters((matter) => matter.case === claims.case, '案件已解除');
      return { applied: true };
    },
    'account-opened': ({ claims }) => {
      if (accounts.has(claims.account)) return reject('账号已存在');
      accounts.set(claims.account, {
        person: claims.person ?? null,
        purpose: claims.purpose ?? '参赛',
        status: 'active',
        request: null,
        sessions: new Map(),
        lastLogin: null,
        erasedAt: null,
        rejected: 0,
      });
      return { applied: true };
    },
  };

  const evidenceSubject = ({ kind, claims }) => {
    if (['signing-completed', 'received', 'hold-ended'].includes(kind)) return `proof:${claims.proof}`;
    if (
      ['auth-started', 'auth-confirmed', 'login-succeeded', 'erase-request', 'erase-cancel', 'erase-effective', 'account-opened'].includes(kind)
    ) {
      return `acct:${claims.account}`;
    }
    return null;
  };

  const applyEvent = (entry) => {
    if (!entry || typeof entry !== 'object') throw httpError(400, '消息格式不完整');
    const { issuer, kind, id, claims, proof } = entry;
    if (
      typeof issuer !== 'string' ||
      typeof kind !== 'string' ||
      typeof id !== 'string' ||
      !claims ||
      typeof claims !== 'object' ||
      typeof proof !== 'string'
    ) {
      throw httpError(400, '消息格式不完整');
    }
    if (!keyRegistry[issuer]) throw httpError(400, '未知来源');
    if (seen.has(`${issuer} ${id}`)) throw httpError(409, '消息编号重复');
    let arrived_at = now + 1;
    if (entry.arrived_at !== undefined) {
      if (!Number.isInteger(entry.arrived_at) || entry.arrived_at < 0) throw httpError(400, '到达时刻应是非负整数秒');
      if (entry.arrived_at < now) throw httpError(400, '到达时刻早于当前演练时刻');
      arrived_at = entry.arrived_at;
    }
    const verified = verifyJws(proof, (kid) => (kid === issuer ? keyRegistry[kid] : null));
    if (!verified || !matchesObservation({ issuer, kind, id, claims }, verified.payload)) {
      throw httpError(400, '来源签名校验未通过');
    }
    const handler = handlers[kind];
    if (!handler) throw httpError(400, '未知消息类型');
    now = arrived_at;
    seen.add(`${issuer} ${id}`);
    const result = handler(entry);
    if (result.applied) {
      const subject = evidenceSubject(entry);
      // 已注销账号的身份类消息（含使其生效的这条）不再留存原始证据
      const skip = subject?.startsWith('acct:') && accounts.get(subject.slice('acct:'.length))?.status === 'erased';
      if (subject && !skip) keepEvidence(subject, entry);
    } else {
      rejectedAttempts.push({ arrived_at, issuer, kind, id, account: claims.account ?? null, reason: result.reason });
      const target = accounts.get(claims.account);
      if (target) target.rejected += 1;
    }
    log.push({ arrived_at, issuer, kind, id, applied: result.applied, ...(result.applied ? {} : { reason: result.reason }) });
    if (!seeding) flushTrust();
    sweep();
    return { arrived_at, ...result };
  };

  // 验真：只凭证明、送达声明、信任批次与签发登记，不触碰账号资料。
  const verifyCertificate = ({ certificate, delivery } = {}) => {
    if (typeof certificate !== 'string') throw httpError(400, '缺少待验证明');
    const checked_at = now;
    const unknown = (detail, extra = {}) => ({ result: '真伪未明', detail, checked_at, ...extra });
    const verified = verifyJws(certificate, (kid) => (trustedKid(issuanceKeys, kid) ? keyRegistry[kid] : null));
    if (!verified) return unknown('签名无法辨认，或签发标识不在信任资料内');
    const { header, payload } = verified;
    const { iss, proof, event, receipt, iat, exp } = payload ?? {};
    if (
      typeof iss !== 'string' ||
      typeof proof !== 'string' ||
      typeof event !== 'string' ||
      typeof receipt !== 'string' ||
      !Number.isInteger(iat) ||
      !Number.isInteger(exp) ||
      iat > exp
    ) {
      return unknown('证明载荷要素缺失或不成立');
    }
    if (!trustKids(issuanceKeys, iss).has(header.kid)) return unknown('签发方与签发标识不符');
    const certificateView = { proof, event, receipt, iat, exp, iss, kid: header.kid };
    const registered = proofs.get(proof);
    if (
      registered &&
      (registered.event !== event || registered.receipt !== receipt || registered.iat !== iat || registered.exp !== exp)
    ) {
      return unknown('证明内容与签发登记不符', { certificate: certificateView });
    }
    if (now < iat) return { result: '证明失效', detail: '证明尚未到生效起点', certificate: certificateView, checked_at };
    if (now > exp) return { result: '证明失效', detail: '证明已超出有效期', certificate: certificateView, checked_at };
    if (registered?.revoked) {
      return {
        result: '证明失效',
        detail: `证明已被撤销：${registered.revoked.reason}`,
        certificate: certificateView,
        revocation: registered.revoked,
        checked_at,
      };
    }
    let deliveredView = null;
    if (delivery !== undefined) {
      const handoff = verifyJws(delivery, (kid) => (trustedKid(deliveryKeys, kid) ? keyRegistry[kid] : null));
      const handoffPayload = handoff?.payload ?? {};
      if (!handoff) return unknown('送达声明校验未通过', { certificate: certificateView });
      if (!trustKids(deliveryKeys, handoffPayload.iss).has(handoff.header.kid)) {
        return unknown('送达声明来源不在信任资料内', { certificate: certificateView });
      }
      if (handoffPayload.proof !== proof || handoffPayload.receipt !== receipt) {
        return unknown('送达声明与证明不符', { certificate: certificateView });
      }
      deliveredView = { received_at: handoffPayload.received_at, source: '送达声明' };
    } else if (registered?.delivered) {
      deliveredView = { received_at: registered.delivered.received_at, source: '送达登记' };
    }
    if (!deliveredView) return unknown('赛事签名有效，送达尚未完成确认', { certificate: certificateView });
    return { result: '已验证', detail: '赛事签名与独立送达确认均有效', certificate: certificateView, delivery: deliveredView, checked_at };
  };

  // 独立送达方提交的送达声明（handoff JWS），登记为送达确认。
  const submitDelivery = ({ statement } = {}) => {
    const verified = verifyJws(statement, (kid) => (trustedKid(deliveryKeys, kid) ? keyRegistry[kid] : null));
    if (!verified) throw httpError(400, '送达声明校验未通过');
    const { header, payload } = verified;
    if (typeof payload?.proof !== 'string' || typeof payload?.receipt !== 'string' || !Number.isInteger(payload?.received_at)) {
      throw httpError(400, '送达声明要素缺失');
    }
    if (!trustKids(deliveryKeys, payload.iss).has(header.kid)) throw httpError(400, '送达声明来源不在信任资料内');
    const result = markDelivered(payload.proof, payload.received_at, payload.receipt, '陈述');
    if (!result.applied) throw httpError(result.reason === '证明不在签发登记内' ? 404 : 409, result.reason);
    if (result.fresh) keepEvidence(`proof:${payload.proof}`, { id: `stmt-${payload.proof}`, kind: 'delivery-statement', arrived_at: now });
    sweep();
    return { applied: true, proof: payload.proof, received_at: payload.received_at };
  };

  // 组委会登记新证明。证明编号与回执号随机生成，与账号、人员均无推导关系；
  // 已注销账号的端点不再补发个人证明。
  const registerProof = ({ event, account, iat, exp } = {}) => {
    const target = accounts.get(account);
    if (!target) throw httpError(404, '账号不存在');
    if (target.status === 'erased') throw httpError(409, '账号已注销，端点不再向旧账号补发个人证明');
    if (typeof event !== 'string' || !event) throw httpError(400, '赛事标识缺失');
    const issuedIat = iat ?? now;
    const issuedExp = exp ?? now + validitySeconds;
    if (!Number.isInteger(issuedIat) || !Number.isInteger(issuedExp) || issuedIat > issuedExp) {
      throw httpError(400, '有效时窗不成立');
    }
    const proof = `cert-${randomBytes(4).toString('hex')}`;
    const receipt = `w-${randomBytes(4).toString('hex')}`;
    proofs.set(proof, { event, account, receipt, iat: issuedIat, exp: issuedExp, signedAt: now, delivered: null, revoked: null });
    return { proof, event, account, receipt, iat: issuedIat, exp: issuedExp };
  };

  const revokeProof = ({ proof, reason } = {}) => {
    const registered = proofs.get(proof);
    if (!registered) throw httpError(404, '证明不在签发登记内');
    if (registered.revoked) throw httpError(409, '证明已撤销');
    if (typeof reason !== 'string' || !reason) throw httpError(400, '撤销理由缺失');
    registered.revoked = { reason, at: now };
    pendingTrust.push({ type: 'revocation', proof, reason, at: now });
    flushTrust();
    return { proof, revoked: registered.revoked };
  };

  const placeHold = ({ case: caseId, proof, from, until, purpose } = {}) => {
    if (!proofs.has(proof)) throw httpError(404, '证明不在签发登记内');
    if (holds.has(caseId)) throw httpError(409, '案件编号已存在');
    if (!Number.isInteger(from) || !Number.isInteger(until) || from > until || typeof purpose !== 'string' || !purpose) {
      throw httpError(400, '保留时窗或许可用途不成立');
    }
    holds.set(caseId, { case: caseId, proof, from, until, purpose, ended: false, endedAt: null });
    return { case: caseId, proof, status: '保留中' };
  };

  const releaseHold = ({ case: caseId } = {}) => {
    const hold = holds.get(caseId);
    if (!hold) throw httpError(404, '保留案件不存在');
    if (hold.ended) throw httpError(409, '保留案件已解除');
    hold.ended = true;
    hold.endedAt = now;
    resolveMatters((matter) => matter.case === caseId, '案件已解除');
    sweep();
    return { case: caseId, status: '已解除' };
  };

  // 新站点入网：之后各站产生的新账号和证明照同样方式办理。
  const onboardStation = ({ station, public_key: publicKey } = {}) => {
    if (typeof station !== 'string' || !station) throw httpError(400, '站点标识缺失');
    if (stations.has(station)) throw httpError(409, '站点已存在');
    if (publicKey !== undefined) {
      if (publicKey?.kty !== 'OKP' || publicKey?.crv !== 'Ed25519' || typeof publicKey?.x !== 'string') {
        throw httpError(400, '站点密钥格式无效');
      }
      keyRegistry[station] = publicKey;
    }
    stations.set(station, { revision: 'trust-v1', syncedAt: null });
    return { station, revision: 'trust-v1' };
  };

  const pullTrust = ({ station, since } = {}) => {
    const target = stations.get(station);
    if (!target) throw httpError(404, '站点不存在');
    const fromName = since ?? target.revision;
    const fromIndex = revisionIndex(fromName);
    if (fromIndex < 0) throw httpError(400, '信任批次不存在');
    const batch = {
      station,
      previous: fromName,
      revision: revisions.at(-1).name,
      added_issuance_keys: [],
      added_delivery_keys: [],
      revoked: [],
      retired_accounts: [],
      keys: {},
    };
    for (const revision of revisions.slice(fromIndex + 1)) {
      for (const change of revision.changes) {
        if (change.type === 'issuance-key') {
          batch.added_issuance_keys.push({ issuer: change.issuer, kid: change.kid });
          batch.keys[change.kid] = keyRegistry[change.kid];
        } else if (change.type === 'delivery-key') {
          batch.added_delivery_keys.push({ issuer: change.issuer, kid: change.kid });
          batch.keys[change.kid] = keyRegistry[change.kid];
        } else if (change.type === 'revocation') {
          batch.revoked.push({ proof: change.proof, reason: change.reason, at: change.at });
        } else if (change.type === 'retirement') {
          batch.retired_accounts.push({ account: change.account, at: change.at });
        }
      }
    }
    target.revision = batch.revision;
    target.syncedAt = now;
    batch.synced_at = now;
    return batch;
  };

  const matterView = (matter) => ({
    matter: matter.matter,
    since: matter.since,
    ...(matter.proof ? { proof: matter.proof } : {}),
    ...(matter.case ? { case: matter.case } : {}),
  });

  // 注销人视图：各站是否已停止身份使用、哪些必要事项还在核实。
  // 不含会话、人员引用、查询凭据等任何可据以恢复旧登录的资料。
  const erasureView = (request, token) => {
    const erasure = erasures.get(request);
    if (!erasure || erasure.token !== token) return null;
    const view = {
      request: erasure.request,
      account: erasure.account,
      status: ERASURE_STATUS[erasure.status],
      requested_at: erasure.requested_at,
    };
    if (erasure.effective_at !== null) view.effective_at = erasure.effective_at;
    if (erasure.cancelled_at !== null) view.cancelled_at = erasure.cancelled_at;
    if (erasure.status === 'effective') {
      const retiredAt = retiredRevision.get(erasure.account);
      view.stations = [...stations.entries()].map(([id, station]) => ({
        station: id,
        identity_use: retiredAt !== undefined && revisionIndex(station.revision) >= retiredAt ? '已停止' : '待停止',
        synced_at: station.syncedAt,
      }));
      view.pending_matters = erasure.matters.filter((matter) => !matter.resolved).map(matterView);
      view.resolved_matters = erasure.matters
        .filter((matter) => matter.resolved)
        .map((matter) => ({ ...matterView(matter), resolved_at: matter.resolved.at }));
    }
    return view;
  };

  const accountView = (id) => {
    const account = accounts.get(id);
    if (!account) return null;
    const view = {
      account: id,
      purpose: account.purpose,
      status: ACCOUNT_STATUS[account.status],
      rejected_attempts: account.rejected,
    };
    if (account.request) view.request = account.request;
    if (account.erasedAt !== null) view.effective_at = account.erasedAt;
    return view;
  };

  // 组委会答复“证明对应哪次赛事”：只给证明事实，不给账号与人员资料。
  const proofView = (id) => {
    const registered = proofs.get(id);
    if (!registered) return null;
    const hold = [...holds.values()].find((candidate) => !candidate.ended && candidate.proof === id);
    return {
      proof: id,
      event: registered.event,
      receipt: registered.receipt,
      iat: registered.iat,
      exp: registered.exp,
      signed_at: registered.signedAt,
      delivered: registered.delivered ? { received_at: registered.delivered.received_at, receipt: registered.delivered.receipt } : null,
      revoked: registered.revoked,
      hold: hold ? { case: hold.case, purpose: hold.purpose } : null,
    };
  };

  const evidenceView = () => ({
    now,
    retention_seconds: retentionSeconds,
    entries: [...evidence.entries()].map(([subject, list]) => ({
      subject,
      held_by: subject.startsWith('proof:')
        ? ([...holds.values()].find((hold) => !hold.ended && hold.proof === subject.slice('proof:'.length))?.case ?? null)
        : null,
      refs: list,
    })),
  });

  const holdsView = () =>
    [...holds.values()].map((hold) => ({
      case: hold.case,
      proof: hold.proof,
      from: hold.from,
      until: hold.until,
      purpose: hold.purpose,
      status: hold.ended ? '已解除' : '保留中',
      ...(hold.endedAt !== null ? { ended_at: hold.endedAt } : {}),
    }));

  // 白盒检查（测试用）：身份映射是否已清理。
  const inspect = () => ({
    now,
    accounts: [...accounts.entries()].map(([id, account]) => ({
      account: id,
      status: account.status,
      has_person: account.person !== null,
      sessions: account.sessions.size,
    })),
    proofs: [...proofs.entries()].map(([id, registered]) => ({ proof: id, has_account_link: registered.account !== null })),
    revisions: revisions.map((revision) => revision.name),
  });

  const seedEffects = observations.map((observation) => applyEvent(observation));
  const failed = seedEffects.find((effect) => !effect.applied);
  if (failed) throw new Error(`种子资料无法入账：${failed.reason}`);
  // 历史期间积累的信任变更（如注销退休通知）在种子入账完成后补发为下一批次。
  seeding = false;
  flushTrust();
  sweep();

  return {
    applyEvent,
    verifyCertificate,
    submitDelivery,
    registerProof,
    revokeProof,
    placeHold,
    releaseHold,
    onboardStation,
    pullTrust,
    erasureView,
    accountView,
    proofView,
    evidenceView,
    holdsView,
    inspect,
    seedEffects,
    listAccounts: () => [...accounts.keys()].map(accountView),
    eventLog: () => log,
    rejectedAttempts: () => rejectedAttempts,
    now: () => now,
  };
}

const readBody = (request) =>
  new Promise((resolve, rejectBody) => {
    const chunks = [];
    request.on('data', (chunk) => {
      chunks.push(chunk);
      if (Buffer.concat(chunks).length > 1_000_000) rejectBody(httpError(413, '请求体过大'));
    });
    request.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        rejectBody(httpError(400, '请求体不是有效 JSON'));
      }
    });
    request.on('error', rejectBody);
  });

export function createErasureService(store) {
  return createServer(async (request, response) => {
    const send = (status, value) => {
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      response.end(JSON.stringify(value));
    };
    try {
      const url = new URL(request.url, 'http://localhost');
      const path = url.pathname;
      const method = request.method;

      if (method === 'GET' && path === '/healthz') return send(200, { status: 'ready' });
      if (method === 'GET' && path === '/events') return send(200, store.eventLog());
      if (method === 'POST' && path === '/events') return send(200, store.applyEvent(await readBody(request)));
      if (method === 'POST' && path === '/verify') return send(200, store.verifyCertificate(await readBody(request)));
      if (method === 'POST' && path === '/delivery') return send(200, store.submitDelivery(await readBody(request)));
      if (method === 'GET' && path === '/accounts') return send(200, store.listAccounts());
      if (method === 'GET' && path === '/holds') return send(200, store.holdsView());
      if (method === 'GET' && path === '/evidence') return send(200, store.evidenceView());
      if (method === 'GET' && path === '/trust') {
        return send(200, store.pullTrust({ station: url.searchParams.get('station'), since: url.searchParams.get('since') ?? undefined }));
      }
      if (method === 'POST' && path === '/admin/proofs') return send(200, store.registerProof(await readBody(request)));
      if (method === 'POST' && path === '/admin/revoke') return send(200, store.revokeProof(await readBody(request)));
      if (method === 'POST' && path === '/admin/holds') return send(200, store.placeHold(await readBody(request)));
      if (method === 'POST' && path === '/admin/holds/release') return send(200, store.releaseHold(await readBody(request)));
      if (method === 'POST' && path === '/admin/stations') return send(200, store.onboardStation(await readBody(request)));

      const proofMatch = path.match(/^\/proofs\/([^/]+)$/);
      if (method === 'GET' && proofMatch) {
        const view = store.proofView(decodeURIComponent(proofMatch[1]));
        return view ? send(200, view) : send(404, { message: '证明不存在' });
      }
      const accountMatch = path.match(/^\/accounts\/([^/]+)$/);
      if (method === 'GET' && accountMatch) {
        const view = store.accountView(decodeURIComponent(accountMatch[1]));
        return view ? send(200, view) : send(404, { message: '账号不存在' });
      }
      const erasureMatch = path.match(/^\/erasure\/([^/]+)$/);
      if (method === 'GET' && erasureMatch) {
        const view = store.erasureView(decodeURIComponent(erasureMatch[1]), url.searchParams.get('token'));
        return view ? send(200, view) : send(404, { message: '注销记录不存在或查询凭据无效' });
      }
      if (method !== 'GET' && method !== 'POST') return send(405, { message: '只接受读取与提交' });
      return send(404, { message: '资料不存在' });
    } catch (error) {
      if (error?.status) return send(error.status, { message: error.message });
      throw error;
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const readJson = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));
  const { facts, observations } = readJson('./data/sources.json');
  const publicKeys = readJson('./data/keys.json');
  const store = createStore({ facts, observations, publicKeys });
  const port = Number(process.env.PORT ?? 4200);
  createErasureService(store).listen(port, '127.0.0.1', () => {
    console.log(`注销与验真服务监听 127.0.0.1:${port}（演练时刻 ${store.now()}）`);
  });
}
