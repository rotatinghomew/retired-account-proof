import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { createSource } from '../source.mjs';

const { facts, observations } = JSON.parse(readFileSync(new URL('../data/sources.json', import.meta.url)));
const keys = JSON.parse(readFileSync(new URL('../data/keys.json', import.meta.url)));
const parse = (part) => JSON.parse(Buffer.from(part, 'base64url'));

test('来源事件保留独立时点和有效的来源签名', () => {
  assert.ok(observations.length > 1);
  assert.equal(new Set(observations.map(({ issuer, id }) => JSON.stringify([issuer, id]))).size, observations.length);
  for (const [index, entry] of observations.entries()) {
    if (index) assert.ok(entry.arrived_at >= observations[index - 1].arrived_at);
    const [header, payload, signature] = entry.proof.split('.');
    assert.equal(parse(header).alg, 'EdDSA');
    assert.deepEqual(parse(payload), { iss: entry.issuer, ref: entry.id, kind: entry.kind, ...entry.claims });
    const key = createPublicKey({ key: keys[parse(header).kid], format: 'jwk' });
    assert.ok(verify(null, Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url')));
  }
});

test('本地入口可按到达时刻读取来源并保持原始证据', async (context) => {
  const server = createSource().listen(0, '127.0.0.1');
  context.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const read = async (path) => {
    const response = await fetch(base + path);
    assert.equal(response.status, 200);
    return response.json();
  };
  assert.deepEqual(await read('/healthz'), { status: 'ready' });
  assert.deepEqual(await read('/catalog'), facts);
  assert.deepEqual(await read('/keys'), keys);
  const firstAt = observations[0].arrived_at;
  assert.deepEqual(await read(`/events?at=${firstAt}`), observations.filter((event) => event.arrived_at === firstAt));
  assert.deepEqual(await read('/events'), observations);
  assert.equal((await fetch(base + '/events?at=invalid')).status, 400);
  if (facts.risk_sets) {
    const password = new Map(facts.synthetic_passwords).get(facts.risk_matches[0][1]);
    const hash = createHash('sha256').update(password).digest('hex').toUpperCase();
    const reply = await read(`/risk?revision=${facts.risk_sets[0][0]}&prefix=${hash.slice(0, 5)}`);
    assert.ok(reply.suffixes.includes(hash.slice(5)));
  }
});
