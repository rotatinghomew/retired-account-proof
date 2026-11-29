import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { signJws } from './drill.mjs';

// 一次性脚本：为本演练生成合成密钥并打印需要并入 data/keys.json 与
// data/sources.json 的片段。已运行并提交结果；重复运行会使已签名的
// 种子消息（au-11）失效，请勿再次执行。

const roles = ['identity', 'account-2', 'rock', 'league-key-3', 'ratified-delivery-2'];
const privateKeys = {};
const publicKeys = {};
for (const role of roles) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  publicKeys[role] = publicKey.export({ format: 'jwk' });
  privateKeys[role] = privateKey.export({ format: 'jwk' });
}

writeFileSync(
  new URL('../data/synthetic-private-keys.json', import.meta.url),
  `${JSON.stringify(privateKeys, null, 2)}\n`,
);

// 让历史注销申请 re-1（arrived_at 34）满足“先重新验明本人”的规则。
const authConfirmed = {
  arrived_at: 33,
  issuer: 'identity',
  kind: 'auth-confirmed',
  id: 'au-11',
  claims: { account: 'acct-race', session: 'test-auth-11', confirmed_at: 33 },
};
authConfirmed.proof = signJws(
  { alg: 'EdDSA', kid: 'identity' },
  { iss: 'identity', ref: 'au-11', kind: 'auth-confirmed', ...authConfirmed.claims },
  privateKeys.identity,
);

console.log('=== 并入 data/keys.json 的公钥 ===');
console.log(JSON.stringify(publicKeys, null, 2));
console.log('=== 插入 data/sources.json observations（位于 arrived_at 25 与 34 之间） ===');
console.log(JSON.stringify(authConfirmed, null, 2));
