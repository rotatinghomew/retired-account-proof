import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

// 演练用 JWS（Ed25519 Compact）工具。仅供本地合成资料使用。

export const b64url = (buffer) => Buffer.from(buffer).toString('base64url');

export const decodePart = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

export function signJws(header, payload, privateJwk) {
  const protectedHeader = b64url(JSON.stringify(header));
  const body = b64url(JSON.stringify(payload));
  const key = createPrivateKey({ key: privateJwk, format: 'jwk' });
  const signature = sign(null, Buffer.from(`${protectedHeader}.${body}`), key);
  return `${protectedHeader}.${body}.${b64url(signature)}`;
}

// 校验签名并返回 { header, payload }；任何一步失败都返回 null，不抛出。
export function verifyJws(jws, resolveKey) {
  if (typeof jws !== 'string') return null;
  const parts = jws.split('.');
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) return null;
  let header;
  let payload;
  try {
    header = decodePart(parts[0]);
    payload = decodePart(parts[1]);
  } catch {
    return null;
  }
  if (header?.alg !== 'EdDSA' || typeof header.kid !== 'string') return null;
  const jwk = resolveKey(header.kid);
  if (!jwk) return null;
  try {
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    const ok = verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], 'base64url'));
    return ok ? { header, payload } : null;
  } catch {
    return null;
  }
}

// 来源消息的信封与载荷必须互相印证（与 test/input.test.mjs 的约定一致）。
export function matchesObservation(entry, payload) {
  const expected = { iss: entry.issuer, ref: entry.id, kind: entry.kind, ...entry.claims };
  return isDeepStrictEqual(payload, expected);
}
