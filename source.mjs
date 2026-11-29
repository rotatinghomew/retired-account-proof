import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const readJson = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));
const { facts, observations } = readJson('./data/sources.json');
const publicKeys = readJson('./data/keys.json');

export function createSource() {
  return createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost');
    const send = (status, value) => {
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      response.end(JSON.stringify(value));
    };
    if (request.method !== 'GET') return send(405, { message: '资料接口只接受读取' });
    if (url.pathname === '/healthz') return send(200, { status: 'ready' });
    if (url.pathname === '/catalog') return send(200, facts);
    if (url.pathname === '/keys') return send(200, publicKeys);
    if (url.pathname === '/events') {
      const at = url.searchParams.get('at');
      if (at !== null && !/^\d+$/.test(at)) return send(400, { message: 'at 应是非负整数秒' });
      const bound = at === null ? Infinity : Number(at);
      return send(200, observations.filter(({ arrived_at }) => arrived_at <= bound));
    }
    if (url.pathname === '/risk' && facts.risk_sets) {
      const revision = url.searchParams.get('revision');
      const prefix = url.searchParams.get('prefix') ?? '';
      if (!/^[A-F0-9]{5}$/.test(prefix) || !facts.risk_sets.some(([name]) => name === revision)) {
        return send(400, { message: '修订或哈希前缀无效' });
      }
      const passwords = new Map(facts.synthetic_passwords);
      const suffixes = facts.risk_matches
        .filter(([name]) => name === revision)
        .map(([, password]) => createHash('sha256').update(passwords.get(password)).digest('hex').toUpperCase())
        .filter((hash) => hash.startsWith(prefix))
        .map((hash) => hash.slice(prefix.length));
      return send(200, { revision, suffixes });
    }
    return send(404, { message: '资料不存在' });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 4100);
  createSource().listen(port, '127.0.0.1', () => {
    console.log(`演练资料接口监听 127.0.0.1:${port}`);
  });
}
