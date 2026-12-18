import assert from 'node:assert/strict';
import test from 'node:test';
import worker, {
  Secret,
  isValidSecretEnvelope,
  isValidSecretId,
  isValidSecretTtlSeconds
} from '../worker/index.js';

const ORIGIN = 'http://127.0.0.1:4173';
const SECRET_ID = 'A'.repeat(22);
const ENVELOPE = { iv: 'B'.repeat(16), data: 'C'.repeat(64) };

class MemoryStorage {
  constructor() {
    this.records = new Map();
    this.alarmAt = null;
    this.queue = Promise.resolve();
  }

  async get(key) {
    const value = this.records.get(key);
    return value === undefined ? undefined : structuredClone(value);
  }

  async put(key, value) {
    this.records.set(key, structuredClone(value));
  }

  async delete(key) {
    this.records.delete(key);
  }

  async setAlarm(timestamp) {
    this.alarmAt = timestamp;
  }

  async deleteAlarm() {
    this.alarmAt = null;
  }

  transaction(callback) {
    const run = this.queue.then(() =>
      callback({
        get: async (key) => {
          const value = this.records.get(key);
          return value === undefined ? undefined : structuredClone(value);
        },
        put: async (key, value) => {
          this.records.set(key, structuredClone(value));
        },
        delete: async (key) => {
          this.records.delete(key);
        }
      })
    );
    this.queue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }
}

function createSecretHarness() {
  const instances = new Map();
  const env = {
    ALLOWED_ORIGINS: ORIGIN,
    SECRETS: {
      idFromName(name) {
        return name;
      },
      get(id) {
        if (!instances.has(id)) {
          const storage = new MemoryStorage();
          instances.set(id, { secret: new Secret({ storage }, {}), storage });
        }
        return {
          fetch: (request) => instances.get(id).secret.fetch(request)
        };
      }
    }
  };
  return { env, instances };
}

function createDedicatedSecret() {
  const storage = new MemoryStorage();
  return { secret: new Secret({ storage }, {}), storage };
}

function apiRequest(method, path, { origin = ORIGIN, body, headers = {} } = {}) {
  const requestHeaders = new Headers(headers);
  if (origin !== null) {
    requestHeaders.set('Origin', origin);
  }
  const init = { method, headers: requestHeaders };
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
    if (!requestHeaders.has('Content-Type')) {
      requestHeaders.set('Content-Type', 'application/json');
    }
  }
  return new Request(`https://meiyanyuan-api.example${path}`, init);
}

test('secret helper validation enforces id, envelope and ttl formats', () => {
  assert.equal(isValidSecretId(SECRET_ID), true);
  assert.equal(isValidSecretId('A'.repeat(21)), false);
  assert.equal(isValidSecretId('A'.repeat(23)), false);
  assert.equal(isValidSecretId(`${'A'.repeat(21)}+`), false);
  assert.equal(isValidSecretEnvelope(ENVELOPE), true);
  assert.equal(isValidSecretEnvelope({ ...ENVELOPE, iv: 'B'.repeat(15) }), false);
  assert.equal(isValidSecretEnvelope({ ...ENVELOPE, iv: 'B'.repeat(17) }), false);
  assert.equal(isValidSecretEnvelope({ ...ENVELOPE, data: 'C'.repeat(21) }), false);
  assert.equal(isValidSecretEnvelope({ ...ENVELOPE, data: 'C'.repeat(6001) }), false);
  assert.equal(isValidSecretEnvelope({ ...ENVELOPE, data: 'not+base64url' }), false);
  assert.equal(isValidSecretEnvelope(null), false);
  assert.equal(isValidSecretEnvelope([]), false);
  assert.equal(isValidSecretTtlSeconds(60), true);
  assert.equal(isValidSecretTtlSeconds(300), true);
  assert.equal(isValidSecretTtlSeconds(7 * 24 * 60 * 60), true);
  assert.equal(isValidSecretTtlSeconds(59), false);
  assert.equal(isValidSecretTtlSeconds(7 * 24 * 60 * 60 + 1), false);
  assert.equal(isValidSecretTtlSeconds('300'), false);
  assert.equal(isValidSecretTtlSeconds(300.5), false);
});

test('secret is stored as ciphertext and can be read exactly once', async () => {
  const { secret, storage } = createDedicatedSecret();
  const before = Date.now();
  const created = await secret.create(
    new Request('https://secret.internal/create', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...ENVELOPE, ttlSeconds: 300 })
    })
  );
  assert.equal(created.status, 201);
  const createdBody = await created.json();
  assert.equal(createdBody.ok, true);
  assert.ok(createdBody.expiresAt >= before + 300_000);
  assert.ok(createdBody.expiresAt <= Date.now() + 300_000);
  assert.equal(storage.alarmAt, createdBody.expiresAt);
  assert.deepEqual(storage.records.get('secret'), { ...ENVELOPE, expiresAt: createdBody.expiresAt });

  const first = await secret.fetch(new Request('https://secret.internal/read'));
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { ok: true, ...ENVELOPE });
  assert.equal(first.headers.get('Cache-Control'), 'no-store');
  assert.equal(storage.records.has('secret'), false);
  assert.equal(storage.alarmAt, null);

  const second = await secret.fetch(new Request('https://secret.internal/read'));
  assert.equal(second.status, 404);
  assert.deepEqual(await second.json(), {
    error: '链接无效、已被查看或已过期',
    code: 'SECRET_UNAVAILABLE'
  });
});

test('two concurrent reads can never both receive the ciphertext', async () => {
  const { secret } = createDedicatedSecret();
  await secret.create(
    new Request('https://secret.internal/create', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...ENVELOPE, ttlSeconds: 300 })
    })
  );

  const responses = await Promise.all([
    secret.fetch(new Request('https://secret.internal/read')),
    secret.fetch(new Request('https://secret.internal/read')),
    secret.fetch(new Request('https://secret.internal/read'))
  ]);
  const statuses = responses.map((response) => response.status).sort();
  assert.deepEqual(statuses, [200, 404, 404]);
  const winner = responses.find((response) => response.status === 200);
  assert.deepEqual(await winner.json(), { ok: true, ...ENVELOPE });
});

test('expired, revoked and conflicting secrets cannot be read', async () => {
  const { secret, storage } = createDedicatedSecret();
  const create = () =>
    secret.fetch(
      new Request('https://secret.internal/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...ENVELOPE, ttlSeconds: 60 })
      })
    );

  assert.equal((await create()).status, 201);
  assert.equal((await create()).status, 409);

  storage.records.get('secret').expiresAt = Date.now() - 1;
  const expired = await secret.fetch(new Request('https://secret.internal/read'));
  assert.equal(expired.status, 404);
  assert.equal(storage.records.has('secret'), false);

  assert.equal((await create()).status, 201);
  storage.alarmAt = Date.now() - 1;
  await secret.alarm();
  assert.equal(storage.records.has('secret'), true);
  assert.ok(storage.alarmAt > Date.now() + 50_000);
  storage.records.get('secret').expiresAt = Date.now() - 1;
  await secret.alarm();
  assert.equal(storage.records.has('secret'), false);

  assert.equal((await create()).status, 201);
  const revoked = await secret.fetch(
    new Request('https://secret.internal/delete', { method: 'DELETE' })
  );
  assert.equal(revoked.status, 200);
  assert.deepEqual(await revoked.json(), { ok: true });
  assert.equal(storage.records.has('secret'), false);
  assert.equal(storage.alarmAt, null);

  const afterRevoke = await secret.fetch(new Request('https://secret.internal/read'));
  assert.equal(afterRevoke.status, 404);
});

test('worker secret API enforces origins, CORS, validation and one-time read', async () => {
  const { env, instances } = createSecretHarness();

  const noOrigin = await worker.fetch(apiRequest('POST', '/api/secrets', { origin: null, body: { id: SECRET_ID, ...ENVELOPE, ttlSeconds: 300 } }), env);
  assert.equal(noOrigin.status, 403);

  const blockedOrigin = await worker.fetch(apiRequest('POST', '/api/secrets', { origin: 'https://evil.example', body: { id: SECRET_ID, ...ENVELOPE, ttlSeconds: 300 } }), env);
  assert.equal(blockedOrigin.status, 403);
  assert.equal(blockedOrigin.headers.get('Access-Control-Allow-Origin'), null);

  const preflight = await worker.fetch(apiRequest('OPTIONS', '/api/secrets', { headers: { 'Access-Control-Request-Method': 'POST' } }), env);
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.match(preflight.headers.get('Access-Control-Allow-Methods'), /POST/);

  const invalid = await worker.fetch(apiRequest('POST', '/api/secrets', { body: { id: SECRET_ID, ...ENVELOPE, ttlSeconds: 4 } }), env);
  assert.equal(invalid.status, 400);
  assert.equal(invalid.headers.get('Access-Control-Allow-Origin'), ORIGIN);

  const wrongType = await worker.fetch(apiRequest('POST', '/api/secrets', { headers: { 'Content-Type': 'text/plain' }, body: 'hello' }), env);
  assert.equal(wrongType.status, 415);

  const oversized = await worker.fetch(apiRequest('POST', '/api/secrets', { body: 'x'.repeat(8001) }), env);
  assert.equal(oversized.status, 413);

  const created = await worker.fetch(apiRequest('POST', '/api/secrets', { body: { id: SECRET_ID, ...ENVELOPE, ttlSeconds: 300 } }), env);
  assert.equal(created.status, 201);
  assert.equal(created.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.equal(created.headers.get('Cache-Control'), 'no-store');
  assert.equal(instances.size, 1);
  assert.equal(instances.get(`secret:${SECRET_ID}`) !== undefined, true);

  const read = await worker.fetch(apiRequest('GET', `/api/secrets/${SECRET_ID}`), env);
  assert.equal(read.status, 200);
  assert.deepEqual(await read.json(), { ok: true, ...ENVELOPE });
  assert.equal(read.headers.get('Cache-Control'), 'no-store');

  const readAgain = await worker.fetch(apiRequest('GET', `/api/secrets/${SECRET_ID}`), env);
  assert.equal(readAgain.status, 404);
  assert.deepEqual(await readAgain.json(), {
    error: '链接无效、已被查看或已过期',
    code: 'SECRET_UNAVAILABLE'
  });

  const unknownId = await worker.fetch(apiRequest('GET', `/api/secrets/${'Z'.repeat(22)}`), env);
  assert.equal(unknownId.status, 404);

  const badId = await worker.fetch(apiRequest('GET', '/api/secrets/not-an-id'), env);
  assert.equal(badId.status, 404);
  assert.equal((await badId.json()).code, 'SECRET_UNAVAILABLE');

  const revokedId = 'D'.repeat(22);
  const createdForRevoke = await worker.fetch(
    apiRequest('POST', '/api/secrets', { body: { id: revokedId, ...ENVELOPE, ttlSeconds: 300 } }),
    env
  );
  assert.equal(createdForRevoke.status, 201);
  const revoked = await worker.fetch(apiRequest('DELETE', `/api/secrets/${revokedId}`), env);
  assert.equal(revoked.status, 200);
  assert.equal(revoked.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  const revokedRead = await worker.fetch(apiRequest('GET', `/api/secrets/${revokedId}`), env);
  assert.equal(revokedRead.status, 404);

  assert.equal((await worker.fetch(apiRequest('DELETE', '/api/secrets', { origin: ORIGIN }), env)).status, 405);
  assert.equal((await worker.fetch(apiRequest('PUT', `/api/secrets/${SECRET_ID}`), env)).status, 405);
});
