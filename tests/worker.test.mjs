import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { isAllowedOrigin } from '../worker/index.js';

test('worker exposes health and no longer exposes the removed short-code signaling endpoint', async () => {
  const health = await worker.fetch(
    new Request('https://meiyanyuan-api.example/api/health'),
    {}
  );
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('Cache-Control'), 'no-store');
  assert.deepEqual(await health.json(), { ok: true, service: 'meiyanyuan-api' });

  const removedSignal = await worker.fetch(
    new Request('https://meiyanyuan-api.example/ws?room=12345678', {
      headers: {
        Origin: 'http://127.0.0.1:4173',
        Upgrade: 'websocket'
      }
    }),
    { ALLOWED_ORIGINS: 'http://127.0.0.1:4173' }
  );
  assert.equal(removedSignal.status, 404);

  for (const path of ['/', '/api/unknown', '/ws']) {
    const response = await worker.fetch(
      new Request(`https://meiyanyuan-api.example${path}`),
      {}
    );
    assert.equal(response.status, 404);
  }
});

test('worker origin helper accepts allowed origins and rejects others', () => {
  const request = { headers: new Headers({ Origin: 'http://127.0.0.1:4173' }) };
  assert.equal(
    isAllowedOrigin(request, { ALLOWED_ORIGINS: 'http://127.0.0.1:4173' }),
    true
  );
  assert.equal(
    isAllowedOrigin(request, { ALLOWED_ORIGINS: 'https://dl-xuyongqing.github.io' }),
    false
  );
  assert.equal(isAllowedOrigin({ headers: new Headers() }, {}), false);
});
