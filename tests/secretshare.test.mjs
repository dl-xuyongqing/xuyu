import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_SECRET_TTL_SECONDS,
  SECRET_PLAINTEXT_MAX_BYTES,
  SECRET_TTL_OPTIONS,
  SecretApiError,
  buildSecretFragment,
  consumeSecret,
  decryptSecret,
  encryptSecret,
  generateSecretId,
  generateSecretKey,
  isSupportedSecretTtl,
  isValidSecretEnvelope,
  parseSecretFragment,
  publishSecret,
  revokeSecret,
  secretAdditionalData
} from '../site/src/secretshare.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

test('secret ids, keys, ttls and fragments follow their strict formats', () => {
  const id = generateSecretId();
  const key = generateSecretKey();
  assert.match(id, /^[A-Za-z0-9_-]{22}$/);
  assert.match(key, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(generateSecretId(), id);
  assert.notEqual(generateSecretKey(), key);

  const fragment = buildSecretFragment(id, key);
  assert.equal(fragment, `s=1.${id}.${key}`);
  assert.deepEqual(parseSecretFragment(`#${fragment}`), { status: 'ok', id, key });
  assert.deepEqual(parseSecretFragment(fragment), { status: 'ok', id, key });
  assert.deepEqual(parseSecretFragment(''), { status: 'none' });
  assert.deepEqual(parseSecretFragment('#'), { status: 'none' });
  assert.deepEqual(parseSecretFragment('#secretMain'), { status: 'none' });
  assert.deepEqual(parseSecretFragment('#s=1.abc.def'), { status: 'invalid' });
  assert.deepEqual(parseSecretFragment(`#s=2.${id}.${key}`), { status: 'invalid' });
  assert.deepEqual(parseSecretFragment(`#s=1.${id}.${key}.extra`), { status: 'invalid' });
  assert.throws(() => buildSecretFragment('short', key));
  assert.throws(() => secretAdditionalData('short'));

  assert.equal(DEFAULT_SECRET_TTL_SECONDS, 3600);
  assert.deepEqual(
    SECRET_TTL_OPTIONS.map((option) => option.seconds),
    [300, 3600, 86400, 259200]
  );
  assert.equal(isSupportedSecretTtl(300), true);
  assert.equal(isSupportedSecretTtl(60), false);
  assert.equal(isSupportedSecretTtl('3600'), false);
});

test('plaintext round-trips through AES-256-GCM with a random iv and id-bound AAD', async () => {
  const id = generateSecretId();
  const key = generateSecretKey();
  const plaintext = 'sk-live-测试-🔑\nline two\twith tabs\n-----END KEY-----';
  const envelope = await encryptSecret(plaintext, key, id);

  assert.equal(isValidSecretEnvelope(envelope), true);
  assert.notEqual(envelope.data, plaintext);
  assert.equal(await decryptSecret(envelope, key, id), plaintext);

  const again = await encryptSecret(plaintext, key, id);
  assert.notEqual(again.iv, envelope.iv);
  assert.notEqual(again.data, envelope.data);
  assert.equal(await decryptSecret(again, key, id), plaintext);

  const otherKey = generateSecretKey();
  await assert.rejects(() => decryptSecret(envelope, otherKey, id), /解密失败/);
  await assert.rejects(
    () => decryptSecret(envelope, key, generateSecretId()),
    /解密失败/
  );

  const tampered = {
    iv: envelope.iv,
    data: `${envelope.data.slice(0, -1)}${envelope.data.endsWith('A') ? 'B' : 'A'}`
  };
  await assert.rejects(() => decryptSecret(tampered, key, id), /解密失败/);
  await assert.rejects(() => decryptSecret({ ...envelope, data: 'bad!' }, key, id));
});

test('plaintext size limits are enforced in UTF-8 bytes', async () => {
  const id = generateSecretId();
  const key = generateSecretKey();
  await assert.rejects(() => encryptSecret('', key, id), /不能为空/);

  const maxAscii = 'a'.repeat(SECRET_PLAINTEXT_MAX_BYTES);
  const atLimit = await encryptSecret(maxAscii, key, id);
  assert.equal(await decryptSecret(atLimit, key, id), maxAscii);
  await assert.rejects(
    () => encryptSecret(`${maxAscii}b`, key, id),
    /不能超过/
  );

  // Three bytes per Chinese character: 1365 characters are 4095 bytes,
  // 1366 would exceed the 4096-byte limit.
  await encryptSecret('密'.repeat(1365), key, id);
  await assert.rejects(() => encryptSecret('密'.repeat(1366), key, id), /不能超过/);
  await assert.rejects(() => encryptSecret(new Uint8Array([1, 2]), key, id));
  await assert.rejects(() => encryptSecret('text', 'invalid-key', id));
});

test('publishSecret posts JSON, returns expiry, and surfaces service errors', async () => {
  const id = generateSecretId();
  const key = generateSecretKey();
  const envelope = await encryptSecret('one-time-value', key, id);
  const payload = { id, ...envelope, ttlSeconds: 300 };
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, init });
    return jsonResponse({ ok: true, expiresAt: 123456 }, 201);
  };

  const result = await publishSecret('https://worker.example/api/secrets', payload, fakeFetch);
  assert.deepEqual(result, { expiresAt: 123456 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://worker.example/api/secrets');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.cache, 'no-store');
  assert.equal(calls[0].init.credentials, 'omit');
  assert.deepEqual(JSON.parse(calls[0].init.body), payload);

  await assert.rejects(
    () =>
      publishSecret('https://worker.example/api/secrets', payload, async () =>
        jsonResponse({ error: '链接编号冲突，请重试', code: 'SECRET_ID_CONFLICT' }, 409)
      ),
    (error) =>
      error instanceof SecretApiError &&
      error.status === 409 &&
      error.code === 'SECRET_ID_CONFLICT' &&
      /冲突/.test(error.message)
  );

  await assert.rejects(
    () =>
      publishSecret('https://worker.example/api/secrets', payload, async () => {
        throw new TypeError('network down');
      }),
    (error) => error instanceof SecretApiError && error.code === 'NETWORK_ERROR' && error.status === 0
  );

  await assert.rejects(
    () =>
      publishSecret('https://worker.example/api/secrets', payload, async () => jsonResponse({ ok: true })),
    (error) => error instanceof SecretApiError && error.code === 'INVALID_RESPONSE'
  );
});

test('consumeSecret fetches ciphertext once and reports gone or failed states', async () => {
  const id = generateSecretId();
  const envelope = { iv: 'B'.repeat(16), data: 'C'.repeat(64) };
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, init });
    return jsonResponse({ ok: true, ...envelope });
  };
  assert.deepEqual(
    await consumeSecret('https://worker.example/api/secrets', id, fakeFetch),
    envelope
  );
  assert.equal(calls[0].url, `https://worker.example/api/secrets/${id}`);
  assert.equal(calls[0].init.method, 'GET');
  assert.equal(calls[0].init.cache, 'no-store');
  assert.equal(calls[0].init.credentials, 'omit');
  assert.equal(calls[0].init.referrerPolicy, 'no-referrer');

  await assert.rejects(
    () =>
      consumeSecret('https://worker.example/api/secrets', id, async () =>
        jsonResponse({ error: '链接无效、已被查看或已过期', code: 'SECRET_UNAVAILABLE' }, 404)
      ),
    (error) =>
      error instanceof SecretApiError &&
      error.status === 404 &&
      error.code === 'SECRET_UNAVAILABLE'
  );
  await assert.rejects(
    () =>
      consumeSecret('https://worker.example/api/secrets', id, async () =>
        jsonResponse({ error: '内部错误' }, 500)
      ),
    (error) => error instanceof SecretApiError && error.status === 500 && error.code === 'READ_FAILED'
  );
  await assert.rejects(
    () =>
      consumeSecret('https://worker.example/api/secrets', id, async () =>
        jsonResponse({ ok: true, iv: 'invalid' })
      ),
    (error) => error instanceof SecretApiError && error.code === 'INVALID_RESPONSE'
  );
  await assert.rejects(
    () =>
      consumeSecret('https://worker.example/api/secrets', id, async () => {
        throw new TypeError('offline');
      }),
    (error) => error instanceof SecretApiError && error.code === 'NETWORK_ERROR'
  );
});

test('revokeSecret issues a DELETE request', async () => {
  const id = generateSecretId();
  let seen;
  const result = await revokeSecret('https://worker.example/api/secrets', id, async (url, init) => {
    seen = { url, method: init.method };
    return jsonResponse({ ok: true });
  });
  assert.deepEqual(result, { ok: true });
  assert.deepEqual(seen, { url: `https://worker.example/api/secrets/${id}`, method: 'DELETE' });
  await assert.rejects(
    () => revokeSecret('https://worker.example/api/secrets', 'bad', async () => jsonResponse({})),
    /链接编号无效/
  );
});
