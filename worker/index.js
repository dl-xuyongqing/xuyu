const SERVICE_NAME = 'meiyanyuan-api';
const SECRET_ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const SECRET_IV_PATTERN = /^[A-Za-z0-9_-]{16}$/;
const SECRET_DATA_PATTERN = /^[A-Za-z0-9_-]{22,6000}$/;
const SECRET_RECORD_KEY = 'secret';
const MIN_SECRET_TTL_SECONDS = 60;
const MAX_SECRET_TTL_SECONDS = 7 * 24 * 60 * 60;
const MAX_SECRET_REQUEST_CHARS = 8000;
const SECRET_UNAVAILABLE_BODY = Object.freeze({
  error: '链接无效、已被查看或已过期',
  code: 'SECRET_UNAVAILABLE'
});

export function isAllowedOrigin(request, env) {
  const origin = request.headers.get('Origin') || '';
  if (!origin) {
    return false;
  }
  const allowed = String(env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  return allowed.includes(origin);
}

export function isValidSecretId(value) {
  return typeof value === 'string' && SECRET_ID_PATTERN.test(value);
}

export function isValidSecretEnvelope(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      typeof value.iv === 'string' &&
      typeof value.data === 'string' &&
      SECRET_IV_PATTERN.test(value.iv) &&
      SECRET_DATA_PATTERN.test(value.data)
  );
}

export function isValidSecretTtlSeconds(value) {
  return (
    Number.isInteger(value) &&
    value >= MIN_SECRET_TTL_SECONDS &&
    value <= MAX_SECRET_TTL_SECONDS
  );
}

function responseJson(value, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders
    }
  });
}

function secretCorsHeaders(request, env) {
  if (!isAllowedOrigin(request, env)) {
    return {};
  }
  return {
    'Access-Control-Allow-Origin': request.headers.get('Origin') || '',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin'
  };
}

async function relayJsonResponse(result, headers) {
  const responseHeaders = new Headers(headers);
  responseHeaders.set('Content-Type', 'application/json; charset=utf-8');
  responseHeaders.set('Cache-Control', 'no-store');
  responseHeaders.set('X-Content-Type-Options', 'nosniff');
  return new Response(await result.text(), {
    status: result.status,
    headers: responseHeaders
  });
}

async function handleSecretsApi(request, env, url) {
  if (!isAllowedOrigin(request, env)) {
    return responseJson(
      { error: '此网站未获准访问一次性密钥服务，请检查 ALLOWED_ORIGINS', code: 'ORIGIN_NOT_ALLOWED' },
      403
    );
  }

  const corsHeaders = secretCorsHeaders(request, env);
  const apiJson = (value, status = 200, headers = {}) =>
    responseJson(value, status, { ...corsHeaders, ...headers });

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (!env.SECRETS) {
    return apiJson({ error: '一次性密钥服务尚未配置', code: 'SECRETS_NOT_CONFIGURED' }, 503);
  }

  if (url.pathname === '/api/secrets') {
    if (request.method !== 'POST') {
      return apiJson(
        { error: '不支持的请求方法', code: 'METHOD_NOT_ALLOWED' },
        405,
        { Allow: 'POST, OPTIONS' }
      );
    }

    const contentType = String(request.headers.get('Content-Type') || '')
      .split(';')[0]
      .trim()
      .toLowerCase();
    if (contentType !== 'application/json') {
      return apiJson({ error: '请求内容必须是 JSON', code: 'INVALID_CONTENT_TYPE' }, 415);
    }

    let raw;
    try {
      raw = await request.text();
    } catch {
      return apiJson({ error: '无法读取请求内容', code: 'INVALID_BODY' }, 400);
    }
    if (raw.length > MAX_SECRET_REQUEST_CHARS) {
      return apiJson({ error: '密钥内容过大', code: 'SECRET_TOO_LARGE' }, 413);
    }

    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return apiJson({ error: '请求内容不是有效 JSON', code: 'INVALID_JSON' }, 400);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return apiJson({ error: '请求内容格式无效', code: 'INVALID_SECRET' }, 400);
    }
    if (!isValidSecretId(body.id)) {
      return apiJson({ error: '密钥编号格式无效', code: 'INVALID_SECRET_ID' }, 400);
    }
    if (!isValidSecretEnvelope(body)) {
      return apiJson({ error: '加密密钥内容格式无效', code: 'INVALID_SECRET' }, 400);
    }
    if (!isValidSecretTtlSeconds(body.ttlSeconds)) {
      return apiJson({ error: '有效期无效', code: 'INVALID_TTL' }, 400);
    }

    const stub = env.SECRETS.get(env.SECRETS.idFromName(`secret:${body.id}`));
    const result = await stub.fetch(
      new Request('https://secret.internal/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          iv: body.iv,
          data: body.data,
          ttlSeconds: body.ttlSeconds
        })
      })
    );
    return relayJsonResponse(result, corsHeaders);
  }

  const id = url.pathname.slice('/api/secrets/'.length);
  if (!isValidSecretId(id)) {
    return apiJson(SECRET_UNAVAILABLE_BODY, 404);
  }
  if (request.method !== 'GET' && request.method !== 'DELETE') {
    return apiJson(
      { error: '不支持的请求方法', code: 'METHOD_NOT_ALLOWED' },
      405,
      { Allow: 'GET, DELETE, OPTIONS' }
    );
  }

  const stub = env.SECRETS.get(env.SECRETS.idFromName(`secret:${id}`));
  const result = await stub.fetch(
    new Request(
      request.method === 'GET' ? 'https://secret.internal/read' : 'https://secret.internal/delete',
      { method: request.method }
    )
  );
  return relayJsonResponse(result, corsHeaders);
}

export class Secret {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/create' && request.method === 'POST') {
      return this.create(request);
    }
    if (url.pathname === '/read' && request.method === 'GET') {
      return this.read();
    }
    if (url.pathname === '/delete' && request.method === 'DELETE') {
      return this.destroy();
    }
    return responseJson({ error: '接口不存在' }, 404);
  }

  async create(request) {
    let payload;
    try {
      payload = await request.json();
    } catch {
      return responseJson({ error: '请求内容不是有效 JSON', code: 'INVALID_JSON' }, 400);
    }
    if (
      !payload ||
      typeof payload !== 'object' ||
      Array.isArray(payload) ||
      !isValidSecretEnvelope(payload) ||
      !isValidSecretTtlSeconds(payload.ttlSeconds)
    ) {
      return responseJson({ error: '加密密钥内容格式无效', code: 'INVALID_SECRET' }, 400);
    }

    const now = Date.now();
    const existing = await this.ctx.storage.get(SECRET_RECORD_KEY);
    if (existing && typeof existing.expiresAt === 'number' && existing.expiresAt > now) {
      return responseJson({ error: '链接编号冲突，请重试', code: 'SECRET_ID_CONFLICT' }, 409);
    }

    const expiresAt = now + payload.ttlSeconds * 1000;
    await this.ctx.storage.put(SECRET_RECORD_KEY, {
      iv: payload.iv,
      data: payload.data,
      expiresAt
    });
    try {
      await this.ctx.storage.setAlarm(expiresAt);
    } catch {
      // Local tests may provide a storage mock without alarms.
    }
    return responseJson({ ok: true, expiresAt }, 201);
  }

  async read() {
    const now = Date.now();
    const result = await this.ctx.storage.transaction(async (txn) => {
      const record = await txn.get(SECRET_RECORD_KEY);
      if (!record) {
        return { kind: 'missing' };
      }
      // Delete in the same transaction as the read: concurrent readers can
      // never receive the same ciphertext twice.
      await txn.delete(SECRET_RECORD_KEY);
      if (typeof record.expiresAt !== 'number' || now >= record.expiresAt) {
        return { kind: 'expired' };
      }
      if (!isValidSecretEnvelope(record)) {
        return { kind: 'invalid' };
      }
      return { kind: 'ok', iv: record.iv, data: record.data };
    });

    if (result.kind !== 'ok') {
      return responseJson(SECRET_UNAVAILABLE_BODY, 404);
    }
    try {
      await this.ctx.storage.deleteAlarm();
    } catch {
      // A stale alarm is harmless: it will find no record and stop.
    }
    return responseJson({ ok: true, iv: result.iv, data: result.data });
  }

  async destroy() {
    await this.ctx.storage.delete(SECRET_RECORD_KEY);
    try {
      await this.ctx.storage.deleteAlarm();
    } catch {
      // A stale alarm is harmless: it will find no record and stop.
    }
    return responseJson({ ok: true });
  }

  async alarm() {
    const record = await this.ctx.storage.get(SECRET_RECORD_KEY);
    if (!record) {
      return;
    }
    if (typeof record.expiresAt === 'number' && Date.now() < record.expiresAt - 50) {
      try {
        await this.ctx.storage.setAlarm(record.expiresAt);
      } catch {
        // Ignore alarm rescheduling errors.
      }
      return;
    }
    await this.ctx.storage.delete(SECRET_RECORD_KEY);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/health' && request.method === 'GET') {
      return responseJson({ ok: true, service: SERVICE_NAME });
    }

    if (url.pathname === '/api/secrets' || url.pathname.startsWith('/api/secrets/')) {
      return handleSecretsApi(request, env, url);
    }

    return responseJson({ error: '接口不存在' }, 404);
  }
};
