import { base64UrlToBytes, bytesToBase64Url } from './encoding.js';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const SECRET_ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const SECRET_KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SECRET_IV_PATTERN = /^[A-Za-z0-9_-]{16}$/;
const SECRET_DATA_PATTERN = /^[A-Za-z0-9_-]{22,6000}$/;
const SECRET_FRAGMENT_PATTERN = /^s=1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;

export const SECRET_PLAINTEXT_MAX_BYTES = 4096;
export const SECRET_FRAGMENT_PREFIX = '#s=1.';

export const SECRET_TTL_OPTIONS = Object.freeze([
  Object.freeze({ seconds: 300, label: '5 分钟' }),
  Object.freeze({ seconds: 3600, label: '1 小时' }),
  Object.freeze({ seconds: 86400, label: '24 小时' }),
  Object.freeze({ seconds: 259200, label: '3 天' })
]);
export const DEFAULT_SECRET_TTL_SECONDS = 3600;

export class SecretApiError extends Error {
  constructor(message, { status = 0, code = '' } = {}) {
    super(message);
    this.name = 'SecretApiError';
    this.status = status;
    this.code = code;
  }
}

function requireSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('当前浏览器不支持 Web Crypto，无法加解密密钥');
  }
  return subtle;
}

function secureRandomBytes(length) {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error('当前环境缺少安全随机数生成器');
  }
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function isValidSecretId(value) {
  return typeof value === 'string' && SECRET_ID_PATTERN.test(value);
}

export function isValidSecretKey(value) {
  return typeof value === 'string' && SECRET_KEY_PATTERN.test(value);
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

export function isSupportedSecretTtl(value) {
  return SECRET_TTL_OPTIONS.some((option) => option.seconds === value);
}

export function generateSecretId() {
  return bytesToBase64Url(secureRandomBytes(16));
}

export function generateSecretKey() {
  return bytesToBase64Url(secureRandomBytes(32));
}

export function secretAdditionalData(id) {
  if (!isValidSecretId(id)) {
    throw new Error('密钥编号格式无效');
  }
  // 保持协议标签稳定，改名之后旧的一次性密钥链接仍然可以解密。
  return `p2p-ephemeral-chat:secret:v1:${id}`;
}

async function importAesKey(rawKey, usages) {
  if (!isValidSecretKey(rawKey)) {
    throw new Error('密钥格式无效');
  }
  const keyBytes = base64UrlToBytes(rawKey);
  if (keyBytes.length !== 32) {
    throw new Error('密钥长度无效');
  }
  return requireSubtle().importKey('raw', keyBytes, { name: 'AES-GCM' }, false, usages);
}

/**
 * Encrypts the plaintext with a fresh random 256-bit key. The secret id is
 * authenticated as additional data, so ciphertext from another one-time link
 * cannot be substituted without detection.
 */
export async function encryptSecret(plaintext, rawKey, id) {
  if (typeof plaintext !== 'string') {
    throw new Error('密钥内容必须是文本');
  }
  const plainBytes = textEncoder.encode(plaintext);
  if (plainBytes.length === 0) {
    throw new Error('密钥内容不能为空');
  }
  if (plainBytes.length > SECRET_PLAINTEXT_MAX_BYTES) {
    throw new Error(`密钥内容不能超过 ${SECRET_PLAINTEXT_MAX_BYTES} 字节`);
  }
  if (!isValidSecretId(id)) {
    throw new Error('密钥编号格式无效');
  }

  const key = await importAesKey(rawKey, ['encrypt']);
  const iv = secureRandomBytes(12);
  const ciphertext = await requireSubtle().encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: textEncoder.encode(secretAdditionalData(id)),
      tagLength: 128
    },
    key,
    plainBytes
  );

  return {
    iv: bytesToBase64Url(iv),
    data: bytesToBase64Url(new Uint8Array(ciphertext))
  };
}

export async function decryptSecret(envelope, rawKey, id) {
  if (!isValidSecretEnvelope(envelope)) {
    throw new Error('加密密钥内容格式无效');
  }
  if (!isValidSecretId(id)) {
    throw new Error('密钥编号格式无效');
  }

  const key = await importAesKey(rawKey, ['decrypt']);
  const iv = base64UrlToBytes(envelope.iv);
  const data = base64UrlToBytes(envelope.data);
  if (iv.length !== 12 || data.length < 16) {
    throw new Error('加密密钥内容长度无效');
  }

  let plainBytes;
  try {
    plainBytes = new Uint8Array(
      await requireSubtle().decrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData: textEncoder.encode(secretAdditionalData(id)),
          tagLength: 128
        },
        key,
        data
      )
    );
  } catch {
    throw new Error('解密失败：链接中的密钥不完整，或密文已被篡改');
  }

  try {
    return textDecoder.decode(plainBytes);
  } catch {
    throw new Error('解密后的内容不是有效文本');
  }
}

export function buildSecretFragment(id, rawKey) {
  if (!isValidSecretId(id) || !isValidSecretKey(rawKey)) {
    throw new Error('密钥链接参数无效');
  }
  return `s=1.${id}.${rawKey}`;
}

/**
 * Returns { status: 'none' } when there is no fragment, { status: 'invalid' }
 * for a malformed fragment, and { status: 'ok', id, key } for a valid link.
 */
export function parseSecretFragment(value) {
  if (typeof value !== 'string' || value === '' || value === '#') {
    return { status: 'none' };
  }
  const raw = value.startsWith('#') ? value.slice(1) : value;
  if (!raw.startsWith('s=')) {
    // Unrelated anchors (for example the page's own skip link) are not
    // one-time secret links and must not turn the page into an error view.
    return { status: 'none' };
  }
  const match = SECRET_FRAGMENT_PATTERN.exec(raw);
  if (!match) {
    return { status: 'invalid' };
  }
  return { status: 'ok', id: match[1], key: match[2] };
}

async function parseJsonResponse(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function requestJson(url, init, fetchImpl) {
  let response;
  try {
    response = await fetchImpl(url, init);
  } catch {
    throw new SecretApiError('无法连接一次性密钥服务，请检查网络后重试', {
      status: 0,
      code: 'NETWORK_ERROR'
    });
  }
  const body = await parseJsonResponse(response);
  return { response, body };
}

export async function publishSecret(apiBase, payload, fetchImpl = globalThis.fetch) {
  const { response, body } = await requestJson(
    apiBase,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer'
    },
    fetchImpl
  );

  if (!response.ok) {
    throw new SecretApiError(
      (body && typeof body.error === 'string' && body.error) ||
        `分享服务返回错误（HTTP ${response.status}）`,
      {
        status: response.status,
        code: (body && typeof body.code === 'string' && body.code) || 'PUBLISH_FAILED'
      }
    );
  }
  if (!body || typeof body.expiresAt !== 'number' || !Number.isFinite(body.expiresAt)) {
    throw new SecretApiError('分享服务返回了无效数据', {
      status: response.status,
      code: 'INVALID_RESPONSE'
    });
  }
  return { expiresAt: body.expiresAt };
}

export async function consumeSecret(apiBase, id, fetchImpl = globalThis.fetch) {
  if (!isValidSecretId(id)) {
    throw new SecretApiError('链接无效、已被查看或已过期', {
      status: 404,
      code: 'SECRET_UNAVAILABLE'
    });
  }
  const { response, body } = await requestJson(
    `${apiBase}/${encodeURIComponent(id)}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer'
    },
    fetchImpl
  );

  if (!response.ok) {
    throw new SecretApiError(
      (body && typeof body.error === 'string' && body.error) ||
        `服务暂时不可用（HTTP ${response.status}）`,
      {
        status: response.status,
        code: (body && typeof body.code === 'string' && body.code) || 'READ_FAILED'
      }
    );
  }
  if (!body || !isValidSecretEnvelope(body)) {
    throw new SecretApiError('服务返回的密文格式无效', {
      status: response.status,
      code: 'INVALID_RESPONSE'
    });
  }
  return { iv: body.iv, data: body.data };
}

export async function revokeSecret(apiBase, id, fetchImpl = globalThis.fetch) {
  if (!isValidSecretId(id)) {
    throw new SecretApiError('链接编号无效', { status: 400, code: 'INVALID_SECRET_ID' });
  }
  const { response, body } = await requestJson(
    `${apiBase}/${encodeURIComponent(id)}`,
    {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer'
    },
    fetchImpl
  );
  if (!response.ok) {
    throw new SecretApiError(
      (body && typeof body.error === 'string' && body.error) ||
        `作废失败（HTTP ${response.status}）`,
      {
        status: response.status,
        code: (body && typeof body.code === 'string' && body.code) || 'REVOKE_FAILED'
      }
    );
  }
  return { ok: true };
}
