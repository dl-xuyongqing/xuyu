import { CRYPTO_CONTEXT } from './config.js';
import { base64UrlToBytes, bytesToBase64Url } from './encoding.js';

const subtle = globalThis.crypto?.subtle;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function requireSubtle() {
  if (!subtle) {
    throw new Error('当前浏览器不支持 Web Crypto，无法建立加密连接');
  }
  return subtle;
}

export function randomToken(byteLength = 16) {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error('当前环境缺少安全随机数生成器');
  }

  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function canonicalPublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new Error('公钥格式无效');
  }

  const { kty, crv, x, y } = jwk;
  if (kty !== 'EC' || crv !== 'P-256' || typeof x !== 'string' || typeof y !== 'string') {
    throw new Error('仅支持 P-256 椭圆曲线公钥');
  }

  if (
    x.length < 40 ||
    x.length > 64 ||
    y.length < 40 ||
    y.length > 64 ||
    !BASE64URL_PATTERN.test(x) ||
    !BASE64URL_PATTERN.test(y)
  ) {
    throw new Error('公钥坐标格式无效');
  }

  return { kty, crv, x, y };
}

export async function createEcdhKeyPair() {
  const api = requireSubtle();
  const keyPair = await api.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const publicJwk = canonicalPublicJwk(await api.exportKey('jwk', keyPair.publicKey));
  return { privateKey: keyPair.privateKey, publicJwk };
}

export async function importEcdhPublicKey(jwk) {
  const api = requireSubtle();
  return api.importKey(
    'jwk',
    canonicalPublicJwk(jwk),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
}

export async function deriveSessionKey(privateKey, peerPublicJwk, inviteId) {
  const api = requireSubtle();
  if (!privateKey || typeof inviteId !== 'string' || !inviteId) {
    throw new Error('缺少会话密钥参数');
  }

  const peerPublicKey = await importEcdhPublicKey(peerPublicJwk);
  const sharedBits = new Uint8Array(
    await api.deriveBits({ name: 'ECDH', public: peerPublicKey }, privateKey, 256)
  );

  const hkdfKey = await api.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const salt = textEncoder.encode(`${CRYPTO_CONTEXT}:${inviteId}`);
  const info = textEncoder.encode('aes-256-gcm');

  return api.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function deriveSafetyCode(publicJwkA, publicJwkB, inviteId) {
  const api = requireSubtle();
  const first = canonicalPublicJwk(publicJwkA);
  const second = canonicalPublicJwk(publicJwkB);
  const labels = [
    `${first.x}.${first.y}`,
    `${second.x}.${second.y}`
  ].sort();
  const digest = new Uint8Array(
    await api.digest(
      'SHA-256',
      textEncoder.encode(`${CRYPTO_CONTEXT}:${inviteId}:${labels[0]}:${labels[1]}`)
    )
  );
  const numeric = new DataView(digest.buffer, digest.byteOffset, 4).getUint32(0) % 100000000;
  const code = String(numeric).padStart(8, '0');
  return `${code.slice(0, 4)} ${code.slice(4)}`;
}

export function messageAdditionalData(inviteId) {
  return `${CRYPTO_CONTEXT}:${inviteId}:message`;
}

export async function encryptJson(key, value, additionalData) {
  const api = requireSubtle();
  if (!key) {
    throw new Error('会话密钥尚未建立');
  }

  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(value));
  const ciphertext = await api.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: textEncoder.encode(additionalData),
      tagLength: 128
    },
    key,
    plaintext
  );

  return {
    iv: bytesToBase64Url(iv),
    data: bytesToBase64Url(new Uint8Array(ciphertext))
  };
}

export async function decryptJson(key, envelope, additionalData) {
  const api = requireSubtle();
  if (!key || !envelope || typeof envelope !== 'object') {
    throw new Error('加密消息格式无效');
  }

  const iv = base64UrlToBytes(envelope.iv);
  const data = base64UrlToBytes(envelope.data);
  if (iv.length !== 12 || data.length < 16 || data.length > 256000) {
    throw new Error('加密消息长度无效');
  }

  const plaintext = await api.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: textEncoder.encode(additionalData),
      tagLength: 128
    },
    key,
    data
  );

  let value;
  try {
    value = JSON.parse(textDecoder.decode(plaintext));
  } catch {
    throw new Error('解密后的消息不是有效 JSON');
  }

  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('解密后的消息格式无效');
  }

  return value;
}

