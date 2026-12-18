import { MAX_MESSAGE_LENGTH, PROTOCOL_VERSION } from './config.js';
import { canonicalPublicJwk } from './crypto.js';

const ID_PATTERN = /^[A-Za-z0-9_-]{8,80}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const SAFETY_CODE_PATTERN = /^\d{4} \d{4}$/;

export class SignalValidationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SignalValidationError';
    this.code = code;
  }
}

function validateSdp(sdp) {
  if (
    typeof sdp !== 'string' ||
    sdp.length < 80 ||
    sdp.length > 100000 ||
    !sdp.startsWith('v=0') ||
    !sdp.includes('a=setup:')
  ) {
    throw new SignalValidationError('INVALID_SDP', '连接描述 SDP 格式无效');
  }

  if (!sdp.includes('a=ice-ufrag:') || !sdp.includes('a=fingerprint:sha-256 ')) {
    throw new SignalValidationError('INVALID_SDP', '连接描述缺少必要的 WebRTC 指纹');
  }
}

function validateCommonHeader(payload, expectedType) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new SignalValidationError('INVALID_PAYLOAD', '邀请数据不是有效对象');
  }

  if (payload.v !== PROTOCOL_VERSION) {
    throw new SignalValidationError('UNSUPPORTED_VERSION', '该链接由不兼容的版本生成');
  }

  if (payload.t !== expectedType) {
    throw new SignalValidationError('WRONG_SIGNAL_TYPE', '链接类型不匹配');
  }

  if (typeof payload.id !== 'string' || !ID_PATTERN.test(payload.id)) {
    throw new SignalValidationError('INVALID_ID', '邀请编号格式无效');
  }

  if (!Number.isSafeInteger(payload.exp) || payload.exp <= 0) {
    throw new SignalValidationError('INVALID_EXPIRY', '邀请有效期格式无效');
  }
}

export function createInvitePayload({ id, exp, sdp, pub }) {
  return {
    v: PROTOCOL_VERSION,
    t: 'invite',
    id,
    exp,
    sdp,
    pub: canonicalPublicJwk(pub)
  };
}

export function createAnswerPayload({ id, exp, sdp, pub }) {
  return {
    v: PROTOCOL_VERSION,
    t: 'answer',
    id,
    exp,
    sdp,
    pub: canonicalPublicJwk(pub)
  };
}

export function validateInvitePayload(payload, { now = Date.now() } = {}) {
  validateCommonHeader(payload, 'invite');
  validateSdp(payload.sdp);

  let pub;
  try {
    pub = canonicalPublicJwk(payload.pub);
  } catch {
    throw new SignalValidationError('INVALID_PUBLIC_KEY', '邀请中的加密公钥无效');
  }

  if (payload.exp <= now) {
    throw new SignalValidationError('EXPIRED', '邀请已过期，请让对方重新生成');
  }

  return {
    v: PROTOCOL_VERSION,
    t: 'invite',
    id: payload.id,
    exp: payload.exp,
    sdp: payload.sdp,
    pub
  };
}

export function validateAnswerPayload(
  payload,
  { inviteId, expiresAt, now = Date.now() } = {}
) {
  validateCommonHeader(payload, 'answer');
  validateSdp(payload.sdp);

  let pub;
  try {
    pub = canonicalPublicJwk(payload.pub);
  } catch {
    throw new SignalValidationError('INVALID_PUBLIC_KEY', '应答中的加密公钥无效');
  }

  if (inviteId && payload.id !== inviteId) {
    throw new SignalValidationError('INVITE_MISMATCH', '这条应答不属于当前邀请');
  }

  if (Number.isSafeInteger(expiresAt) && payload.exp !== expiresAt) {
    throw new SignalValidationError('INVITE_MISMATCH', '这条应答与当前邀请的有效期不匹配');
  }

  if (payload.exp <= now) {
    throw new SignalValidationError('EXPIRED', '这次对话已过期，请重新创建邀请');
  }

  return {
    v: PROTOCOL_VERSION,
    t: 'answer',
    id: payload.id,
    exp: payload.exp,
    sdp: payload.sdp,
    pub
  };
}

export function normalizeMessageText(value, maxLength = MAX_MESSAGE_LENGTH) {
  if (typeof value !== 'string') {
    throw new SignalValidationError('INVALID_MESSAGE', '消息必须是文本');
  }

  const normalized = value
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim();

  if (!normalized) {
    throw new SignalValidationError('EMPTY_MESSAGE', '消息不能为空');
  }

  if (normalized.length > maxLength) {
    throw new SignalValidationError('MESSAGE_TOO_LONG', `消息不能超过 ${maxLength} 个字符`);
  }

  return normalized;
}

export function createEncryptedEnvelope(encryptedData) {
  return {
    v: PROTOCOL_VERSION,
    t: 'e',
    iv: encryptedData.iv,
    data: encryptedData.data
  };
}

export function isEncryptedEnvelope(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      value.v === PROTOCOL_VERSION &&
      value.t === 'e' &&
      typeof value.iv === 'string' &&
      typeof value.data === 'string' &&
      BASE64URL_PATTERN.test(value.iv) &&
      BASE64URL_PATTERN.test(value.data) &&
      value.iv.length <= 64 &&
      value.data.length <= 350000
  );
}

export function validatePlainMessage(value, { now = Date.now() } = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new SignalValidationError('INVALID_MESSAGE', '消息格式无效');
  }

  if (value.kind === 'hello') {
    if (typeof value.safety !== 'string' || !SAFETY_CODE_PATTERN.test(value.safety)) {
      throw new SignalValidationError('INVALID_HELLO', '加密校验包格式无效');
    }
    return { kind: 'hello', safety: value.safety };
  }

  if (value.kind === 'bye') {
    return { kind: 'bye' };
  }

  if (value.kind === 'message') {
    const text = normalizeMessageText(value.text);
    const at =
      Number.isSafeInteger(value.at) &&
      value.at >= now - 24 * 60 * 60 * 1000 &&
      value.at <= now + 24 * 60 * 60 * 1000
        ? value.at
        : now;
    return { kind: 'message', text, at };
  }

  throw new SignalValidationError('INVALID_MESSAGE', '未知的消息类型');
}

