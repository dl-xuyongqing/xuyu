import { MAX_SIGNAL_CODE_LENGTH } from './config.js';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const SIGNAL_KIND_TO_TOKEN = Object.freeze({
  invite: 'i',
  answer: 'a'
});
const SIGNAL_TOKEN_TO_KIND = Object.freeze({
  i: 'invite',
  a: 'answer',
  invite: 'invite',
  answer: 'answer'
});

const COMPACT_MAX_CANDIDATES = 64;
const COMPACT_MAX_EXTRA_LINES = 24;
const COMPACT_MAX_EXTRA_CHARS = 4096;
const COMPACT_MAX_OPTION_CHARS = 1024;
const IGNORED_CANDIDATE_OPTIONS = new Set(['generation', 'network-id', 'network-cost']);

const PREFIX = Object.freeze({
  candidate: 'a=candidate:',
  bundle: 'a=group:BUNDLE ',
  iceUfrag: 'a=ice-ufrag:',
  icePwd: 'a=ice-pwd:',
  iceOptions: 'a=ice-options:',
  fingerprint: 'a=fingerprint:sha-256 ',
  setup: 'a=setup:',
  mid: 'a=mid:',
  sctpPort: 'a=sctp-port:',
  maxMessageSize: 'a=max-message-size:'
});
const MEDIA_APPLICATION_PATTERN = /^m=application\s+\d+\s+UDP\/DTLS\/SCTP\s+webrtc-datachannel$/i;

export function bytesToBase64Url(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('bytes must be a Uint8Array');
  }

  let binary = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }

  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function base64UrlToBytes(value) {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL_PATTERN.test(value)) {
    throw new Error('Invalid base64url value');
  }

  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(normalized + padding);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

async function pipeBytes(bytes, transform) {
  const readable = new Blob([bytes]).stream().pipeThrough(transform);
  return new Uint8Array(await new Response(readable).arrayBuffer());
}

async function compress(bytes) {
  if (typeof CompressionStream !== 'function') {
    return null;
  }

  try {
    return await pipeBytes(bytes, new CompressionStream('deflate'));
  } catch {
    return null;
  }
}

async function decompress(bytes) {
  if (typeof DecompressionStream !== 'function') {
    throw new Error('This browser cannot decode compressed invitations');
  }

  try {
    return await pipeBytes(bytes, new DecompressionStream('deflate'));
  } catch {
    throw new Error('Invitation payload is corrupted');
  }
}

function isSafeTokenString(value, maxLength = 256) {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maxLength &&
    !/[\s\u0000-\u001F\u007F]/.test(value)
  );
}

function parseDecimalInteger(value, min, max) {
  if (typeof value !== 'string' || !/^\d+$/.test(value)) {
    return null;
  }

  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= min && parsed <= max ? parsed : null;
}

function parseBase36Integer(value, min, max) {
  if (typeof value !== 'string' || !/^[0-9a-z]+$/i.test(value)) {
    return null;
  }

  const parsed = Number.parseInt(value, 36);
  return Number.isSafeInteger(parsed) && parsed >= min && parsed <= max ? parsed : null;
}

function parseCandidateLine(line) {
  if (!line.startsWith(PREFIX.candidate)) {
    return null;
  }

  const fields = line.slice(PREFIX.candidate.length).trim().split(/\s+/);
  if (fields.length < 8 || fields[6].toLowerCase() !== 'typ') {
    return null;
  }

  const [, componentText, transport, priorityText, address, portText, , type, ...rest] = fields;
  const component = parseDecimalInteger(componentText, 1, 256);
  const priority = parseDecimalInteger(priorityText, 1, 0xffffffff);
  const port = parseDecimalInteger(portText, 1, 65535);

  if (
    component === null ||
    priority === null ||
    port === null ||
    !/^(udp|tcp)$/i.test(transport) ||
    !isSafeTokenString(address, 255) ||
    !/^[a-z0-9_-]{1,32}$/i.test(type) ||
    rest.length % 2 !== 0
  ) {
    return null;
  }

  const options = [];
  for (let index = 0; index < rest.length; index += 2) {
    const key = rest[index].toLowerCase();
    const value = rest[index + 1];
    if (
      !/^[a-z0-9-]{1,64}$/i.test(key) ||
      !isSafeTokenString(value, 255)
    ) {
      return null;
    }

    if (!IGNORED_CANDIDATE_OPTIONS.has(key)) {
      options.push(`${key} ${value}`);
    }
  }

  return [
    transport.toLowerCase(),
    component,
    priority.toString(36),
    address,
    port,
    type.toLowerCase(),
    options.join(' ')
  ];
}

function parseCompactSdp(sdp) {
  if (typeof sdp !== 'string' || !sdp.trim()) {
    return null;
  }

  const candidates = [];
  const extra = [];
  let extraChars = 0;
  let seenVersion = false;
  let mediaSections = 0;
  let bundleMid = null;
  let fingerprint = null;
  let iceUfrag = null;
  let icePwd = null;
  let setup = null;
  let mid = null;
  let sctpPort = null;
  let maxMessageSize = 0;

  for (const line of sdp.split(/\r?\n/)) {
    if (!line) {
      continue;
    }

    if (line.startsWith(PREFIX.candidate)) {
      const candidate = parseCandidateLine(line);
      if (!candidate) {
        return null;
      }
      candidates.push(candidate);
      if (candidates.length > COMPACT_MAX_CANDIDATES) {
        return null;
      }
      continue;
    }

    if (line === 'v=0') {
      seenVersion = true;
      continue;
    }
    if (line.startsWith('o=- ')) {
      continue;
    }
    if (line === 's=-' || line === 't=0 0' || line === 'a=extmap-allow-mixed') {
      continue;
    }
    if (line.startsWith('a=msid-semantic:')) {
      continue;
    }
    if (line.startsWith(PREFIX.bundle)) {
      const mids = line.slice(PREFIX.bundle.length).trim().split(/\s+/);
      if (mids.length !== 1 || !isSafeTokenString(mids[0], 256)) {
        return null;
      }
      bundleMid = mids[0];
      continue;
    }
    if (line.startsWith('m=application ')) {
      mediaSections += 1;
      if (mediaSections !== 1 || !MEDIA_APPLICATION_PATTERN.test(line)) {
        return null;
      }
      continue;
    }
    if (line.startsWith('c=IN ')) {
      continue;
    }
    if (line.startsWith(PREFIX.iceUfrag)) {
      const value = line.slice(PREFIX.iceUfrag.length);
      if (iceUfrag !== null || !isSafeTokenString(value, 256)) {
        return null;
      }
      iceUfrag = value;
      continue;
    }
    if (line.startsWith(PREFIX.icePwd)) {
      const value = line.slice(PREFIX.icePwd.length);
      if (icePwd !== null || !isSafeTokenString(value, 256)) {
        return null;
      }
      icePwd = value;
      continue;
    }
    if (line.startsWith(PREFIX.iceOptions) || line === 'a=end-of-candidates') {
      continue;
    }
    if (line.startsWith(PREFIX.fingerprint)) {
      const value = line.slice(PREFIX.fingerprint.length).trim().replaceAll(':', '');
      if (fingerprint !== null || !/^[0-9a-f]{64}$/i.test(value)) {
        return null;
      }
      fingerprint = value.toUpperCase();
      continue;
    }
    if (line.startsWith(PREFIX.setup)) {
      const value = line.slice(PREFIX.setup.length).toLowerCase();
      if (setup !== null || !['actpass', 'active', 'passive'].includes(value)) {
        return null;
      }
      setup = value;
      continue;
    }
    if (line.startsWith(PREFIX.mid)) {
      const value = line.slice(PREFIX.mid.length);
      if (mid !== null || !isSafeTokenString(value, 256)) {
        return null;
      }
      mid = value;
      continue;
    }
    if (line.startsWith(PREFIX.sctpPort)) {
      const value = parseDecimalInteger(line.slice(PREFIX.sctpPort.length), 1, 65535);
      if (sctpPort !== null || value === null) {
        return null;
      }
      sctpPort = value;
      continue;
    }
    if (line.startsWith(PREFIX.maxMessageSize)) {
      const value = parseDecimalInteger(line.slice(PREFIX.maxMessageSize.length), 1, 0xffffffff);
      if (value === null) {
        return null;
      }
      maxMessageSize = value;
      continue;
    }

    if (
      line.length > 512 ||
      /[\r\n\u0000-\u001F\u007F]/.test(line) ||
      extra.length >= COMPACT_MAX_EXTRA_LINES
    ) {
      return null;
    }
    extra.push(line);
    extraChars += line.length;
    if (extraChars > COMPACT_MAX_EXTRA_CHARS) {
      return null;
    }
  }

  if (
    !seenVersion ||
    mediaSections !== 1 ||
    !fingerprint ||
    !iceUfrag ||
    !icePwd ||
    !setup ||
    !mid ||
    sctpPort === null ||
    (bundleMid !== null && bundleMid !== mid)
  ) {
    return null;
  }

  return {
    candidates,
    extra,
    fingerprint,
    iceUfrag,
    icePwd,
    setup,
    mid,
    sctpPort,
    maxMessageSize
  };
}

function createCompactTuple(payload) {
  if (
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    payload.v !== 1
  ) {
    return null;
  }

  const kindToken = SIGNAL_KIND_TO_TOKEN[payload.t];
  const publicKey = payload.pub;
  if (
    !kindToken ||
    typeof payload.id !== 'string' ||
    payload.id.length === 0 ||
    payload.id.length > 80 ||
    !Number.isSafeInteger(payload.exp) ||
    payload.exp <= 0 ||
    !publicKey ||
    typeof publicKey !== 'object' ||
    publicKey.kty !== 'EC' ||
    publicKey.crv !== 'P-256' ||
    typeof publicKey.x !== 'string' ||
    typeof publicKey.y !== 'string' ||
    publicKey.x.length < 40 ||
    publicKey.x.length > 64 ||
    publicKey.y.length < 40 ||
    publicKey.y.length > 64 ||
    !BASE64URL_PATTERN.test(publicKey.x) ||
    !BASE64URL_PATTERN.test(publicKey.y)
  ) {
    return null;
  }

  const sdpInfo = parseCompactSdp(payload.sdp);
  if (!sdpInfo) {
    return null;
  }

  return [
    1,
    kindToken,
    payload.id,
    payload.exp.toString(36),
    `${publicKey.x}.${publicKey.y}`,
    sdpInfo.fingerprint,
    sdpInfo.iceUfrag,
    sdpInfo.icePwd,
    sdpInfo.setup,
    sdpInfo.mid,
    sdpInfo.sctpPort,
    sdpInfo.maxMessageSize,
    sdpInfo.candidates,
    sdpInfo.extra
  ];
}

function expandCompactTuple(tuple) {
  const invalid = () => {
    throw new Error('Compact signal payload is invalid');
  };

  if (!Array.isArray(tuple) || tuple.length !== 14 || tuple[0] !== 1) {
    invalid();
  }

  const kind = SIGNAL_TOKEN_TO_KIND[tuple[1]];
  if (kind !== 'invite' && kind !== 'answer') {
    invalid();
  }

  const [
    ,
    ,
    id,
    expText,
    publicKeyText,
    fingerprint,
    iceUfrag,
    icePwd,
    setup,
    mid,
    sctpPort,
    maxMessageSize,
    candidates,
    extra
  ] = tuple;

  if (typeof id !== 'string' || id.length === 0 || id.length > 80) {
    invalid();
  }

  const exp = parseBase36Integer(expText, 1, Number.MAX_SAFE_INTEGER);
  if (exp === null || exp.toString(36) !== expText.toLowerCase()) {
    invalid();
  }

  if (typeof publicKeyText !== 'string') {
    invalid();
  }
  const separatorIndex = publicKeyText.indexOf('.');
  if (separatorIndex <= 0 || separatorIndex !== publicKeyText.lastIndexOf('.')) {
    invalid();
  }
  const x = publicKeyText.slice(0, separatorIndex);
  const y = publicKeyText.slice(separatorIndex + 1);
  if (
    x.length < 40 ||
    x.length > 64 ||
    y.length < 40 ||
    y.length > 64 ||
    !BASE64URL_PATTERN.test(x) ||
    !BASE64URL_PATTERN.test(y)
  ) {
    invalid();
  }

  if (
    typeof fingerprint !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(fingerprint) ||
    !isSafeTokenString(iceUfrag, 256) ||
    !isSafeTokenString(icePwd, 256) ||
    !isSafeTokenString(mid, 256) ||
    typeof setup !== 'string' ||
    !['actpass', 'active', 'passive'].includes(setup) ||
    !Number.isSafeInteger(sctpPort) ||
    sctpPort < 1 ||
    sctpPort > 65535 ||
    !Number.isSafeInteger(maxMessageSize) ||
    maxMessageSize < 0 ||
    maxMessageSize > 0xffffffff ||
    !Array.isArray(candidates) ||
    candidates.length > COMPACT_MAX_CANDIDATES ||
    !Array.isArray(extra) ||
    extra.length > COMPACT_MAX_EXTRA_LINES
  ) {
    invalid();
  }

  let extraChars = 0;
  for (const line of extra) {
    if (
      typeof line !== 'string' ||
      !line ||
      line.length > 512 ||
      /[\r\n\u0000-\u001F\u007F]/.test(line)
    ) {
      invalid();
    }
    extraChars += line.length;
    if (extraChars > COMPACT_MAX_EXTRA_CHARS) {
      invalid();
    }
  }

  const candidateLines = [];
  for (const candidate of candidates) {
    if (!Array.isArray(candidate) || candidate.length !== 7) {
      invalid();
    }

    const [transport, component, priorityText, address, port, type, options] = candidate;
    const priority = parseBase36Integer(priorityText, 1, 0xffffffff);
    if (
      typeof transport !== 'string' ||
      !/^(udp|tcp)$/i.test(transport) ||
      !Number.isSafeInteger(component) ||
      component < 1 ||
      component > 256 ||
      priority === null ||
      priority.toString(36) !== priorityText.toLowerCase() ||
      !isSafeTokenString(address, 255) ||
      !Number.isSafeInteger(port) ||
      port < 1 ||
      port > 65535 ||
      typeof type !== 'string' ||
      !/^[a-z0-9_-]{1,32}$/i.test(type) ||
      typeof options !== 'string' ||
      options.length > COMPACT_MAX_OPTION_CHARS ||
      /[\r\n\u0000-\u001F\u007F]/.test(options)
    ) {
      invalid();
    }

    candidateLines.push(
      `${PREFIX.candidate}${candidateLines.length + 1} ${component} ${transport.toLowerCase()} ${priority} ${address} ${port} typ ${type.toLowerCase()}${options ? ` ${options}` : ''}`
    );
  }

  const colonFingerprint = fingerprint.toUpperCase().match(/.{2}/g).join(':');
  const lines = [
    'v=0',
    'o=- 1 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    `a=group:BUNDLE ${mid}`,
    'a=extmap-allow-mixed',
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    ...candidateLines,
    `${PREFIX.iceUfrag}${iceUfrag}`,
    `${PREFIX.icePwd}${icePwd}`,
    'a=ice-options:trickle',
    `${PREFIX.fingerprint}${colonFingerprint}`,
    `${PREFIX.setup}${setup}`,
    `${PREFIX.mid}${mid}`,
    `${PREFIX.sctpPort}${sctpPort}`,
    ...(maxMessageSize > 0 ? [`${PREFIX.maxMessageSize}${maxMessageSize}`] : []),
    ...extra
  ];

  return {
    v: 1,
    t: kind,
    id,
    exp,
    sdp: `${lines.join('\r\n')}\r\n`,
    pub: {
      kty: 'EC',
      crv: 'P-256',
      x,
      y
    }
  };
}

export async function encodeSignal(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new TypeError('Signal payload must be an object');
  }

  const rawBytes = textEncoder.encode(JSON.stringify(payload));
  const encodedCandidates = [`j${bytesToBase64Url(rawBytes)}`];
  const compressedBytes = await compress(rawBytes);
  if (compressedBytes) {
    encodedCandidates.push(`z${bytesToBase64Url(compressedBytes)}`);
  }

  const compactTuple = createCompactTuple(payload);
  if (compactTuple) {
    const compactBytes = textEncoder.encode(JSON.stringify(compactTuple));
    encodedCandidates.push(`u${bytesToBase64Url(compactBytes)}`);

    const compactCompressedBytes = await compress(compactBytes);
    if (compactCompressedBytes) {
      encodedCandidates.push(`c${bytesToBase64Url(compactCompressedBytes)}`);
    }
  }

  return encodedCandidates.reduce((shortest, candidate) =>
    candidate.length < shortest.length ? candidate : shortest
  );
}

export async function decodeSignal(code) {
  if (typeof code !== 'string') {
    throw new Error('Signal code must be a string');
  }

  const trimmed = code.trim();
  if (!trimmed || trimmed.length > MAX_SIGNAL_CODE_LENGTH) {
    throw new Error('Signal code is empty or too large');
  }

  const prefix = trimmed[0];
  const body = trimmed.slice(1);
  if (!['j', 'z', 'u', 'c'].includes(prefix) || !body) {
    throw new Error('Unsupported signal code');
  }

  let payloadBytes = base64UrlToBytes(body);
  if (prefix === 'z' || prefix === 'c') {
    payloadBytes = await decompress(payloadBytes);
  }

  let parsed;
  try {
    parsed = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    throw new Error('Signal payload is not valid JSON');
  }

  if (prefix === 'u' || prefix === 'c') {
    return expandCompactTuple(parsed);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Signal payload must be an object');
  }

  return parsed;
}

export function buildShareUrl(baseUrl, kind, code) {
  const token = SIGNAL_KIND_TO_TOKEN[kind];
  if (!token) {
    throw new TypeError('Unsupported signal kind');
  }

  if (typeof code !== 'string' || !BASE64URL_PATTERN.test(code)) {
    throw new TypeError('Signal code must be base64url text');
  }

  const url = new URL(baseUrl);
  url.hash = `${token}=${code}`;
  return url.href;
}

export function parseHashSignal(hash) {
  if (typeof hash !== 'string') {
    return null;
  }

  const value = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!value) {
    return null;
  }

  const separatorIndex = value.indexOf('=');
  if (separatorIndex <= 0) {
    return null;
  }

  const kind = SIGNAL_TOKEN_TO_KIND[value.slice(0, separatorIndex)];
  const code = value.slice(separatorIndex + 1);
  if (!kind || !code || code.length > MAX_SIGNAL_CODE_LENGTH) {
    return null;
  }

  return { kind, code };
}

/**
 * Accepts a full URL, a hash, a raw signal code, or a chat message containing
 * one of the above. This makes copying links through chat apps less error-prone.
 */
export function extractSignalCode(input) {
  if (typeof input !== 'string') {
    return null;
  }

  const value = input.trim();
  if (!value) {
    return null;
  }

  const embedded = value.match(/#(invite|answer|i|a)=([A-Za-z0-9_-]+)/);
  if (embedded) {
    const kind = SIGNAL_TOKEN_TO_KIND[embedded[1]];
    return kind && embedded[2].length <= MAX_SIGNAL_CODE_LENGTH
      ? { kind, code: embedded[2] }
      : null;
  }

  if (/^https?:\/\//i.test(value)) {
    try {
      const parsedUrl = new URL(value);
      const parsedHash = parseHashSignal(parsedUrl.hash);
      if (parsedHash) {
        return parsedHash;
      }
    } catch {
      return null;
    }
  }

  if (BASE64URL_PATTERN.test(value) && value.length <= MAX_SIGNAL_CODE_LENGTH) {
    return { kind: null, code: value };
  }

  return null;
}

export function stripUrlHash(baseUrl) {
  const url = new URL(baseUrl);
  url.hash = '';
  return url.href;
}
