import assert from 'node:assert/strict';
import test from 'node:test';
import { ICE_GATHERING_TIMEOUT_MS, ICE_SERVERS } from '../site/src/config.js';
import {
  SignalValidationError,
  createAnswerPayload,
  createEncryptedEnvelope,
  createInvitePayload,
  isEncryptedEnvelope,
  normalizeMessageText,
  validateAnswerPayload,
  validateInvitePayload,
  validatePlainMessage
} from '../site/src/protocol.js';

test('default ICE configuration includes STUN for cross-network connectivity', () => {
  const urls = ICE_SERVERS.flatMap((server) =>
    Array.isArray(server.urls) ? server.urls : [server.urls]
  );
  assert.ok(urls.some((url) => url.startsWith('stun:')));
  assert.ok(!urls.some((url) => /^turns?:/i.test(url)));
  assert.ok(ICE_GATHERING_TIMEOUT_MS >= 5000);
});
const PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'A'.repeat(43),
  y: 'B'.repeat(43)
};

const OFFER_SDP = [
  'v=0',
  'o=- 123456 2 IN IP4 127.0.0.1',
  's=-',
  't=0 0',
  'a=group:BUNDLE 0',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
  'c=IN IP4 0.0.0.0',
  'a=ice-ufrag:abcdefgh',
  'a=ice-pwd:abcdefghijklmnopqrstuvwxyz',
  'a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
  'a=setup:actpass',
  'a=mid:0',
  'a=sctp-port:5000',
  ''
].join('\r\n');

test('invite payload validates and rejects expiry, wrong type and bad SDP', () => {
  const now = 1_800_000_000_000;
  const payload = createInvitePayload({
    id: 'invite1234567890',
    exp: now + 60_000,
    sdp: OFFER_SDP,
    pub: PUBLIC_KEY
  });

  const validated = validateInvitePayload(payload, { now });
  assert.equal(validated.id, payload.id);
  assert.equal(validated.exp, payload.exp);
  assert.throws(
    () => validateInvitePayload(payload, { now: now + 60_001 }),
    (error) => error instanceof SignalValidationError && error.code === 'EXPIRED'
  );
  assert.throws(
    () => validateInvitePayload({ ...payload, t: 'answer' }, { now }),
    (error) => error.code === 'WRONG_SIGNAL_TYPE'
  );
  assert.throws(
    () => validateInvitePayload({ ...payload, sdp: 'v=0\r\nbroken' }, { now }),
    (error) => error.code === 'INVALID_SDP'
  );
});

test('answer must match the active invite id and expiry', () => {
  const now = 1_800_000_000_000;
  const exp = now + 60_000;
  const answer = createAnswerPayload({
    id: 'invite1234567890',
    exp,
    sdp: OFFER_SDP.replace('a=setup:actpass', 'a=setup:active'),
    pub: PUBLIC_KEY
  });

  assert.equal(validateAnswerPayload(answer, { inviteId: 'invite1234567890', expiresAt: exp, now }).id, answer.id);
  assert.throws(
    () => validateAnswerPayload(answer, { inviteId: 'otherInvite1234', expiresAt: exp, now }),
    (error) => error.code === 'INVITE_MISMATCH'
  );
  assert.throws(
    () => validateAnswerPayload(answer, { inviteId: 'invite1234567890', expiresAt: exp + 1000, now }),
    (error) => error.code === 'INVITE_MISMATCH'
  );
});

test('message normalization trims, preserves newlines, strips controls and enforces length', () => {
  assert.equal(normalizeMessageText('  hello\r\nworld\u0000  '), 'hello\nworld');
  assert.throws(() => normalizeMessageText('   '), (error) => error.code === 'EMPTY_MESSAGE');
  assert.throws(() => normalizeMessageText('a'.repeat(2001)), (error) => error.code === 'MESSAGE_TOO_LONG');
});

test('encrypted envelope validation and plain message validation are strict', () => {
  const envelope = createEncryptedEnvelope({ iv: 'a'.repeat(16), data: 'b'.repeat(44) });
  assert.equal(isEncryptedEnvelope(envelope), true);
  assert.equal(isEncryptedEnvelope({ ...envelope, t: 'plain' }), false);
  assert.equal(isEncryptedEnvelope({ ...envelope, iv: 'not+base64' }), false);

  const now = 1_800_000_000_000;
  assert.deepEqual(validatePlainMessage({ kind: 'hello', safety: '1234 5678' }, { now }), {
    kind: 'hello',
    safety: '1234 5678'
  });
  assert.deepEqual(validatePlainMessage({ kind: 'bye' }, { now }), { kind: 'bye' });
  assert.deepEqual(validatePlainMessage({ kind: 'message', text: ' hi ', at: now }, { now }), {
    kind: 'message',
    text: 'hi',
    at: now
  });
  assert.throws(() => validatePlainMessage({ kind: 'unknown' }, { now }));
});

