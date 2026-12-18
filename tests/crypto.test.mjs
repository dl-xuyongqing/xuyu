import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createEcdhKeyPair,
  decryptJson,
  deriveSafetyCode,
  deriveSessionKey,
  encryptJson,
  messageAdditionalData
} from '../site/src/crypto.js';

test('two peers derive the same AES-GCM key and matching safety code', async () => {
  const inviteId = 'invite-12345678';
  const initiator = await createEcdhKeyPair();
  const receiver = await createEcdhKeyPair();

  const initiatorKey = await deriveSessionKey(initiator.privateKey, receiver.publicJwk, inviteId);
  const receiverKey = await deriveSessionKey(receiver.privateKey, initiator.publicJwk, inviteId);

  const aad = messageAdditionalData(inviteId);
  const encrypted = await encryptJson(initiatorKey, { kind: 'message', text: '你好，没眼缘' }, aad);
  const decrypted = await decryptJson(receiverKey, encrypted, aad);
  assert.deepEqual(decrypted, { kind: 'message', text: '你好，没眼缘' });

  const codeA = await deriveSafetyCode(initiator.publicJwk, receiver.publicJwk, inviteId);
  const codeB = await deriveSafetyCode(receiver.publicJwk, initiator.publicJwk, inviteId);
  assert.equal(codeA, codeB);
  assert.match(codeA, /^\d{4} \d{4}$/);
});

test('ciphertext is bound to additional authenticated data and cannot be tampered with', async () => {
  const inviteId = 'invite-aad-1234';
  const a = await createEcdhKeyPair();
  const b = await createEcdhKeyPair();
  const key = await deriveSessionKey(a.privateKey, b.publicJwk, inviteId);
  const aad = messageAdditionalData(inviteId);
  const encrypted = await encryptJson(key, { text: 'secret' }, aad);

  await assert.rejects(() => decryptJson(key, encrypted, `${aad}:other`));

  const tampered = {
    iv: encrypted.iv,
    data: `${encrypted.data.slice(0, -3)}${encrypted.data.slice(-3) === 'AAA' ? 'BBB' : 'AAA'}`
  };
  await assert.rejects(() => decryptJson(key, tampered, aad));
});

test('different invite ids produce different keys', async () => {
  const a = await createEcdhKeyPair();
  const b = await createEcdhKeyPair();
  const keyOne = await deriveSessionKey(a.privateKey, b.publicJwk, 'invite-one-1234');
  const keyTwo = await deriveSessionKey(a.privateKey, b.publicJwk, 'invite-two-1234');
  const encrypted = await encryptJson(keyOne, { ok: true }, 'aad');

  await assert.rejects(() => decryptJson(keyTwo, encrypted, 'aad'));
});
