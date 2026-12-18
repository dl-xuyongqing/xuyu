import assert from 'node:assert/strict';
import test from 'node:test';
import {
  base64UrlToBytes,
  buildShareUrl,
  bytesToBase64Url,
  decodeSignal,
  encodeSignal,
  extractSignalCode,
  parseHashSignal,
  stripUrlHash
} from '../site/src/encoding.js';

const COMPACT_SDP = [
  'v=0',
  'o=- 7339278683402368646 2 IN IP4 127.0.0.1',
  's=-',
  't=0 0',
  'a=group:BUNDLE 0',
  'a=extmap-allow-mixed',
  'a=msid-semantic: WMS',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
  'c=IN IP4 0.0.0.0',
  'a=candidate:1829629342 1 udp 2113937151 e0b6af51-5a34-412a-8984-6005bca87b7d.local 51699 typ host generation 0 network-cost 999',
  'a=candidate:3211760937 1 udp 2113939711 192.168.1.22 51700 typ host generation 0 network-cost 999',
  'a=candidate:1234 1 udp 1686052607 203.0.113.8 41007 typ srflx raddr 192.168.1.22 rport 51700 generation 0 network-cost 999',
  'a=candidate:1235 1 udp 1685921535 2001:db8::8 41008 typ srflx raddr :: rport 0 generation 0',
  'a=candidate:1236 1 udp 41885439 198.51.100.5 3478 typ relay raddr 203.0.113.8 rport 41007',
  'a=ice-ufrag:IwXM',
  'a=ice-pwd:pARUVEQD8qEJI1TCLRwdH2qA',
  'a=ice-options:trickle',
  'a=fingerprint:sha-256 01:12:8F:37:3A:64:CF:2F:E0:CB:D6:39:12:49:B3:6A:13:DC:E6:C9:F1:89:A6:11:DC:2A:36:9F:42:B3:6A:BE',
  'a=setup:actpass',
  'a=mid:0',
  'a=sctp-port:5000',
  'a=max-message-size:262144',
  ''
].join('\r\n');

test('base64url round-trips arbitrary bytes', () => {
  const bytes = new Uint8Array([0, 1, 2, 127, 128, 254, 255, 42]);
  const encoded = bytesToBase64Url(bytes);
  assert.match(encoded, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual(base64UrlToBytes(encoded), bytes);
});

test('legacy signal payload encodes, compresses and decodes', async () => {
  const payload = {
    v: 1,
    t: 'invite',
    id: 'abcdefgh12345678',
    exp: Date.now() + 60_000,
    sdp: 'v=0\r\n' + 'a=candidate:1234567890 1 udp 2122260223 192.168.1.2 54321 typ host\r\n'.repeat(40),
    pub: { kty: 'EC', crv: 'P-256', x: 'a'.repeat(43), y: 'b'.repeat(43) }
  };

  const code = await encodeSignal(payload);
  assert.match(code, /^[jz][A-Za-z0-9_-]+$/);
  assert.deepEqual(await decodeSignal(code), payload);

  const rawLegacyCode = `j${bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)))}`;
  assert.deepEqual(await decodeSignal(rawLegacyCode), payload);
});

test('compact signal format shrinks valid WebRTC SDP and preserves negotiation data', async () => {
  const payload = {
    v: 1,
    t: 'invite',
    id: 'abcdefgh12345678',
    exp: 1_800_000_000_000,
    sdp: COMPACT_SDP,
    pub: { kty: 'EC', crv: 'P-256', x: 'A'.repeat(43), y: 'B'.repeat(43) }
  };

  const code = await encodeSignal(payload);
  assert.match(code, /^[cu][A-Za-z0-9_-]+$/);
  assert.ok(code.length < 650, `compact code should be short, got ${code.length}`);

  const decoded = await decodeSignal(code);
  assert.equal(decoded.v, payload.v);
  assert.equal(decoded.t, payload.t);
  assert.equal(decoded.id, payload.id);
  assert.equal(decoded.exp, payload.exp);
  assert.deepEqual(decoded.pub, payload.pub);
  assert.match(decoded.sdp, /^v=0\r\n/);
  assert.match(decoded.sdp, /a=group:BUNDLE 0\r\n/);
  assert.ok(decoded.sdp.includes('a=candidate:1 1 udp 2113937151 e0b6af51-5a34-412a-8984-6005bca87b7d.local 51699 typ host'));
  assert.ok(decoded.sdp.includes('a=candidate:3 1 udp 1686052607 203.0.113.8 41007 typ srflx raddr 192.168.1.22 rport 51700'));
  assert.ok(decoded.sdp.includes('a=candidate:4 1 udp 1685921535 2001:db8::8 41008 typ srflx raddr :: rport 0'));
  assert.ok(decoded.sdp.includes('a=candidate:5 1 udp 41885439 198.51.100.5 3478 typ relay raddr 203.0.113.8 rport 41007'));
  assert.ok(decoded.sdp.includes('a=ice-ufrag:IwXM'));
  assert.ok(decoded.sdp.includes('a=ice-pwd:pARUVEQD8qEJI1TCLRwdH2qA'));
  assert.ok(decoded.sdp.includes('a=fingerprint:sha-256 01:12:8F:37:3A:64:CF:2F:E0:CB:D6:39:12:49:B3:6A:13:DC:E6:C9:F1:89:A6:11:DC:2A:36:9F:42:B3:6A:BE'));
  assert.ok(decoded.sdp.includes('a=setup:actpass'));
  assert.ok(decoded.sdp.includes('a=mid:0'));
  assert.ok(decoded.sdp.includes('a=sctp-port:5000'));
  assert.ok(decoded.sdp.includes('a=max-message-size:262144'));
  assert.ok(!decoded.sdp.includes('generation 0'));
  assert.ok(!decoded.sdp.includes('network-cost'));
});

test('share URLs use compact kind tokens and still parse legacy links', () => {
  const base = 'https://example.github.io/meiyanyuan/';
  const inviteUrl = buildShareUrl(base, 'invite', 'cAbC_123');
  assert.equal(inviteUrl, `${base}#i=cAbC_123`);
  assert.deepEqual(parseHashSignal(new URL(inviteUrl).hash), {
    kind: 'invite',
    code: 'cAbC_123'
  });
  assert.deepEqual(parseHashSignal('#answer=zLegacy_123'), {
    kind: 'answer',
    code: 'zLegacy_123'
  });
  assert.equal(stripUrlHash(inviteUrl), base);
});

test('extracts short links, legacy links and raw codes from surrounding text', () => {
  const link = 'https://example.github.io/chat/#a=cXYZ_987';
  assert.deepEqual(extractSignalCode(`这是我的应答：${link} 请查收`), {
    kind: 'answer',
    code: 'cXYZ_987'
  });
  assert.deepEqual(extractSignalCode('https://example.github.io/chat/#invite=cABC_123'), {
    kind: 'invite',
    code: 'cABC_123'
  });
  assert.deepEqual(extractSignalCode('cXYZ_987'), { kind: null, code: 'cXYZ_987' });
  assert.equal(extractSignalCode('not a signal'), null);
  assert.equal(extractSignalCode(''), null);
});

test('invalid signal codes are rejected', async () => {
  await assert.rejects(() => decodeSignal(''), /empty or too large/i);
  await assert.rejects(() => decodeSignal('x12345'), /Unsupported/);
  await assert.rejects(() => decodeSignal('jnot-valid-json'), /Invalid|valid JSON/i);
  await assert.rejects(() => decodeSignal('u12345'), /valid JSON|invalid/i);
});
