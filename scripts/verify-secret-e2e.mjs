#!/usr/bin/env node
/**
 * Optional browser end-to-end check for one-time secret sharing.
 *
 * Prerequisites (three terminals):
 *   1. npm run worker:dev       -> http://127.0.0.1:8787
 *   2. npm run serve            -> http://127.0.0.1:4173
 *   3. Chrome/Edge started with a debugging port, for example:
 *        chrome --headless=new --remote-debugging-port=9222 ^
 *          --remote-allow-origins=* --user-data-dir=%TEMP%\p2p-secret-e2e about:blank
 *
 * Then: node scripts/verify-secret-e2e.mjs
 * Screenshots are written to ../verify-pic/xuyu/docs/secret-share by default
 * (E:\github-code\verify-pic\xuyu\docs\secret-share in this workspace).
 *
 * Set SECRET_E2E_DEBUG to use another DevTools endpoint, SECRET_E2E_SITE to
 * test a different secret.html URL, SECRET_E2E_API_ORIGIN to point at another
 * Worker origin, or SECRET_E2E_SHOTS to write screenshots elsewhere.
 */
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseSecretFragment } from '../site/src/secretshare.js';

const DEBUG_URL = process.env.SECRET_E2E_DEBUG || 'http://127.0.0.1:9222';
const SITE_URL = process.env.SECRET_E2E_SITE || 'http://127.0.0.1:4173/secret.html';
const API_ORIGIN =
  process.env.SECRET_E2E_API_ORIGIN ||
  (['127.0.0.1', 'localhost', '::1'].includes(new URL(SITE_URL).hostname)
    ? 'http://127.0.0.1:8787'
    : 'https://xuyu-api.302733788.workers.dev');
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SHOT_DIR =
  process.env.SECRET_E2E_SHOTS ||
  join(REPO_ROOT, '..', 'verify-pic', 'xuyu', 'docs', 'secret-share');

const PLAINTEXT = [
  'sk-live-须臾-测试-key-🔑',
  'line-two <img src=x onerror="window.__xss=1">',
  '<script>window.__xss=2</script>',
  '-----END SECRET-----'
].join('\n');
const SECOND_PLAINTEXT = 'second-one-time-secret-须臾-2';

mkdirSync(SHOT_DIR, { recursive: true });

class DevToolsPage {
  constructor(target) {
    this.target = target;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.requests = [];
    this.responses = [];
    this.exceptions = [];
    this.consoleErrors = [];
    this.ws = new WebSocket(target.webSocketDebuggerUrl);
    this.ws.addEventListener('message', (event) => this.handleMessage(event));
  }

  async open() {
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', () => reject(new Error('DevTools WebSocket failed')), {
        once: true
      });
    });
    await Promise.all([
      this.send('Page.enable'),
      this.send('Runtime.enable'),
      this.send('Network.enable'),
      this.send('Log.enable')
    ]);
    this.on('Network.requestWillBeSent', ({ requestId, request }) => {
      this.requests.push({
        requestId,
        url: request.url,
        method: request.method,
        postData: request.postData ?? null
      });
    });
    this.on('Network.responseReceived', ({ requestId, response }) => {
      this.responses.push({ requestId, url: response.url, status: response.status });
    });
    this.on('Runtime.exceptionThrown', ({ exceptionDetails }) => {
      this.exceptions.push(
        exceptionDetails.exception?.description || exceptionDetails.text || 'unknown exception'
      );
    });
    this.on('Log.entryAdded', ({ entry }) => {
      if (entry.level === 'error') {
        this.consoleErrors.push({ text: entry.text, url: entry.url || '' });
      }
    });
  }

  handleMessage(event) {
    let message;
    try {
      message = JSON.parse(String(event.data));
    } catch {
      return;
    }
    if (message.id) {
      const pending = this.pending.get(message.id);
      if (pending) {
        this.pending.delete(message.id);
        if (message.error) {
          pending.reject(new Error(`${message.error.message} (${message.error.code})`));
        } else {
          pending.resolve(message.result);
        }
      }
      return;
    }
    for (const listener of this.listeners.get(message.method) || []) {
      listener(message.params);
    }
  }

  on(method, listener) {
    if (!this.listeners.has(method)) {
      this.listeners.set(method, []);
    }
    this.listeners.get(method).push(listener);
  }

  send(method, params = {}) {
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true
    });
    if (result.exceptionDetails) {
      throw new Error(
        `Page evaluation failed: ${
          result.exceptionDetails.exception?.description || result.exceptionDetails.text
        }`
      );
    }
    return result.result?.value;
  }

  async goto(url) {
    const result = await this.send('Page.navigate', { url });
    if (result.errorText) {
      throw new Error(`Navigation failed: ${result.errorText}`);
    }
    await waitFor(
      `document ready: ${url.split('#')[0]}`,
      async () => (await this.evaluate('document.readyState')) === 'complete'
    );
  }

  async screenshot(name) {
    const { data } = await this.send('Page.captureScreenshot', {
      format: 'png',
      fromSurface: true
    });
    const file = join(SHOT_DIR, name);
    writeFileSync(file, Buffer.from(data, 'base64'));
    return file;
  }
}

async function debugJson(path) {
  const response = await fetch(`${DEBUG_URL}${path}`);
  if (!response.ok) {
    throw new Error(`DevTools endpoint returned HTTP ${response.status} for ${path}`);
  }
  return response.json();
}

async function createPage() {
  const response = await fetch(`${DEBUG_URL}/json/new?about:blank`, { method: 'PUT' });
  if (!response.ok) {
    throw new Error(`Could not create a browser tab: HTTP ${response.status}`);
  }
  const target = await response.json();
  const page = new DevToolsPage(target);
  await page.open();
  return page;
}

async function closePage(page) {
  try {
    await page.send('Page.close');
  } catch {
    // The tab may already be gone.
  }
  try {
    page.ws.close();
  } catch {
    // Already closed.
  }
}

async function waitFor(label, check, timeoutMs = 15_000) {
  const startedAt = Date.now();
  let lastError = null;
  while (Date.now() - startedAt < timeoutMs) {
    try {
      const value = await check();
      if (value) {
        return value;
      }
    } catch (error) {
      lastError = error;
    }
    await sleep(120);
  }
  throw new Error(
    `Timed out waiting for ${label}${lastError ? `: ${lastError.message}` : ''}`
  );
}

function pass(message) {
  console.log(`PASS  ${message}`);
}

function apiGetRequests(page, id) {
  return page.requests.filter(
    (request) => request.method === 'GET' && request.url === `${API_ORIGIN}/api/secrets/${id}`
  );
}

function responseStatus(page, requestId) {
  return page.responses.find((response) => response.requestId === requestId)?.status;
}

async function gotoFresh(page, url) {
  // Navigating from secret.html (without a hash) straight to secret.html#...
  // is only a same-document hash change and would not reload the module.
  // Real recipients arrive from another page or a fresh tab, so do the same.
  await page.goto('about:blank');
  await page.goto(url);
}

async function main() {
  const version = await debugJson('/json/version');
  console.log(`Browser: ${version.Browser}`);

  // -------------------------------------------------------------------------
  // Sender creates a link
  // -------------------------------------------------------------------------
  const sender = await createPage();
  await gotoFresh(sender, SITE_URL);
  await waitFor('create view', () =>
    sender.evaluate('!document.getElementById("secret-create-view").hidden')
  );
  assert.equal(await sender.evaluate('document.title'), '一次性密钥分享 · 须臾');
  await sender.screenshot('01-create-desktop.png');

  const byteLength = Buffer.byteLength(PLAINTEXT, 'utf8');
  const counterText = await sender.evaluate(`(() => {
    const input = document.getElementById('secret-input');
    input.value = ${JSON.stringify(PLAINTEXT)};
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('input[name="secret-ttl"][value="300"]').click();
    return document.getElementById('secret-byte-count').textContent;
  })()`);
  assert.equal(counterText, `${byteLength} / 4096 字节`);

  await sender.evaluate('document.getElementById("secret-create-form").requestSubmit()');
  await waitFor('created view', async () =>
    sender.evaluate(
      '!document.getElementById("secret-created-view").hidden && document.getElementById("secret-link-output").value.length > 0'
    )
  );
  const link = await sender.evaluate('document.getElementById("secret-link-output").value');
  const fragment = parseSecretFragment(new URL(link).hash);
  assert.equal(fragment.status, 'ok');
  const { id, key } = fragment;
  assert.equal(link.startsWith(`${SITE_URL}#s=1.`), true);
  assert.equal(await sender.evaluate('document.getElementById("secret-input").value'), '');
  assert.match(
    await sender.evaluate('document.getElementById("secret-created-meta").textContent'),
    /剩余有效期 \d{2}:\d{2} · 仅可查看一次/
  );
  pass('sender encrypts, clears the input and displays a one-time link');

  const senderPost = sender.requests.find(
    (request) => request.method === 'POST' && request.url === `${API_ORIGIN}/api/secrets`
  );
  assert.ok(senderPost, 'POST /api/secrets was sent');
  assert.equal(senderPost.postData.includes(key), false);
  assert.equal(senderPost.postData.includes('sk-live'), false);
  assert.equal(sender.requests.some((request) => request.url.includes(key)), false);
  const sent = JSON.parse(senderPost.postData);
  assert.deepEqual(Object.keys(sent).sort(), ['data', 'id', 'iv', 'ttlSeconds']);
  assert.equal(sent.id, id);
  assert.equal(sent.ttlSeconds, 300);
  assert.match(sent.iv, /^[A-Za-z0-9_-]{16}$/);
  const ciphertext = Buffer.from(sent.data, 'base64url');
  assert.equal(ciphertext.toString('utf8').includes('sk-live'), false);
  assert.equal(ciphertext.includes(Buffer.from(PLAINTEXT, 'utf8')), false);
  assert.ok(ciphertext.length >= byteLength + 16);
  pass('the request carries only ciphertext, iv, id and ttl; the key never leaves the # fragment');

  await sleep(350);
  await sender.screenshot('02-created-desktop.png');

  // -------------------------------------------------------------------------
  // Recipient must opt in before anything is consumed
  // -------------------------------------------------------------------------
  const recipient = await createPage();
  await gotoFresh(recipient, link);
  await waitFor('open gate', () =>
    recipient.evaluate('!document.getElementById("secret-open-view").hidden')
  );
  assert.equal(apiGetRequests(recipient, id).length, 0);
  assert.equal(await recipient.evaluate('location.hash'), new URL(link).hash);
  await sleep(350);
  await recipient.screenshot('03-open-gate-desktop.png');
  pass('opening the link only shows the gate; no ciphertext is fetched yet');

  await recipient.evaluate('document.getElementById("btn-secret-open").click()');
  await waitFor('revealed secret', async () => {
    const ready = await recipient.evaluate(
      '!document.getElementById("secret-reveal-view").hidden && document.getElementById("secret-value").value.length > 0'
    );
    return ready;
  });
  assert.equal(await recipient.evaluate('document.getElementById("secret-value").value'), PLAINTEXT);
  assert.equal(await recipient.evaluate('location.hash'), '');
  assert.equal(await recipient.evaluate('window.__xss'), undefined);
  assert.equal(await recipient.evaluate('document.querySelectorAll("img").length'), 0);
  assert.match(
    await recipient.evaluate('document.getElementById("secret-value-meta").textContent'),
    /已解密 · \d+ 字节/
  );
  pass('recipient decrypts the exact plaintext; markup inside the secret is never executed');

  const getRequests = apiGetRequests(recipient, id);
  assert.equal(getRequests.length, 1);
  assert.equal(responseStatus(recipient, getRequests[0].requestId), 200);
  assert.equal(recipient.requests.some((request) => request.url.includes(key)), false);
  assert.equal(
    recipient.requests.some((request) => (request.postData || '').includes(key)),
    false
  );
  const responseBody = await recipient.send('Network.getResponseBody', {
    requestId: getRequests[0].requestId
  });
  const fetched = JSON.parse(responseBody.body);
  assert.equal(fetched.data, sent.data);
  assert.equal(responseBody.body.includes(key), false);
  assert.equal(responseBody.body.includes('sk-live'), false);
  pass('the network response contains only the stored ciphertext, never plaintext or key');

  await sleep(350);
  await recipient.screenshot('04-revealed-desktop.png');

  // Refresh does not reveal anything again.
  await recipient.send('Page.reload', { ignoreCache: true });
  await waitFor('create view after refresh', async () =>
    recipient.evaluate(
      'document.readyState === "complete" && !document.getElementById("secret-create-view").hidden'
    )
  );
  assert.equal(await recipient.evaluate('document.getElementById("secret-value").value'), '');
  assert.equal(await recipient.evaluate('document.getElementById("secret-reveal-view").hidden'), true);
  pass('refreshing after the read shows no plaintext and no link history');

  // Opening the original link a second time reaches the gone view.
  await gotoFresh(recipient, link);
  await waitFor('second open gate', () =>
    recipient.evaluate('!document.getElementById("secret-open-view").hidden')
  );
  await recipient.evaluate('document.getElementById("btn-secret-open").click()');
  await waitFor('gone view', () =>
    recipient.evaluate('!document.getElementById("secret-gone-view").hidden')
  );
  assert.equal(
    await recipient.evaluate('document.getElementById("secret-gone-title").textContent'),
    '这条密钥已失效。'
  );
  assert.equal(await recipient.evaluate('location.hash'), '');
  const allGets = apiGetRequests(recipient, id);
  assert.equal(allGets.length, 2);
  assert.equal(responseStatus(recipient, allGets[1].requestId), 404);
  await sleep(350);
  await recipient.screenshot('05-gone-desktop.png');
  pass('the second open gets HTTP 404 and the UI says the secret is gone');

  // -------------------------------------------------------------------------
  // Sender-side validation and revoke
  // -------------------------------------------------------------------------
  await gotoFresh(sender, SITE_URL);
  await waitFor('create view again', () =>
    sender.evaluate('!document.getElementById("secret-create-view").hidden')
  );

  await sender.evaluate('document.getElementById("secret-create-form").requestSubmit()');
  await waitFor('empty validation', () =>
    sender.evaluate('!document.getElementById("secret-create-error").hidden')
  );
  assert.match(
    await sender.evaluate('document.getElementById("secret-create-error").textContent'),
    /请先输入/
  );

  const overLimitCounter = await sender.evaluate(`(() => {
    const input = document.getElementById('secret-input');
    input.value = '密'.repeat(1366);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    return document.getElementById('secret-byte-count').className;
  })()`);
  assert.match(overLimitCounter, /is-over/);
  await sender.evaluate('document.getElementById("secret-create-form").requestSubmit()');
  await waitFor('over-limit validation', () =>
    sender.evaluate('!document.getElementById("secret-create-error").hidden')
  );
  assert.match(
    await sender.evaluate('document.getElementById("secret-create-error").textContent'),
    /超过 4096 字节上限/
  );
  pass('empty input and >4096 UTF-8 byte input are rejected in the browser');

  await sender.evaluate(`(() => {
    const input = document.getElementById('secret-input');
    input.value = ${JSON.stringify(SECOND_PLAINTEXT)};
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('secret-create-form').requestSubmit();
  })()`);
  await waitFor('second created view', async () =>
    sender.evaluate(
      '!document.getElementById("secret-created-view").hidden && document.getElementById("secret-link-output").value.length > 0 && document.getElementById("secret-link-output").value !== ' +
        JSON.stringify(link)
    )
  );
  const secondLink = await sender.evaluate('document.getElementById("secret-link-output").value');
  const secondFragment = parseSecretFragment(new URL(secondLink).hash);
  assert.equal(secondFragment.status, 'ok');

  await sender.evaluate('document.getElementById("btn-secret-revoke").click()');
  await waitFor('revoke dialog', () =>
    sender.evaluate('document.getElementById("secret-revoke-dialog").open')
  );
  await sleep(200);
  await sender.screenshot('06-revoke-dialog-desktop.png');
  await sender.evaluate('document.getElementById("secret-revoke-confirm").click()');
  await waitFor('create view after revoke', () =>
    sender.evaluate(
      '!document.getElementById("secret-create-view").hidden && document.getElementById("secret-link-output").value === ""'
    )
  );
  assert.match(
    await sender.evaluate('document.getElementById("toast").textContent'),
    /已作废/
  );
  pass('the sender can revoke an unread link from the confirmation dialog');

  await gotoFresh(recipient, secondLink);
  await waitFor('revoked link gate', () =>
    recipient.evaluate('!document.getElementById("secret-open-view").hidden')
  );
  await recipient.evaluate('document.getElementById("btn-secret-open").click()');
  await waitFor('revoked gone view', () =>
    recipient.evaluate('!document.getElementById("secret-gone-view").hidden')
  );
  const revokedGet = apiGetRequests(recipient, secondFragment.id).at(-1);
  assert.equal(responseStatus(recipient, revokedGet.requestId), 404);
  pass('a revoked link is also gone on first open');

  // -------------------------------------------------------------------------
  // Mobile viewport sanity
  // -------------------------------------------------------------------------
  const mobile = await createPage();
  await mobile.send('Emulation.setDeviceMetricsOverride', {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true
  });
  await gotoFresh(mobile, SITE_URL);
  await waitFor('mobile create view', () =>
    mobile.evaluate('!document.getElementById("secret-create-view").hidden')
  );
  const createOverflow = await mobile.evaluate(`({
    innerWidth: window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth
  })`);
  assert.ok(createOverflow.scrollWidth <= createOverflow.innerWidth + 1, JSON.stringify(createOverflow));
  await sleep(350);
  await mobile.screenshot('07-create-mobile.png');

  await mobile.evaluate(`(() => {
    const input = document.getElementById('secret-input');
    input.value = 'mobile-demo-一次性密钥-🔑';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('input[name="secret-ttl"][value="300"]').click();
    document.getElementById('secret-create-form').requestSubmit();
  })()`);
  await waitFor('mobile created view', () =>
    mobile.evaluate('!document.getElementById("secret-created-view").hidden')
  );
  const createdOverflow = await mobile.evaluate(`({
    innerWidth: window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth
  })`);
  assert.ok(createdOverflow.scrollWidth <= createdOverflow.innerWidth + 1, JSON.stringify(createdOverflow));
  await sleep(350);
  await mobile.screenshot('08-created-mobile.png');
  const mobileLink = await mobile.evaluate('document.getElementById("secret-link-output").value');
  const mobileId = parseSecretFragment(new URL(mobileLink).hash).id;

  const mobileRecipient = await createPage();
  await mobileRecipient.send('Emulation.setDeviceMetricsOverride', {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true
  });
  await gotoFresh(mobileRecipient, mobileLink);
  await waitFor('mobile open gate', () =>
    mobileRecipient.evaluate('!document.getElementById("secret-open-view").hidden')
  );
  const openOverflow = await mobileRecipient.evaluate(`({
    innerWidth: window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth
  })`);
  assert.ok(openOverflow.scrollWidth <= openOverflow.innerWidth + 1, JSON.stringify(openOverflow));
  await sleep(350);
  await mobileRecipient.screenshot('09-open-gate-mobile.png');
  await mobileRecipient.evaluate('document.getElementById("btn-secret-open").click()');
  await waitFor('mobile reveal', () =>
    mobileRecipient.evaluate('!document.getElementById("secret-reveal-view").hidden')
  );
  const revealOverflow = await mobileRecipient.evaluate(`({
    innerWidth: window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth
  })`);
  assert.ok(revealOverflow.scrollWidth <= revealOverflow.innerWidth + 1, JSON.stringify(revealOverflow));
  await sleep(350);
  await mobileRecipient.screenshot('10-revealed-mobile.png');
  pass('all four mobile views fit a 390px viewport without horizontal overflow');

  // Cleanup the mobile-only secret by reading it (already consumed above).
  assert.ok(mobileId.length === 22);

  // -------------------------------------------------------------------------
  // Home page entry point
  // -------------------------------------------------------------------------
  const homeUrl = new URL('./', SITE_URL).toString();
  const home = await createPage();
  await gotoFresh(home, homeUrl);
  await waitFor('home page entry', () =>
    home.evaluate('Boolean(document.querySelector(".secret-entry"))')
  );
  assert.equal(await home.evaluate('document.title'), '须臾 · 临时对话与一次性密钥分享');
  assert.equal(
    await home.evaluate('document.querySelector(".brand-name").textContent'),
    '须臾'
  );
  assert.equal(
    await home.evaluate(
      'Boolean(document.querySelector("#mode-code-tab, #code-mode-panel, #join-code-form, #btn-create-code, #code-share-section"))'
    ),
    false
  );
  assert.equal(await home.evaluate('document.body.textContent.includes("短码")'), false);
  assert.equal(
    home.requests.some((request) => /\/ws(?:\?|$)/.test(request.url)),
    false
  );
  assert.equal(
    await home.evaluate('document.querySelector(".secret-entry").href'),
    SITE_URL
  );
  await sleep(350);
  await home.screenshot('11-home-entry-desktop.png');
  await home.evaluate('document.querySelector(".secret-entry").click()');
  await waitFor('secret page from home entry', () =>
    home.evaluate(
      'document.readyState === "complete" && !document.getElementById("secret-create-view").hidden'
    )
  );

  await home.send('Emulation.setDeviceMetricsOverride', {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true
  });
  await gotoFresh(home, homeUrl);
  await waitFor('mobile home page entry', () =>
    home.evaluate('Boolean(document.querySelector(".secret-entry"))')
  );
  const homeOverflow = await home.evaluate(`({
    innerWidth: window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth
  })`);
  assert.ok(homeOverflow.scrollWidth <= homeOverflow.innerWidth + 1, JSON.stringify(homeOverflow));
  await sleep(350);
  await home.screenshot('12-home-entry-mobile.png');
  pass('the home page exposes the entry point on desktop and mobile without overflow');
  pass('the home page is branded 须臾 and has no short-code controls or WebSocket traffic');

  // -------------------------------------------------------------------------
  // Short-link P2P chat still works after removing short code
  // -------------------------------------------------------------------------
  const chatA = await createPage();
  const chatB = await createPage();
  await Promise.all([gotoFresh(chatA, homeUrl), gotoFresh(chatB, homeUrl)]);
  await waitFor('chat home page ready', () =>
    chatA.evaluate(
      '!document.getElementById("view-home").hidden && !document.getElementById("btn-create-link").disabled'
    )
  );
  await chatA.evaluate('document.getElementById("btn-create-link").click()');
  await waitFor(
    'invite short link generated',
    () =>
      chatA.evaluate(
        '!document.getElementById("view-connect").hidden && document.getElementById("short-link-output").value.includes("#i=")'
      ),
    45_000
  );
  const inviteLink = await chatA.evaluate('document.getElementById("short-link-output").value');
  assert.equal(inviteLink.startsWith(`${homeUrl}#i=`), true);

  await gotoFresh(chatB, inviteLink);
  await waitFor(
    'answer short link generated',
    () =>
      chatB.evaluate(
        '!document.getElementById("view-connect").hidden && document.getElementById("short-link-output").value.includes("#a=")'
      ),
    45_000
  );
  const answerLink = await chatB.evaluate('document.getElementById("short-link-output").value');
  assert.equal(answerLink.startsWith(`${homeUrl}#a=`), true);

  await chatA.evaluate(`(() => {
    document.getElementById('answer-input').value = ${JSON.stringify(answerLink)};
    document.getElementById('answer-form').requestSubmit();
    return true;
  })()`);
  await waitFor(
    'both peers in chat',
    async () => {
      const a = await chatA.evaluate('!document.getElementById("view-chat").hidden');
      const b = await chatB.evaluate('!document.getElementById("view-chat").hidden');
      return a && b;
    },
    45_000
  );

  const chatMessage = '须臾-短链接聊天测试-你好';
  await chatA.evaluate(`(() => {
    const input = document.getElementById('message-input');
    input.value = ${JSON.stringify(chatMessage)};
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('composer').requestSubmit();
    return true;
  })()`);
  await waitFor(
    'chat message delivered',
    () =>
      chatB.evaluate(
        `document.getElementById('messages').textContent.includes(${JSON.stringify(chatMessage)})`
      ),
    15_000
  );

  const replyMessage = '收到，聊完就散。';
  await chatB.evaluate(`(() => {
    const input = document.getElementById('message-input');
    input.value = ${JSON.stringify(replyMessage)};
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('composer').requestSubmit();
    return true;
  })()`);
  await waitFor(
    'chat reply delivered',
    () =>
      chatA.evaluate(
        `document.getElementById('messages').textContent.includes(${JSON.stringify(replyMessage)})`
      ),
    15_000
  );
  assert.equal(
    chatA.requests.some((request) => /\/ws(?:\?|$)/.test(request.url)),
    false
  );
  assert.equal(
    chatB.requests.some((request) => /\/ws(?:\?|$)/.test(request.url)),
    false
  );
  await sleep(350);
  await chatA.screenshot('13-short-link-chat-desktop.png');
  pass('short-link P2P chat still connects and delivers messages in both directions');

  // -------------------------------------------------------------------------
  // No uncaught errors or CSP violations on any page
  // -------------------------------------------------------------------------
  for (const [name, page] of [
    ['sender', sender],
    ['recipient', recipient],
    ['mobile', mobile],
    ['mobileRecipient', mobileRecipient],
    ['home', home],
    ['chatA', chatA],
    ['chatB', chatB]
  ]) {
    assert.deepEqual(page.exceptions, [], `${name} exceptions`);
    // Chrome logs a network error for every 404. The recipient deliberately
    // triggers two of them (a second read and a revoked link); allow exactly
    // those API 404s and nothing else.
    const unexpectedConsoleErrors = page.consoleErrors.filter(
      (entry) =>
        !(
          entry.url.startsWith(`${API_ORIGIN}/api/secrets/`) &&
          entry.text.includes('status of 404')
        )
    );
    assert.deepEqual(unexpectedConsoleErrors, [], `${name} console/log errors`);
  }
  pass('no uncaught exceptions, CSP violations or console errors were logged');

  await Promise.all([sender, recipient, mobile, mobileRecipient, home, chatA, chatB].map(closePage));
  console.log(`\nAll browser checks passed. Screenshots: ${SHOT_DIR}`);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error('\nFAIL', error);
    process.exit(1);
  });
