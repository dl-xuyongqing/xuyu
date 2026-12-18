import {
  CONNECTION_TIMEOUT_MS,
  DEFAULT_INVITE_TTL_MS,
  DISCONNECT_GRACE_MS,
  ICE_SERVERS,
  MAX_INVITE_TTL_MS,
  MAX_MESSAGE_LENGTH,
  MIN_INVITE_TTL_MS
} from './config.js';
import {
  createEcdhKeyPair,
  decryptJson,
  deriveSafetyCode,
  deriveSessionKey,
  encryptJson,
  messageAdditionalData,
  randomToken
} from './crypto.js';
import {
  buildShareUrl,
  decodeSignal,
  encodeSignal,
  extractSignalCode,
  parseHashSignal
} from './encoding.js';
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
} from './protocol.js';
import {
  applyAnswer,
  closeDataChannel,
  closePeerConnection,
  createAnswerPeer,
  createOfferPeer
} from './webrtc.js';

const $ = (id) => document.getElementById(id);

const views = Array.from(document.querySelectorAll('.view'));
const brandHome = $('brand-home');
const connectCard = document.querySelector('.connect-card');
const intentCreateTab = $('intent-create-tab');
const intentJoinTab = $('intent-join-tab');
const helpDialog = $('help-dialog');

const createLinkButton = $('btn-create-link');
const createLinkError = $('create-link-error');
const joinLinkForm = $('join-link-form');
const joinLinkInput = $('join-link-input');
const joinLinkError = $('join-link-error');
const joinLinkButton = $('btn-join-link');

const connectStepLabel = $('connect-step-label');
const connectTitle = $('connect-title');
const connectDescription = $('connect-description');
const connectRoleLabel = $('connect-role-label');
const connectPanelTitle = $('connect-panel-title');
const connectCountdown = $('connect-countdown');

const linkShareSection = $('link-share-section');
const shortLinkLabel = $('short-link-label');
const shortLinkOutput = $('short-link-output');
const shortLinkMeta = $('short-link-meta');

const answerSection = $('answer-section');
const answerForm = $('answer-form');
const answerInput = $('answer-input');
const answerError = $('answer-error');
const connectAnswerButton = $('btn-connect-answer');

const connectProgressNote = $('connect-progress-note');
const connectProgressText = $('connect-progress-text');
const destroyConnectButton = $('btn-destroy-connect');
const copyLinkButton = $('btn-copy-short-link');

const messagesContainer = $('messages');
const chatWarning = $('chat-warning');
const chatStatusTitle = $('chat-status-title');
const safetyCodeElement = $('safety-code');
const messageInput = $('message-input');
const composer = $('composer');
const sendButton = $('btn-send');
const charCount = $('char-count');

const toastElement = $('toast');
const confirmDialog = $('confirm-dialog');
const confirmTitle = $('confirm-title');
const confirmMessage = $('confirm-message');
const confirmOk = $('confirm-ok');
const endedVisual = $('ended-visual');
const endedEyebrow = $('ended-eyebrow');
const endedTitle = $('ended-title');
const endedMessage = $('ended-message');
const restartButton = $('btn-restart');

const chatEmptyTemplate = $('messages-empty').cloneNode(true);

let session = null;
let navigationId = 0;
let countdownTimer = null;
let toastTimer = null;
let confirmResolver = null;
let createLinkBusy = false;
let joinLinkBusy = false;
let answerBusy = false;

function isActive(candidate) {
  return Boolean(candidate && candidate === session && !candidate.disposed);
}

function isAnyBusy() {
  return createLinkBusy || joinLinkBusy || answerBusy;
}

function showView(name) {
  let matched = false;
  for (const view of views) {
    const shouldShow = view.id === `view-${name}`;
    view.hidden = !shouldShow;
    if (shouldShow) {
      matched = true;
    }
  }

  if (!matched) {
    throw new Error(`Unknown view: ${name}`);
  }

  document.body.dataset.view = name;
  window.scrollTo({ top: 0, behavior: 'auto' });
}

function setEyebrow(element, text) {
  const dot = document.createElement('span');
  dot.className = 'eyebrow-dot';
  element.replaceChildren(dot, document.createTextNode(text));
}

function setConnectTitle(prefix, accent) {
  const span = document.createElement('span');
  span.textContent = accent;
  connectTitle.replaceChildren(document.createTextNode(prefix), span);
}

function getSelectedTtlMs() {
  const selectedTtl = Number(document.querySelector('input[name="ttl"]:checked')?.value);
  const requestedTtlMs = Number.isFinite(selectedTtl)
    ? selectedTtl * 60_000
    : DEFAULT_INVITE_TTL_MS;
  return Math.min(MAX_INVITE_TTL_MS, Math.max(MIN_INVITE_TTL_MS, requestedTtlMs));
}

function setIntent(intent) {
  const nextIntent = intent === 'join' ? 'join' : 'create';
  const isJoin = nextIntent === 'join';
  if (connectCard) {
    connectCard.dataset.intent = nextIntent;
  }
  intentCreateTab?.classList.toggle('is-active', !isJoin);
  intentJoinTab?.classList.toggle('is-active', isJoin);
  intentCreateTab?.setAttribute('aria-pressed', String(!isJoin));
  intentJoinTab?.setAttribute('aria-pressed', String(isJoin));
}

function showToast(message, duration = 2600) {
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
  }
  toastElement.textContent = message;
  toastElement.classList.add('show');
  toastTimer = setTimeout(() => {
    toastElement.classList.remove('show');
    toastTimer = null;
  }, duration);
}

function clearUrlHash() {
  if (window.location.hash) {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
  }
}

function humanizeError(error) {
  if (error instanceof SignalValidationError) {
    return error.message;
  }
  if (error?.name === 'NotAllowedError') {
    return '浏览器拒绝了当前操作，请检查权限后重试';
  }
  if (error?.name === 'NotSupportedError') {
    return '当前浏览器不支持所需的加密或 WebRTC 功能';
  }
  return error?.message || '发生未知错误，请重试';
}

function formatRemaining(expiresAt) {
  const remaining = Math.max(0, expiresAt - Date.now());
  const totalSeconds = Math.ceil(remaining / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}

function stopCountdown() {
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function startCountdown(element, expiresAt, onExpire) {
  stopCountdown();
  const strong = element.querySelector('strong');
  const startedAt = Date.now();
  const totalMs = Math.max(1, expiresAt - startedAt);
  let finished = false;

  const tick = () => {
    if (finished) {
      return;
    }

    const remaining = Math.max(0, expiresAt - Date.now());
    if (strong) {
      strong.textContent = formatRemaining(expiresAt);
    }
    element.classList.toggle('urgent', remaining > 0 && remaining <= 30_000);
    element.style.setProperty('--remaining', `${Math.max(0, Math.min(100, (remaining / totalMs) * 100))}%`);

    if (remaining <= 0) {
      finished = true;
      element.classList.remove('urgent');
      stopCountdown();
      if (typeof onExpire === 'function') {
        onExpire();
      }
    }
  };

  tick();
  if (!finished) {
    countdownTimer = setInterval(tick, 500);
  }
}

function formatTime(timestamp) {
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    }).format(new Date(timestamp));
  } catch {
    return '';
  }
}

async function copyText(text, successMessage) {
  if (!text) {
    return false;
  }

  const fallbackCopy = () => {
    const helper = document.createElement('textarea');
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.style.position = 'fixed';
    helper.style.top = '-1000px';
    helper.style.opacity = '0';
    document.body.appendChild(helper);
    helper.select();
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    helper.remove();
    return copied;
  };

  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      showToast(successMessage);
      return true;
    }
  } catch {
    // Fall back to execCommand below.
  }

  if (fallbackCopy()) {
    showToast(successMessage);
    return true;
  } else {
    showToast('复制失败，请手动选中文本复制');
    return false;
  }
}

function resetCopyButton(button) {
  if (!button) {
    return;
  }
  clearTimeout(Number(button.dataset.copyTimer) || 0);
  if (button.dataset.copyLabel) {
    button.textContent = button.dataset.copyLabel;
  }
  button.classList.remove('is-copied');
  delete button.dataset.copyLabel;
  delete button.dataset.copyTimer;
}

function showCopiedState(button) {
  if (!button) {
    return;
  }
  const original = button.dataset.copyLabel || button.textContent.trim();
  button.dataset.copyLabel = original;
  clearTimeout(Number(button.dataset.copyTimer) || 0);
  button.textContent = '已复制 ✓';
  button.classList.add('is-copied');
  button.dataset.copyTimer = String(
    window.setTimeout(() => {
      resetCopyButton(button);
    }, 1800)
  );
}

function askConfirm({ title, message, confirmLabel = '确认', danger = true }) {
  if (confirmResolver) {
    const previous = confirmResolver;
    confirmResolver = null;
    previous(false);
    if (confirmDialog.open) {
      confirmDialog.close('cancel');
    }
  }

  confirmTitle.textContent = title;
  confirmMessage.textContent = message;
  confirmOk.textContent = confirmLabel;
  confirmOk.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  confirmDialog.returnValue = '';

  return new Promise((resolve) => {
    confirmResolver = resolve;
    confirmDialog.showModal();
  });
}

confirmDialog.addEventListener('close', () => {
  const resolver = confirmResolver;
  confirmResolver = null;
  if (resolver) {
    resolver(confirmDialog.returnValue === 'confirm');
  }
});

confirmDialog.addEventListener('click', (event) => {
  if (event.target === confirmDialog) {
    confirmDialog.close('cancel');
  }
});

function setCreateLinkError(message = '') {
  createLinkError.textContent = message;
  createLinkError.hidden = !message;
}

function setJoinLinkError(message = '') {
  joinLinkError.textContent = message;
  joinLinkError.hidden = !message;
}

function setAnswerError(message = '') {
  answerError.textContent = message;
  answerError.hidden = !message;
}

function setCreateLinkBusy(busy) {
  createLinkBusy = busy;
  createLinkButton.disabled = busy;
  const label = createLinkButton.querySelector('span');
  if (label) {
    label.textContent = busy ? '正在生成短链接…' : '生成邀请短链接';
  }
}

function setJoinLinkBusy(busy) {
  joinLinkBusy = busy;
  joinLinkInput.disabled = busy;
  joinLinkButton.disabled = busy;
  joinLinkButton.textContent = busy ? '正在处理短链接…' : '打开并生成应答短链接';
}

function setAnswerBusy(busy) {
  answerBusy = busy;
  answerInput.disabled = busy;
  connectAnswerButton.disabled = busy;
  connectAnswerButton.textContent = busy ? '正在建立连接…' : '建立点对点连接';
}

function resetAllBusy() {
  createLinkBusy = false;
  joinLinkBusy = false;
  answerBusy = false;
  setCreateLinkBusy(false);
  setJoinLinkBusy(false);
  setAnswerBusy(false);
}

function resetChatDom() {
  messagesContainer.replaceChildren(chatEmptyTemplate.cloneNode(true));
  chatWarning.hidden = true;
  chatWarning.textContent = '';
  chatStatusTitle.textContent = '端到端直连已建立';
  safetyCodeElement.textContent = '---- ----';
  messageInput.value = '';
  messageInput.style.height = '';
  messageInput.disabled = false;
  sendButton.disabled = false;
  charCount.textContent = `0 / ${MAX_MESSAGE_LENGTH}`;
}

function clearSensitiveDom() {
  setCreateLinkError('');
  setJoinLinkError('');
  setAnswerError('');
  joinLinkInput.value = '';
  answerInput.value = '';
  linkShareSection.hidden = true;
  answerSection.hidden = true;
  connectProgressNote.hidden = true;
  connectProgressText.textContent = '正在准备连接信息…';
  shortLinkOutput.value = '';
  shortLinkMeta.textContent = '';
  connectCountdown.classList.remove('urgent');
  connectCountdown.style.removeProperty('--remaining');
  resetCopyButton(copyLinkButton);
  resetChatDom();
}

function createSession({
  role,
  id = '',
  expiresAt,
  displayExpiresAt = expiresAt
}) {
  return {
    disposed: false,
    role,
    id,
    expiresAt,
    displayExpiresAt,
    shareLink: '',
    phase: 'preparing',
    pc: null,
    channel: null,
    privateKey: null,
    publicJwk: null,
    peerPublicJwk: null,
    sessionKey: null,
    safetyCode: null,
    connectViewShown: false,
    messages: [],
    connectionTimer: null,
    disconnectTimer: null,
    sendQueue: Promise.resolve(),
    sending: false
  };
}

function clearSessionTimers(candidate) {
  if (!candidate) {
    return;
  }
  if (candidate.connectionTimer !== null) {
    clearTimeout(candidate.connectionTimer);
    candidate.connectionTimer = null;
  }
  if (candidate.disconnectTimer !== null) {
    clearTimeout(candidate.disconnectTimer);
    candidate.disconnectTimer = null;
  }
}

async function gracefulClose({ channel, pc, sessionKey, id }) {
  try {
    if (channel?.readyState === 'open' && sessionKey) {
      const encrypted = await encryptJson(
        sessionKey,
        { kind: 'bye' },
        messageAdditionalData(id)
      );
      if (channel.readyState === 'open') {
        channel.send(JSON.stringify(createEncryptedEnvelope(encrypted)));
      }
    }
  } catch {
    // Best-effort goodbye only; the close event still clears the peer.
  }

  await new Promise((resolve) => setTimeout(resolve, 90));
  closeDataChannel(channel);
  closePeerConnection(pc);
}

function disposeSession({ notifyPeer = false } = {}) {
  const currentSession = session;
  stopCountdown();

  if (!currentSession) {
    clearSensitiveDom();
    return;
  }

  currentSession.disposed = true;
  if (session === currentSession) {
    session = null;
  }

  clearSessionTimers(currentSession);

  if (notifyPeer) {
    void gracefulClose({
      channel: currentSession.channel,
      pc: currentSession.pc,
      sessionKey: currentSession.sessionKey,
      id: currentSession.id
    });
  } else {
    closeDataChannel(currentSession.channel);
    closePeerConnection(currentSession.pc);
  }

  currentSession.pc = null;
  currentSession.channel = null;
  currentSession.privateKey = null;
  currentSession.publicJwk = null;
  currentSession.peerPublicJwk = null;
  currentSession.sessionKey = null;
  currentSession.safetyCode = null;
  currentSession.shareLink = '';
  for (const message of currentSession.messages) {
    if (message && typeof message === 'object') {
      message.text = '';
    }
  }
  currentSession.messages.length = 0;

  clearSensitiveDom();
}

function returnHome() {
  navigationId += 1;
  stopCountdown();
  disposeSession({ notifyPeer: false });
  clearUrlHash();
  clearSensitiveDom();
  resetAllBusy();
  setIntent('create');
  showView('home');
}

function showEnded({
  eyebrow = 'SESSION ENDED',
  title,
  message,
  error = false,
  restartLabel = '重新生成短链接'
}) {
  stopCountdown();
  setEyebrow(endedEyebrow, eyebrow);
  endedTitle.textContent = title;
  endedMessage.textContent = message;
  endedVisual.classList.toggle('ended-visual-error', Boolean(error));
  restartButton.textContent = restartLabel;
  clearUrlHash();
  showView('ended');
}

function showError(title, message) {
  stopCountdown();
  clearUrlHash();
  $('error-title').textContent = title;
  $('error-message').textContent = message;
  showView('error');
}

function showChatWarning(message) {
  chatWarning.textContent = message;
  chatWarning.hidden = false;
}

function setupLinkHostView(candidate) {
  candidate.phase = 'awaiting-answer';
  candidate.connectViewShown = true;
  setEyebrow(connectStepLabel, 'SHORT LINK · 邀请短链接');
  setConnectTitle('邀请短链接已生成，', '发给对方。');
  connectDescription.textContent =
    '把邀请短链接发给对方。对方打开后会生成应答短链接，把应答短链接粘贴到下方即可建立加密直连。';
  connectRoleLabel.textContent = 'INVITE SHORT LINK';
  connectPanelTitle.textContent = '把邀请短链接发给对方';
  linkShareSection.hidden = false;
  answerSection.hidden = false;
  connectProgressNote.hidden = true;
  shortLinkLabel.textContent = '邀请短链接';
  shortLinkOutput.value = candidate.shareLink;
  shortLinkMeta.textContent = '压缩短链接 · 不经过 Worker，不生成二维码';
  answerInput.value = '';
  setAnswerError('');
  setAnswerBusy(false);
  destroyConnectButton.textContent = '放弃本次邀请';
  showView('connect');
  startCountdown(connectCountdown, candidate.displayExpiresAt, expireConnectSession);
}

function setupLinkGuestView(candidate) {
  candidate.phase = 'awaiting-initiator';
  candidate.connectViewShown = true;
  setEyebrow(connectStepLabel, 'SHORT LINK · 应答短链接');
  setConnectTitle('应答短链接已生成，', '发回邀请方。');
  connectDescription.textContent =
    '把应答短链接发回邀请方，并保持页面打开。对方粘贴后会自动建立点对点连接。';
  connectRoleLabel.textContent = 'ANSWER SHORT LINK';
  connectPanelTitle.textContent = '把应答短链接发回邀请方';
  linkShareSection.hidden = false;
  answerSection.hidden = true;
  connectProgressNote.hidden = false;
  connectProgressText.textContent = '把应答短链接发回邀请方，保持页面打开等待连接…';
  shortLinkLabel.textContent = '应答短链接';
  shortLinkOutput.value = candidate.shareLink;
  shortLinkMeta.textContent = '压缩短链接 · 发回邀请方后等待连接';
  destroyConnectButton.textContent = '放弃本次应答';
  showView('connect');
  startCountdown(connectCountdown, candidate.displayExpiresAt, expireConnectSession);
}

function setConnectProgress(text) {
  connectProgressNote.hidden = false;
  connectProgressText.textContent = text;
}

function startConnectionTimer(candidate) {
  if (candidate.connectionTimer !== null) {
    clearTimeout(candidate.connectionTimer);
  }
  candidate.connectionTimer = setTimeout(() => {
    candidate.connectionTimer = null;
    if (isActive(candidate) && candidate.phase !== 'chat') {
      failConnectionAttempt(candidate);
    }
  }, CONNECTION_TIMEOUT_MS);
}

function failConnectionAttempt(candidate, detail = '') {
  if (!isActive(candidate)) {
    return;
  }
  disposeSession({ notifyPeer: false });
  showEnded({
    eyebrow: 'CONNECTION FAILED',
    title: '未能建立直连。',
    message:
      detail ||
      '可能是 VPN 或防火墙拦截了 WebRTC UDP，或双方网络属于严格 NAT。请关闭 VPN、允许浏览器通过 UDP，或改到同一 Wi-Fi 后重试。',
    error: true
  });
}

function expireConnectSession() {
  const candidate = session;
  if (!isActive(candidate) || candidate.phase === 'chat') {
    return;
  }
  disposeSession({ notifyPeer: false });
  showEnded({
    eyebrow: 'SHORT LINK EXPIRED',
    title: '短链接已过期。',
    message: '本次短链接已经失效，请重新生成短链接。',
    error: false,
    restartLabel: '重新生成短链接'
  });
}

function attachChannel(candidate, channel) {
  candidate.channel = channel;

  channel.onopen = () => {
    if (isActive(candidate)) {
      void enterChat(candidate);
    }
  };

  channel.onclose = () => {
    if (!isActive(candidate)) {
      return;
    }
    if (candidate.phase === 'chat') {
      endUnexpected(candidate, {
        eyebrow: 'CONNECTION CLOSED',
        title: '连接已断开。',
        message: '对方已离开或连接已关闭，所有消息已从本页清除。',
        error: true
      });
    }
  };

  channel.onerror = () => {
    if (isActive(candidate) && candidate.phase === 'chat') {
      showChatWarning('数据通道出现异常，消息可能无法送达。');
    }
  };

  channel.onmessage = (event) => {
    void handleChannelMessage(candidate, event.data);
  };

  if (channel.readyState === 'open') {
    queueMicrotask(() => {
      if (isActive(candidate)) {
        void enterChat(candidate);
      }
    });
  }
}

function attachPeerHandlers(candidate) {
  if (!candidate.pc) {
    return;
  }

  candidate.pc.onconnectionstatechange = () => {
    if (!isActive(candidate) || !candidate.pc) {
      return;
    }

    const state = candidate.pc.connectionState;

    if (candidate.phase === 'chat') {
      if (state === 'connected') {
        if (candidate.disconnectTimer !== null) {
          clearTimeout(candidate.disconnectTimer);
          candidate.disconnectTimer = null;
        }
        chatStatusTitle.textContent = '端到端直连已建立';
        chatWarning.hidden = true;
        chatWarning.textContent = '';
      } else if (state === 'disconnected') {
        if (candidate.disconnectTimer === null) {
          showChatWarning('网络有些波动，正在等待点对点连接恢复…');
          candidate.disconnectTimer = setTimeout(() => {
            candidate.disconnectTimer = null;
            if (
              isActive(candidate) &&
              candidate.phase === 'chat' &&
              candidate.pc?.connectionState !== 'connected'
            ) {
              endUnexpected(candidate, {
                eyebrow: 'CONNECTION LOST',
                title: '连接已中断。',
                message: '无法恢复点对点连接，所有消息已从本页清除。',
                error: true
              });
            }
          }, DISCONNECT_GRACE_MS);
        }
      } else if (state === 'failed' || state === 'closed') {
        endUnexpected(candidate, {
          eyebrow: 'CONNECTION FAILED',
          title: '连接已中断。',
          message: '点对点通道已经关闭，所有消息已从本页清除。',
          error: true
        });
      }
      return;
    }

    if (candidate.phase === 'connecting' && (state === 'failed' || state === 'closed')) {
      failConnectionAttempt(candidate);
    }
  };
}

async function enterChat(candidate) {
  if (!isActive(candidate) || candidate.phase === 'chat') {
    return;
  }

  if (!candidate.sessionKey || !candidate.safetyCode) {
    failConnectionAttempt(candidate);
    return;
  }

  candidate.phase = 'chat';
  stopCountdown();
  clearSessionTimers(candidate);

  candidate.privateKey = null;
  candidate.publicJwk = null;
  candidate.peerPublicJwk = null;
  candidate.shareLink = '';

  clearSensitiveDom();
  candidate.messages.length = 0;
  safetyCodeElement.textContent = candidate.safetyCode;
  clearUrlHash();
  showView('chat');

  if (window.matchMedia('(pointer: fine)').matches) {
    setTimeout(() => {
      if (isActive(candidate) && candidate.phase === 'chat') {
        messageInput.focus();
      }
    }, 80);
  }

  try {
    await sendEncrypted(candidate, { kind: 'hello', safety: candidate.safetyCode });
  } catch {
    if (isActive(candidate) && candidate.phase === 'chat') {
      showChatWarning('加密握手校验包发送失败，请检查连接状态。');
    }
  }
}

function sendEncrypted(candidate, payload) {
  const run = async () => {
    if (!isActive(candidate)) {
      throw new Error('会话已经结束');
    }
    if (!candidate.sessionKey || candidate.channel?.readyState !== 'open') {
      throw new Error('点对点通道尚未就绪');
    }

    const encrypted = await encryptJson(
      candidate.sessionKey,
      payload,
      messageAdditionalData(candidate.id)
    );

    if (!isActive(candidate) || candidate.channel?.readyState !== 'open') {
      throw new Error('点对点通道已关闭');
    }

    candidate.channel.send(JSON.stringify(createEncryptedEnvelope(encrypted)));
  };

  const queued = candidate.sendQueue.then(run, run);
  candidate.sendQueue = queued.catch(() => undefined);
  return queued;
}

function scrollMessagesToBottom() {
  messagesContainer.scrollTop = messagesContainer.scrollHeight;
}

function renderMessage(candidate, { mine, text, at }) {
  const empty = messagesContainer.querySelector('#messages-empty');
  if (empty) {
    empty.remove();
  }

  const row = document.createElement('div');
  row.className = mine ? 'message-row mine' : 'message-row';

  const bubble = document.createElement('div');
  bubble.className = 'message-bubble';
  bubble.textContent = text;

  const time = document.createElement('span');
  time.className = 'message-time';
  time.textContent = formatTime(at);

  row.append(bubble, time);
  messagesContainer.append(row);
  candidate.messages.push({ mine, text, at });
  scrollMessagesToBottom();
}

async function handleChannelMessage(candidate, rawData) {
  if (!isActive(candidate) || typeof rawData !== 'string' || rawData.length > 400000) {
    return;
  }

  try {
    const parsedEnvelope = JSON.parse(rawData);
    if (!isEncryptedEnvelope(parsedEnvelope)) {
      throw new Error('Invalid encrypted envelope');
    }

    const plain = await decryptJson(
      candidate.sessionKey,
      { iv: parsedEnvelope.iv, data: parsedEnvelope.data },
      messageAdditionalData(candidate.id)
    );

    if (!isActive(candidate)) {
      return;
    }

    const message = validatePlainMessage(plain);

    if (message.kind === 'hello') {
      if (message.safety !== candidate.safetyCode) {
        endUnexpected(candidate, {
          eyebrow: 'SECURITY CHECK FAILED',
          title: '安全校验失败。',
          message: '双方加密校验码不一致，连接已终止，所有消息已清除。',
          error: true
        });
      }
      return;
    }

    if (message.kind === 'bye') {
      endUnexpected(candidate, {
        eyebrow: 'SESSION ENDED',
        title: '对方已结束对话。',
        message: '本次对话已关闭，所有消息和密钥已从本页清除。',
        error: false
      });
      return;
    }

    if (candidate.phase === 'chat') {
      renderMessage(candidate, {
        mine: false,
        text: message.text,
        at: message.at
      });
    }
  } catch {
    if (isActive(candidate) && candidate.phase === 'chat') {
      showChatWarning('收到一条无法验证的数据，已忽略。');
    }
  }
}

function endUnexpected(candidate, { eyebrow, title, message, error = false }) {
  if (!isActive(candidate)) {
    return;
  }
  disposeSession({ notifyPeer: false });
  showEnded({ eyebrow, title, message, error });
}

async function requestEndChat() {
  if (!isActive(session) || session.phase !== 'chat') {
    return;
  }

  const candidate = session;
  const confirmed = await askConfirm({
    title: '结束并销毁本次对话？',
    message: '所有消息、密钥和连接信息都会立即从当前页面清除，关闭后无法恢复。',
    confirmLabel: '结束并清除'
  });

  if (!confirmed || !isActive(candidate) || candidate.phase !== 'chat') {
    return;
  }

  disposeSession({ notifyPeer: true });
  showEnded({
    eyebrow: 'SESSION ENDED',
    title: '对话已结束。',
    message: '所有消息和密钥都已从当前页面清除，没有留下任何副本。',
    error: false
  });
}

function updateCharCount() {
  charCount.textContent = `${messageInput.value.length} / ${MAX_MESSAGE_LENGTH}`;
}

function autoResizeComposer() {
  messageInput.style.height = 'auto';
  messageInput.style.height = `${Math.min(messageInput.scrollHeight, 140)}px`;
}

async function handleComposerSubmit(event) {
  event.preventDefault();
  const candidate = session;

  if (!isActive(candidate) || candidate.phase !== 'chat' || candidate.sending) {
    return;
  }

  let text;
  try {
    text = normalizeMessageText(messageInput.value);
  } catch (error) {
    showChatWarning(error.message);
    return;
  }

  candidate.sending = true;
  sendButton.disabled = true;
  const at = Date.now();

  try {
    await sendEncrypted(candidate, { kind: 'message', text, at });
    if (!isActive(candidate) || candidate.phase !== 'chat') {
      return;
    }
    renderMessage(candidate, { mine: true, text, at });
    messageInput.value = '';
    messageInput.style.height = '';
    chatWarning.hidden = true;
    chatWarning.textContent = '';
    updateCharCount();
  } catch (error) {
    if (isActive(candidate) && candidate.phase === 'chat') {
      showChatWarning(`消息未发送：${humanizeError(error)}`);
    }
  } finally {
    candidate.sending = false;
    if (isActive(candidate) && candidate.phase === 'chat') {
      sendButton.disabled = false;
      messageInput.focus();
    }
  }
}

async function createLinkSession() {
  if (isAnyBusy()) {
    return;
  }

  navigationId += 1;
  const requestId = navigationId;
  stopCountdown();
  disposeSession({ notifyPeer: false });
  clearUrlHash();
  clearSensitiveDom();
  setCreateLinkError('');
  setCreateLinkBusy(true);

  let candidate = null;
  try {
    const ttlMs = getSelectedTtlMs();
    const expiresAt = Date.now() + ttlMs;
    candidate = createSession({
      role: 'initiator',
      id: randomToken(12),
      expiresAt,
      displayExpiresAt: expiresAt
    });
    session = candidate;

    const keyPair = await createEcdhKeyPair();
    if (!isActive(candidate) || requestId !== navigationId) {
      return;
    }
    candidate.privateKey = keyPair.privateKey;
    candidate.publicJwk = keyPair.publicJwk;

    const peer = await createOfferPeer({ iceServers: ICE_SERVERS });
    if (!isActive(candidate) || requestId !== navigationId) {
      closeDataChannel(peer.dataChannel);
      closePeerConnection(peer.pc);
      return;
    }
    candidate.pc = peer.pc;
    attachPeerHandlers(candidate);
    attachChannel(candidate, peer.dataChannel);

    const payload = createInvitePayload({
      id: candidate.id,
      exp: candidate.expiresAt,
      sdp: peer.sdp,
      pub: candidate.publicJwk
    });
    const code = await encodeSignal(payload);
    if (!isActive(candidate) || requestId !== navigationId) {
      return;
    }

    candidate.shareLink = buildShareUrl(window.location.href, 'invite', code);
    setupLinkHostView(candidate);
  } catch (error) {
    if (requestId !== navigationId) {
      return;
    }
    if (isActive(candidate)) {
      disposeSession({ notifyPeer: false });
    }
    setCreateLinkError(humanizeError(error));
    showView('home');
  } finally {
    if (requestId === navigationId) {
      setCreateLinkBusy(false);
    }
  }
}

async function acceptLinkInvite(code, { fromHash = false } = {}) {
  if (isAnyBusy()) {
    return;
  }

  setJoinLinkBusy(true);
  let candidate = null;
  try {
    const rawPayload = await decodeSignal(code);
    if (rawPayload?.t === 'answer') {
      throw new SignalValidationError(
        'WRONG_SIGNAL_TYPE',
        '这是应答短链接，请回到发起方页面粘贴。'
      );
    }
    const invite = validateInvitePayload(rawPayload);

    navigationId += 1;
    const requestId = navigationId;
    disposeSession({ notifyPeer: false });
    clearUrlHash();

    candidate = createSession({
      role: 'receiver',
      id: invite.id,
      expiresAt: invite.exp,
      displayExpiresAt: invite.exp
    });
    session = candidate;

    const keyPair = await createEcdhKeyPair();
    if (!isActive(candidate) || requestId !== navigationId) {
      return;
    }
    candidate.privateKey = keyPair.privateKey;
    candidate.publicJwk = keyPair.publicJwk;
    candidate.sessionKey = await deriveSessionKey(
      candidate.privateKey,
      invite.pub,
      candidate.id
    );
    candidate.safetyCode = await deriveSafetyCode(
      invite.pub,
      candidate.publicJwk,
      candidate.id
    );
    if (!isActive(candidate) || requestId !== navigationId) {
      return;
    }

    const peer = await createAnswerPeer({
      offerSdp: invite.sdp,
      iceServers: ICE_SERVERS,
      onDataChannel: (channel) => {
        if (isActive(candidate)) {
          attachChannel(candidate, channel);
        } else {
          closeDataChannel(channel);
        }
      }
    });
    if (!isActive(candidate) || requestId !== navigationId) {
      closePeerConnection(peer.pc);
      return;
    }

    candidate.pc = peer.pc;
    attachPeerHandlers(candidate);

    const payload = createAnswerPayload({
      id: candidate.id,
      exp: candidate.expiresAt,
      sdp: peer.sdp,
      pub: candidate.publicJwk
    });
    const answerCode = await encodeSignal(payload);
    if (!isActive(candidate) || requestId !== navigationId) {
      return;
    }

    candidate.shareLink = buildShareUrl(window.location.href, 'answer', answerCode);
    setupLinkGuestView(candidate);
  } catch (error) {
    if (fromHash) {
      if (isActive(candidate)) {
        disposeSession({ notifyPeer: false });
      }
      showError('短链接无法使用。', humanizeError(error));
    } else {
      if (isActive(candidate)) {
        disposeSession({ notifyPeer: false });
      }
      setJoinLinkError(humanizeError(error));
    }
  } finally {
    setJoinLinkBusy(false);
  }
}

async function handleJoinLinkSubmit(event) {
  event.preventDefault();
  if (isAnyBusy()) {
    return;
  }

  const extracted = extractSignalCode(joinLinkInput.value);
  if (!extracted) {
    setJoinLinkError('请粘贴对方发来的邀请短链接。');
    joinLinkInput.focus();
    return;
  }
  if (extracted.kind === 'answer') {
    setJoinLinkError('这是应答短链接，请回到发起方页面粘贴。');
    return;
  }

  setJoinLinkError('');
  await acceptLinkInvite(extracted.code);
}

async function handleAnswerSubmit(event) {
  event.preventDefault();
  const candidate = session;
  if (
    !isActive(candidate) ||
    candidate.role !== 'initiator' ||
    candidate.phase !== 'awaiting-answer' ||
    answerBusy
  ) {
    return;
  }

  const extracted = extractSignalCode(answerInput.value);
  if (!extracted) {
    setAnswerError('请粘贴对方发回的应答短链接。');
    answerInput.focus();
    return;
  }
  if (extracted.kind === 'invite') {
    setAnswerError('这是邀请短链接，不是应答短链接。');
    return;
  }

  setAnswerError('');
  setAnswerBusy(true);
  try {
    const rawPayload = await decodeSignal(extracted.code);
    const answer = validateAnswerPayload(rawPayload, {
      inviteId: candidate.id,
      expiresAt: candidate.expiresAt
    });
    if (!isActive(candidate) || candidate.phase !== 'awaiting-answer') {
      return;
    }

    candidate.phase = 'connecting';
    candidate.peerPublicJwk = answer.pub;
    candidate.sessionKey = await deriveSessionKey(
      candidate.privateKey,
      candidate.peerPublicJwk,
      candidate.id
    );
    candidate.safetyCode = await deriveSafetyCode(
      candidate.publicJwk,
      candidate.peerPublicJwk,
      candidate.id
    );
    if (!isActive(candidate) || candidate.phase !== 'connecting') {
      return;
    }

    startConnectionTimer(candidate);
    await applyAnswer(candidate.pc, answer.sdp);
    if (!isActive(candidate)) {
      return;
    }
    answerSection.hidden = true;
    setConnectProgress('应答已接收，正在建立点对点连接…');
  } catch (error) {
    if (!isActive(candidate)) {
      return;
    }
    if (candidate.phase === 'connecting') {
      failConnectionAttempt(candidate, humanizeError(error));
      return;
    }
    setAnswerError(humanizeError(error));
  } finally {
    setAnswerBusy(false);
  }
}

function handleLocationChange() {
  const parsed = parseHashSignal(window.location.hash);
  if (!parsed) {
    clearUrlHash();
    return;
  }

  const currentUrl = window.location.href;
  clearUrlHash();

  if (parsed.kind === 'invite') {
    void acceptLinkInvite(parsed.code, { fromHash: true });
    return;
  }

  const answerLink = buildShareUrl(currentUrl, 'answer', parsed.code);
  setIntent('join');
  showView('home');
  joinLinkInput.value = answerLink;
  setJoinLinkError('这是应答短链接。请复制后回到创建邀请的页面，粘贴到等待页的应答输入框。');
  joinLinkInput.focus();
  joinLinkInput.select();
}

async function destroyConnect() {
  if (!isActive(session) || session.phase === 'chat') {
    return;
  }

  const candidate = session;
  const isHost = candidate.role === 'initiator';
  const noun = '短链接';
  const confirmed = await askConfirm({
    title: isHost ? `放弃本次${noun}邀请？` : `取消本次${noun}连接？`,
    message: '当前连接信息和临时密钥会立即清除，对方无法继续连接。',
    confirmLabel: '确认放弃'
  });

  if (!confirmed || !isActive(candidate) || candidate.phase === 'chat') {
    return;
  }

  disposeSession({ notifyPeer: false });
  showEnded({
    eyebrow: 'SHORT LINK ENDED',
    title: isHost ? `${noun}已取消。` : '连接已取消。',
    message: isHost
      ? `本次${noun}已经失效，对方无法继续连接。`
      : `本次${noun}连接已经取消。`,
    error: false,
    restartLabel: '重新生成短链接'
  });
}

async function handleBrandClick() {
  if (!session) {
    returnHome();
    return;
  }

  const isChat = session.phase === 'chat';
  const confirmed = await askConfirm({
    title: isChat ? '结束对话并返回首页？' : '放弃当前连接并返回首页？',
    message: isChat
      ? '当前消息、密钥与连接会立即清除，对方也会看到会话已结束。'
      : '当前连接信息和临时密钥会立即失效，无法恢复。',
    confirmLabel: isChat ? '结束并返回' : '放弃并返回'
  });

  if (confirmed) {
    disposeSession({ notifyPeer: isChat });
    returnHome();
  }
}

function wipeForUnload() {
  navigationId += 1;
  stopCountdown();
  if (!session) {
    return;
  }

  const candidate = session;
  session = null;
  candidate.disposed = true;
  clearSessionTimers(candidate);
  closeDataChannel(candidate.channel);
  closePeerConnection(candidate.pc);
  candidate.pc = null;
  candidate.channel = null;
  candidate.privateKey = null;
  candidate.publicJwk = null;
  candidate.peerPublicJwk = null;
  candidate.sessionKey = null;
  candidate.safetyCode = null;
  candidate.shareLink = '';
  if (Array.isArray(candidate.messages)) {
    for (const message of candidate.messages) {
      if (message && typeof message === 'object') {
        message.text = '';
      }
    }
    candidate.messages.length = 0;
  }
}

function initialize() {
  resetAllBusy();
  resetChatDom();
  clearSensitiveDom();
  setIntent('create');
  showView('home');
  handleLocationChange();
}

brandHome.addEventListener('click', () => {
  void handleBrandClick();
});

intentCreateTab?.addEventListener('click', () => {
  if (isAnyBusy()) {
    return;
  }
  setIntent('create');
});

intentJoinTab?.addEventListener('click', () => {
  if (isAnyBusy()) {
    return;
  }
  setIntent('join');
});

createLinkButton.addEventListener('click', () => {
  void createLinkSession();
});

joinLinkForm.addEventListener('submit', (event) => {
  void handleJoinLinkSubmit(event);
});

answerForm.addEventListener('submit', (event) => {
  void handleAnswerSubmit(event);
});

copyLinkButton.addEventListener('click', () => {
  if (!isActive(session) || !session.shareLink) {
    return;
  }
  void copyText(session.shareLink, '短链接已复制').then((copied) => {
    if (copied) {
      showCopiedState(copyLinkButton);
    }
  });
});

shortLinkOutput.addEventListener('focus', () => {
  shortLinkOutput.select();
});

destroyConnectButton.addEventListener('click', () => {
  void destroyConnect();
});

$('btn-ended-home').addEventListener('click', returnHome);
$('btn-error-home').addEventListener('click', returnHome);

restartButton.addEventListener('click', () => {
  returnHome();
  void createLinkSession();
});

$('btn-end-chat').addEventListener('click', () => {
  void requestEndChat();
});

composer.addEventListener('submit', (event) => {
  void handleComposerSubmit(event);
});

messageInput.addEventListener('input', () => {
  autoResizeComposer();
  updateCharCount();
});

messageInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    if (!sendButton.disabled) {
      composer.requestSubmit();
    }
  }
});

window.addEventListener('pagehide', wipeForUnload);
window.addEventListener('hashchange', handleLocationChange);
window.addEventListener('pageshow', (event) => {
  if (event.persisted) {
    returnHome();
  }
});

document.querySelectorAll('[data-open-help]').forEach((button) => {
  button.addEventListener('click', () => {
    if (helpDialog && !helpDialog.open) {
      helpDialog.showModal();
    }
  });
});

helpDialog?.addEventListener('click', (event) => {
  if (event.target === helpDialog) {
    helpDialog.close();
  }
});

initialize();
