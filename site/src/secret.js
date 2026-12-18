import { SECRET_API_BASE } from './config.js';
import {
  DEFAULT_SECRET_TTL_SECONDS,
  SECRET_PLAINTEXT_MAX_BYTES,
  SecretApiError,
  buildSecretFragment,
  consumeSecret,
  decryptSecret,
  encryptSecret,
  generateSecretId,
  generateSecretKey,
  isSupportedSecretTtl,
  parseSecretFragment,
  publishSecret,
  revokeSecret
} from './secretshare.js';

const textEncoder = new TextEncoder();
const MAX_PUBLISH_ATTEMPTS = 3;
const DEFAULT_CREATE_LABEL = '生成一次性链接';
const DEFAULT_OPEN_LABEL = '打开并查看（仅一次）';

const VIEW_TITLES = Object.freeze({
  create: '一次性密钥分享 · 没眼缘',
  created: '一次性链接已生成 · 没眼缘',
  open: '有一条密钥等你开启 · 没眼缘',
  reveal: '已开启 · 一次性密钥 · 没眼缘',
  gone: '密钥已失效 · 没眼缘',
  done: '已清除 · 没眼缘'
});

const viewElements = {
  create: document.getElementById('secret-create-view'),
  created: document.getElementById('secret-created-view'),
  open: document.getElementById('secret-open-view'),
  reveal: document.getElementById('secret-reveal-view'),
  gone: document.getElementById('secret-gone-view'),
  done: document.getElementById('secret-done-view')
};

const mainElement = document.getElementById('secretMain');
const toastElement = document.getElementById('toast');
const createForm = document.getElementById('secret-create-form');
const secretInput = document.getElementById('secret-input');
const byteCount = document.getElementById('secret-byte-count');
const createError = document.getElementById('secret-create-error');
const createButton = document.getElementById('btn-secret-create');
const createButtonLabel = document.getElementById('btn-secret-create-label');

const linkOutput = document.getElementById('secret-link-output');
const createdMeta = document.getElementById('secret-created-meta');
const countdownElement = document.getElementById('secret-countdown');
const copyLinkButton = document.getElementById('btn-secret-copy');
const revokeButton = document.getElementById('btn-secret-revoke');
const againButton = document.getElementById('btn-secret-again');

const openButton = document.getElementById('btn-secret-open');
const openButtonLabel = document.getElementById('btn-secret-open-label');
const openError = document.getElementById('secret-open-error');

const secretValue = document.getElementById('secret-value');
const valueMeta = document.getElementById('secret-value-meta');
const copyValueButton = document.getElementById('btn-secret-value-copy');
const clearButton = document.getElementById('btn-secret-clear');

const goneTitle = document.getElementById('secret-gone-title');
const goneMessage = document.getElementById('secret-gone-message');

const revokeDialog = document.getElementById('secret-revoke-dialog');
const revokeCancelButton = document.getElementById('secret-revoke-cancel');
const revokeConfirmButton = document.getElementById('secret-revoke-confirm');

let activeView = null;
let pendingSecret = null;
let activeShare = null;
let countdownTimer = null;
let toastTimer = null;
let creating = false;
let opening = false;
let revoking = false;

function showView(name, { focus = true } = {}) {
  if (!viewElements[name]) {
    return;
  }
  activeView = name;
  for (const [key, element] of Object.entries(viewElements)) {
    element.hidden = key !== name;
  }
  document.title = VIEW_TITLES[name] || VIEW_TITLES.create;
  if (focus) {
    try {
      mainElement.focus({ preventScroll: true });
    } catch {
      mainElement.focus();
    }
    try {
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
    } catch {
      window.scrollTo(0, 0);
    }
  }
}

function showToast(message, duration = 2800) {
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

function showError(element, message) {
  element.textContent = message;
  element.hidden = false;
}

function hideError(element) {
  element.textContent = '';
  element.hidden = true;
}

function humanizeError(error) {
  if (error instanceof SecretApiError) {
    return error.message;
  }
  if (error?.name === 'NotAllowedError') {
    return '浏览器拒绝了当前操作，请检查权限后重试';
  }
  if (error?.name === 'NotSupportedError') {
    return '当前浏览器不支持所需的加密功能';
  }
  return error?.message || '发生未知错误，请重试';
}

function clearUrlFragment() {
  if (window.location.hash) {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
  }
}

function setCreateBusy(busy, label = DEFAULT_CREATE_LABEL) {
  createButton.disabled = busy;
  createButtonLabel.textContent = busy ? label : DEFAULT_CREATE_LABEL;
}

function setOpenBusy(busy, label = DEFAULT_OPEN_LABEL) {
  openButton.disabled = busy;
  openButtonLabel.textContent = busy ? label : DEFAULT_OPEN_LABEL;
}

function stopCountdown() {
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function formatCountdown(remainingMs) {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const days = Math.floor(totalSeconds / 86400);
  const hours = Math.floor((totalSeconds % 86400) / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const two = (value) => String(value).padStart(2, '0');
  if (days > 0) {
    return `${days} 天 ${two(hours)}:${two(minutes)}:${two(seconds)}`;
  }
  if (hours > 0) {
    return `${two(hours)}:${two(minutes)}:${two(seconds)}`;
  }
  return `${two(minutes)}:${two(seconds)}`;
}

function expireShareView() {
  stopCountdown();
  activeShare = null;
  countdownElement.textContent = '已过期';
  createdMeta.textContent = '这条链接已过期，未读取的密文已被自动清理。';
  copyLinkButton.hidden = true;
  revokeButton.hidden = true;
  againButton.hidden = false;
}

function updateShareCountdown() {
  if (!activeShare) {
    return;
  }
  const remaining = activeShare.expiresAt - Date.now();
  if (remaining <= 0) {
    expireShareView();
    return;
  }
  const text = formatCountdown(remaining);
  countdownElement.textContent = text;
  createdMeta.textContent = `剩余有效期 ${text} · 仅可查看一次`;
}

function restoreCopyButton(button) {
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

function flashCopied(button, label = '已复制') {
  if (!button) {
    return;
  }
  clearTimeout(Number(button.dataset.copyTimer) || 0);
  if (!button.dataset.copyLabel) {
    button.dataset.copyLabel = button.textContent.trim();
  }
  button.textContent = label;
  button.classList.add('is-copied');
  button.dataset.copyTimer = String(
    setTimeout(() => {
      if (button.dataset.copyLabel) {
        button.textContent = button.dataset.copyLabel;
      }
      button.classList.remove('is-copied');
      delete button.dataset.copyLabel;
      delete button.dataset.copyTimer;
    }, 1800)
  );
}

async function copyToClipboard(text, successMessage) {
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
  }
  showToast('复制失败，请手动选中文本复制');
  return false;
}

function updateByteCount() {
  const bytes = textEncoder.encode(secretInput.value).length;
  byteCount.textContent = `${bytes} / ${SECRET_PLAINTEXT_MAX_BYTES} 字节`;
  const over = bytes > SECRET_PLAINTEXT_MAX_BYTES;
  byteCount.classList.toggle('is-over', over);
  byteCount.setAttribute('aria-label', over ? `已输入 ${bytes} 字节，超出上限` : `已输入 ${bytes} 字节`);
}

function selectedTtlSeconds() {
  const checked = document.querySelector('input[name="secret-ttl"]:checked');
  const value = Number(checked?.value);
  return isSupportedSecretTtl(value) ? value : DEFAULT_SECRET_TTL_SECONDS;
}

function resetToCreate({ focus = true } = {}) {
  stopCountdown();
  activeShare = null;
  pendingSecret = null;
  opening = false;
  linkOutput.value = '';
  copyLinkButton.hidden = false;
  copyLinkButton.disabled = false;
  revokeButton.hidden = false;
  revokeButton.disabled = false;
  againButton.hidden = true;
  restoreCopyButton(copyLinkButton);
  createdMeta.textContent = '';
  countdownElement.textContent = '--:--';
  hideError(createError);
  setCreateBusy(false);
  setOpenBusy(false);
  hideError(openError);
  updateByteCount();
  showView('create', { focus });
}

function showCreatedView(id, key, expiresAt) {
  stopCountdown();
  activeShare = { id, key, expiresAt };
  const shareUrl = `${window.location.origin}${window.location.pathname}#${buildSecretFragment(id, key)}`;
  linkOutput.value = shareUrl;
  copyLinkButton.hidden = false;
  copyLinkButton.disabled = false;
  revokeButton.hidden = false;
  revokeButton.disabled = false;
  againButton.hidden = true;
  restoreCopyButton(copyLinkButton);
  updateShareCountdown();
  if (activeShare) {
    countdownTimer = setInterval(updateShareCountdown, 500);
  }
  showView('created');
  copyLinkButton.focus({ preventScroll: true });
}

async function handleCreateSubmit(event) {
  event.preventDefault();
  if (creating) {
    return;
  }
  hideError(createError);

  const plaintext = secretInput.value;
  const byteLength = textEncoder.encode(plaintext).length;
  if (plaintext.trim().length === 0) {
    showError(createError, '请先输入要分享的密钥内容。');
    secretInput.focus();
    return;
  }
  if (byteLength > SECRET_PLAINTEXT_MAX_BYTES) {
    showError(
      createError,
      `当前内容为 ${byteLength} 字节，超过 ${SECRET_PLAINTEXT_MAX_BYTES} 字节上限，请缩短后再试。`
    );
    secretInput.focus();
    return;
  }

  creating = true;
  setCreateBusy(true, '正在加密并封存…');
  let lastError = null;
  try {
    const ttlSeconds = selectedTtlSeconds();
    for (let attempt = 0; attempt < MAX_PUBLISH_ATTEMPTS; attempt += 1) {
      const id = generateSecretId();
      const key = generateSecretKey();
      const envelope = await encryptSecret(plaintext, key, id);
      try {
        const { expiresAt } = await publishSecret(SECRET_API_BASE, {
          id,
          ...envelope,
          ttlSeconds
        });
        // 明文只保留到这一刻；成功后立即清空输入框，页面上不再有原文。
        secretInput.value = '';
        updateByteCount();
        creating = false;
        setCreateBusy(false);
        showCreatedView(id, key, expiresAt);
        return;
      } catch (error) {
        if (error instanceof SecretApiError && error.code === 'SECRET_ID_CONFLICT') {
          lastError = error;
          continue;
        }
        throw error;
      }
    }
    throw lastError || new SecretApiError('生成链接失败，请重试');
  } catch (error) {
    showError(createError, humanizeError(error));
  } finally {
    creating = false;
    setCreateBusy(false);
  }
}

async function handleRevoke() {
  if (!activeShare || revoking) {
    return;
  }
  revoking = true;
  revokeConfirmButton.disabled = true;
  revokeConfirmButton.textContent = '正在作废…';
  try {
    await revokeSecret(SECRET_API_BASE, activeShare.id);
    revokeDialog.close();
    resetToCreate();
    showToast('链接已作废，服务器上的密文已删除');
  } catch (error) {
    revokeDialog.close();
    showToast(humanizeError(error));
  } finally {
    revoking = false;
    revokeConfirmButton.disabled = false;
    revokeConfirmButton.textContent = '确认作废';
  }
}

function showGone(title = '这条密钥已失效。', message = '它可能已经被查看、过期，或由分享者作废。一次性链接不会保留第二份副本。') {
  goneTitle.textContent = title;
  goneMessage.textContent = message;
  stopCountdown();
  pendingSecret = null;
  showView('gone');
}

function resizeSecretValue() {
  secretValue.style.height = 'auto';
  const height = Math.max(118, Math.min(380, secretValue.scrollHeight + 4));
  secretValue.style.height = `${height}px`;
}

function showRevealed(plaintext) {
  secretValue.value = plaintext;
  valueMeta.textContent = `已解密 · ${textEncoder.encode(plaintext).length} 字节`;
  restoreCopyButton(copyValueButton);
  showView('reveal');
  resizeSecretValue();
  copyValueButton.focus({ preventScroll: true });
}

async function handleOpen() {
  if (!pendingSecret || opening) {
    return;
  }
  opening = true;
  hideError(openError);
  setOpenBusy(true, '正在读取并销毁密文…');

  const { id, key } = pendingSecret;
  let envelope;
  try {
    envelope = await consumeSecret(SECRET_API_BASE, id);
  } catch (error) {
    opening = false;
    setOpenBusy(false);
    if (error instanceof SecretApiError && error.code === 'SECRET_UNAVAILABLE') {
      clearUrlFragment();
      showGone();
      return;
    }
    showError(
      openError,
      `${humanizeError(error)}。密文可能尚未被读取，请检查网络后再点一次。`
    );
    return;
  }

  // 服务端已经删除密文。立刻把解密密钥从地址栏和历史记录里拿掉，
  // 之后无论解密是否成功，这个链接都不再包含任何密钥材料。
  pendingSecret = null;
  clearUrlFragment();
  try {
    const plaintext = await decryptSecret(envelope, key, id);
    showRevealed(plaintext);
  } catch (error) {
    opening = false;
    setOpenBusy(false);
    showGone(
      '密钥无法解密。',
      `${humanizeError(error)}。服务器上的密文已经销毁，请让分享者重新生成一条。`
    );
    return;
  }
  opening = false;
  setOpenBusy(false);
}

function wipeRevealed() {
  secretValue.value = '';
  secretValue.style.height = '';
  valueMeta.textContent = '已清除';
  restoreCopyButton(copyValueButton);
}

function showDone() {
  wipeRevealed();
  pendingSecret = null;
  stopCountdown();
  showView('done');
}

function init() {
  updateByteCount();
  secretInput.addEventListener('input', () => {
    updateByteCount();
    if (!createError.hidden) {
      hideError(createError);
    }
  });
  createForm.addEventListener('submit', handleCreateSubmit);

  copyLinkButton.addEventListener('click', async () => {
    if (!linkOutput.value) {
      return;
    }
    if (await copyToClipboard(linkOutput.value, '链接已复制，发给对方即可')) {
      flashCopied(copyLinkButton, '链接已复制');
    }
  });

  revokeButton.addEventListener('click', () => {
    if (!activeShare) {
      return;
    }
    if (typeof revokeDialog.showModal === 'function') {
      revokeDialog.showModal();
    } else if (window.confirm('作废后，对方将无法再打开这条链接，且无法恢复。确认作废？')) {
      void handleRevoke();
    }
  });
  revokeCancelButton.addEventListener('click', () => revokeDialog.close());
  revokeConfirmButton.addEventListener('click', () => {
    void handleRevoke();
  });

  againButton.addEventListener('click', () => resetToCreate());

  openButton.addEventListener('click', () => {
    void handleOpen();
  });

  copyValueButton.addEventListener('click', async () => {
    if (!secretValue.value) {
      return;
    }
    if (await copyToClipboard(secretValue.value, '密钥已复制，请妥善保存')) {
      flashCopied(copyValueButton, '密钥已复制');
    }
  });

  clearButton.addEventListener('click', () => {
    showDone();
    showToast('密钥内容已从当前页面清除');
  });

  // 返回/前进可能从 bfcache 恢复含明文的 DOM；离开页面时先清除，
  // 这样后退回来也只会看到“已清除”的页面。
  window.addEventListener('pagehide', () => {
    if (activeView === 'reveal') {
      wipeRevealed();
      showView('done', { focus: false });
    }
  });

  const fragment = parseSecretFragment(window.location.hash);
  if (fragment.status === 'ok') {
    pendingSecret = { id: fragment.id, key: fragment.key };
    showView('open', { focus: false });
    return;
  }
  if (fragment.status === 'invalid') {
    showGone(
      '无法识别这条链接。',
      '链接可能没有完整复制，或格式已经变化。请让分享者重新生成一条一次性密钥。'
    );
    return;
  }
  resetToCreate({ focus: false });
}

init();
