export const PROTOCOL_VERSION = 1;
export const APP_VERSION = '1.0.0';

export const DEFAULT_INVITE_TTL_MS = 5 * 60 * 1000;
export const MIN_INVITE_TTL_MS = 60 * 1000;
export const MAX_INVITE_TTL_MS = 15 * 60 * 1000;

/**
 * 短链接连接需要等待候选地址收集完成。跨网络时 STUN 可能需要更久，
 * 因此相比纯局域网配置适当放宽超时。
 */
export const ICE_GATHERING_TIMEOUT_MS = 12000;
export const CONNECTION_TIMEOUT_MS = 30000;
export const DISCONNECT_GRACE_MS = 5000;

export const MAX_MESSAGE_LENGTH = 2000;
export const MAX_SIGNAL_CODE_LENGTH = 50000;

export const DATA_CHANNEL_LABEL = 'ephemeral-chat';

/**
 * 本项目只使用免费公共 STUN 发现地址，不配置任何 TURN 中继，因此不会产生
 * TURN 流量费用。同一局域网连接仍会优先使用本地候选，不依赖这些服务器。
 */
const PUBLIC_STUN_URLS = Object.freeze([
  'stun:stun.cloudflare.com:3478',
  'stun:stun.l.google.com:19302'
]);

const previewHostname =
  typeof window !== 'undefined' ? window.location.hostname : '';
const isLocalPreview =
  previewHostname === '127.0.0.1' ||
  previewHostname === 'localhost' ||
  previewHostname === '::1';

/**
 * 独立的 Cloudflare Worker，只提供一次性密钥分享 API：
 * 只收发客户端加密后的密文与编号。
 * 解密密钥始终留在链接的 # 片段中，不会出现在请求里。
 * 本地预览时连接 `npm run worker:dev` 启动的 127.0.0.1:8787。
 */
export const SECRET_API_BASE = isLocalPreview
  ? 'http://127.0.0.1:8787/api/secrets'
  : 'https://meiyanyuan-api.302733788.workers.dev/api/secrets';

export const ICE_SERVERS = Object.freeze([{ urls: PUBLIC_STUN_URLS }]);

/**
 * 协议域分隔标签。项目多次改名后保持旧值，确保改名前的分享链接和连接信息仍可互操作。
 */
export const CRYPTO_CONTEXT = 'p2p-ephemeral-chat:v1';
