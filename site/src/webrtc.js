import {
  DATA_CHANNEL_LABEL,
  ICE_GATHERING_TIMEOUT_MS,
  ICE_SERVERS
} from './config.js';

export function assertWebRtcSupport() {
  if (typeof RTCPeerConnection !== 'function') {
    throw new Error('当前浏览器不支持 WebRTC，请使用新版 Chrome、Edge、Firefox 或 Safari');
  }
}

export function waitForIceGathering(pc, timeoutMs = ICE_GATHERING_TIMEOUT_MS) {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === 'complete') {
      resolve();
      return;
    }

    let settled = false;
    let timer = null;

    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
      }
      pc.removeEventListener('icegatheringstatechange', handleStateChange);
      pc.removeEventListener('icecandidate', handleCandidate);
      resolve();
    };

    const handleStateChange = () => {
      if (pc.iceGatheringState === 'complete') {
        finish();
      }
    };

    const handleCandidate = (event) => {
      if (!event.candidate && pc.iceGatheringState === 'complete') {
        finish();
      }
    };

    pc.addEventListener('icegatheringstatechange', handleStateChange);
    pc.addEventListener('icecandidate', handleCandidate);
    timer = setTimeout(finish, timeoutMs);
  });
}

export async function createOfferPeer({
  iceServers = ICE_SERVERS,
  timeoutMs = ICE_GATHERING_TIMEOUT_MS
} = {}) {
  assertWebRtcSupport();
  const pc = new RTCPeerConnection({ iceServers });
  const dataChannel = pc.createDataChannel(DATA_CHANNEL_LABEL, { ordered: true });

  try {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, timeoutMs);
    return { pc, dataChannel, sdp: pc.localDescription?.sdp || '' };
  } catch (error) {
    closePeerConnection(pc);
    throw error;
  }
}

export async function createAnswerPeer({
  offerSdp,
  onDataChannel,
  iceServers = ICE_SERVERS,
  timeoutMs = ICE_GATHERING_TIMEOUT_MS
}) {
  assertWebRtcSupport();
  const pc = new RTCPeerConnection({ iceServers });

  if (typeof onDataChannel === 'function') {
    pc.addEventListener('datachannel', (event) => onDataChannel(event.channel));
  }

  try {
    await pc.setRemoteDescription({ type: 'offer', sdp: offerSdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await waitForIceGathering(pc, timeoutMs);
    return { pc, sdp: pc.localDescription?.sdp || '' };
  } catch (error) {
    closePeerConnection(pc);
    throw error;
  }
}

export function applyAnswer(pc, answerSdp) {
  return pc.setRemoteDescription({ type: 'answer', sdp: answerSdp });
}

export function closePeerConnection(pc) {
  if (!pc) {
    return;
  }

  try {
    pc.onconnectionstatechange = null;
    pc.ondatachannel = null;
    pc.close();
  } catch {
    // The connection may already be closed.
  }
}

export function closeDataChannel(channel) {
  if (!channel) {
    return;
  }

  try {
    channel.onopen = null;
    channel.onclose = null;
    channel.onerror = null;
    channel.onmessage = null;
    channel.close();
  } catch {
    // The channel may already be closed.
  }
}
