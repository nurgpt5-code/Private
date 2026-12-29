'use strict';

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

function parseCliArg(prefix) {
  const found = process.argv.slice(2).find((a) => a.startsWith(prefix));
  return found ? found.slice(prefix.length) : null;
}

const PORT = Number(
  process.env.PORT ||
  parseCliArg('--port=') ||
  (process.argv[2] && /^\d+$/.test(process.argv[2]) ? process.argv[2] : 8765)
);
const ACCESS_KEY = String(process.env.ACCESS_KEY || parseCliArg('--key=') || '').trim();
const VIEWER_HTML_PATH = path.join(__dirname, 'viewer.html');
const TIMEOUT_MS = 8000;
const MJPEG_TIMEOUT_MS = 6000;
const MAX_CANDIDATES = 200;
const MJPEG_BOUNDARY = 'lan_screen_cast_frame';

const state = {
  tunnelUrl: String(process.env.TUNNEL_URL || '').trim() || null,

  // WebRTC (Chrome extension) signaling state
  viewerId: null,
  viewerSeenAt: 0,
  senderSessionId: null,
  senderSeenAt: 0,
  senderIp: null,
  serverLanIpForSender: null,
  offer: null,
  answer: null,
  senderCandidates: [],
  viewerCandidates: [],
  nextCandId: 1,

  // MJPEG / HTTPS relay stream state (standalone app OR Chrome extension CGNAT fallback)
  mjpegSessionId: null,
  mjpegSeenAt: 0,
  mjpegSenderIp: null,
  mjpegSource: 'standalone',
  mjpegFrame: null,
  mjpegFrameId: 0,
  mjpegClients: new Set(),
  mjpegWindowFrames: 0,
  mjpegWindowBytes: 0,
  mjpegWindowStart: Date.now(),
  mjpegFps: 0,
  mjpegMbps: 0
};

function cleanIp(addr) {
  if (!addr) return null;
  let ip = String(addr).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip;
}

function isIpv4(ip) {
  return typeof ip === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip);
}

function isPrivateIp(ip) {
  if (!isIpv4(ip)) return false;
  if (ip === '127.0.0.1' || ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    return second >= 16 && second <= 31;
  }
  return false;
}

function isProxiedRequest(req) {
  return Boolean(
    req.headers['cf-connecting-ip'] ||
    req.headers['x-forwarded-for'] ||
    req.headers['x-real-ip']
  );
}

function isDirectLocalhost(req) {
  const ip = cleanIp(req.socket.remoteAddress);
  if (ip !== '127.0.0.1') return false;
  if (isProxiedRequest(req)) return false;
  const host = String(req.headers.host || '').toLowerCase();
  return host === 'localhost' || host.startsWith('localhost:') || host === '127.0.0.1' || host.startsWith('127.0.0.1:');
}

function getRequestKey(req, parsedUrl) {
  const hdr = req.headers['x-access-key'];
  if (typeof hdr === 'string' && hdr.trim()) return hdr.trim();
  const q = parsedUrl.searchParams.get('key');
  if (q && q.trim()) return q.trim();
  return '';
}

function isAuthorized(req, parsedUrl) {
  if (!ACCESS_KEY) return true;
  if (isDirectLocalhost(req)) return true;
  return getRequestKey(req, parsedUrl) === ACCESS_KEY;
}

function getLanIps() {
  const ifaces = os.networkInterfaces();
  const list = [];
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    const lower = name.toLowerCase();
    const isVirtual = /vethernet|wsl|docker|virtualbox|vmware|hyper-v|loopback|tailscale|zerotier/.test(lower);
    for (const a of addrs) {
      if (a.family === 'IPv4' && !a.internal && !a.address.startsWith('169.254.')) {
        let score = 0;
        if (!isVirtual) score += 100;
        if (a.address.startsWith('192.168.')) score += 30;
        else if (a.address.startsWith('10.')) score += 20;
        else if (a.address.startsWith('172.')) score += 10;
        list.push({ ip: a.address, name, score });
      }
    }
  }
  list.sort((a, b) => b.score - a.score);
  return list.map((x) => x.ip);
}

function synthesizeIpv4Candidate(candidateObj, ipv4) {
  if (!candidateObj || typeof candidateObj.candidate !== 'string' || !isIpv4(ipv4)) {
    return null;
  }
  const mdnsRegex = /\b[0-9a-zA-Z-]+\.local\b/i;
  if (!mdnsRegex.test(candidateObj.candidate)) {
    return null;
  }
  let rewritten = candidateObj.candidate.replace(mdnsRegex, ipv4);
  rewritten = rewritten.replace(/^candidate:(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+/, (_, found, comp, proto, prio) => {
    const newPrio = Math.max(1, Number(prio) - 1);
    return `candidate:9${found} ${comp} ${proto} ${newPrio} `;
  });
  return Object.assign({}, candidateObj, { candidate: rewritten });
}

function pushCandidate(list, sessionId, viewerId, candidateObj, fallbackIpv4) {
  if (!candidateObj || !candidateObj.candidate) return;
  list.push({
    id: state.nextCandId++,
    sessionId,
    viewerId,
    candidate: candidateObj
  });

  if (fallbackIpv4) {
    const direct = synthesizeIpv4Candidate(candidateObj, fallbackIpv4);
    if (direct) {
      list.push({
        id: state.nextCandId++,
        sessionId,
        viewerId,
        candidate: direct
      });
    }
  }

  if (list.length > MAX_CANDIDATES) {
    list.splice(0, list.length - MAX_CANDIDATES);
  }
}

function setCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Session-Id, X-Access-Key, X-Stream-Source, ngrok-skip-browser-warning');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, data) {
  setCorsHeaders(res);
  const body = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length
  });
  res.end(body);
}

function readRawBody(req, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const buf = await readRawBody(req, 512 * 1024);
  if (buf.length === 0) return {};
  return JSON.parse(buf.toString('utf8'));
}

function recordSenderNetwork(req) {
  if (isProxiedRequest(req)) {
    const fwd = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    state.senderIp = fwd || null;
    state.serverLanIpForSender = null;
    return;
  }
  const remoteIp = cleanIp(req.socket.remoteAddress);
  const localIp = cleanIp(req.socket.localAddress);
  if (isIpv4(remoteIp)) state.senderIp = remoteIp;
  if (isIpv4(localIp)) state.serverLanIpForSender = localIp;
}

function writeMjpegFrameToClient(res, frameBuf) {
  if (res.destroyed || res.writableEnded || res.writableLength > 512 * 1024) {
    return;
  }
  const partHeader = Buffer.from(
    `--${MJPEG_BOUNDARY}\r\nContent-Type: image/jpeg\r\nContent-Length: ${frameBuf.length}\r\n\r\n`,
    'ascii'
  );
  res.write(partHeader);
  res.write(frameBuf);
  res.write('\r\n');
}

function closeAllMjpegClients() {
  for (const clientRes of state.mjpegClients) {
    try {
      clientRes.end();
    } catch {}
  }
  state.mjpegClients.clear();
}

const server = http.createServer(async (req, res) => {
  const now = Date.now();
  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = parsedUrl.pathname;

  if (req.method === 'OPTIONS') {
    setCorsHeaders(res);
    res.writeHead(204);
    res.end();
    return;
  }

  // Static viewer page (HTML itself is safe to serve; API calls require ACCESS_KEY when enabled)
  if (req.method === 'GET' && (pathname === '/' || pathname === '/viewer.html')) {
    fs.readFile(VIEWER_HTML_PATH, (err, content) => {
      if (err) {
        sendJson(res, 500, { error: 'viewer.html not found' });
        return;
      }
      setCorsHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': content.length
      });
      res.end(content);
    });
    return;
  }

  // Internal localhost-only endpoint for start-viewer-remote.bat to publish Cloudflare tunnel URL
  if (req.method === 'POST' && pathname === '/api/internal/tunnel') {
    if (!isDirectLocalhost(req)) {
      return sendJson(res, 403, { error: 'localhost only' });
    }
    try {
      const body = await readJsonBody(req);
      state.tunnelUrl = body.tunnelUrl ? String(body.tunnelUrl).trim() : null;
      sendJson(res, 200, { ok: true, tunnelUrl: state.tunnelUrl });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  // Public info check (only leaks IPs / tunnel URL when authorized; password only shown on direct localhost)
  if (req.method === 'GET' && pathname === '/api/info') {
    const authed = isAuthorized(req, parsedUrl);
    if (!authed) {
      return sendJson(res, 200, {
        ok: true,
        authRequired: Boolean(ACCESS_KEY),
        authenticated: false,
        supportsMjpegStream: true
      });
    }
    const viewerActive = Boolean(state.viewerId && (now - state.viewerSeenAt) < TIMEOUT_MS);
    const senderActive = Boolean(state.senderSessionId && (now - state.senderSeenAt) < TIMEOUT_MS);
    const mjpegActive = Boolean(state.mjpegSessionId && (now - state.mjpegSeenAt) < MJPEG_TIMEOUT_MS);
    const localDirect = isDirectLocalhost(req);

    sendJson(res, 200, {
      ok: true,
      authRequired: Boolean(ACCESS_KEY),
      authenticated: true,
      port: PORT,
      hostname: os.hostname(),
      ips: getLanIps(),
      tunnelUrl: state.tunnelUrl,
      accessKey: localDirect && ACCESS_KEY ? ACCESS_KEY : null,
      supportsMjpegStream: true,
      viewerActive,
      senderActive,
      mjpegActive,
      senderIp: senderActive ? state.senderIp : (mjpegActive ? state.mjpegSenderIp : null)
    });
    return;
  }

  // All remaining API endpoints enforce ACCESS_KEY (if configured)
  if (!isAuthorized(req, parsedUrl)) {
    return sendJson(res, 401, { error: 'auth_required', authRequired: true });
  }

  // --- MJPEG / HTTPS FRAME RELAY ENDPOINTS ---
  if (req.method === 'POST' && pathname === '/api/stream/frame') {
    try {
      const frameBuf = await readRawBody(req, 8 * 1024 * 1024);
      if (frameBuf.length < 100) {
        return sendJson(res, 400, { error: 'empty frame' });
      }
      const sid = String(req.headers['x-session-id'] || parsedUrl.searchParams.get('sessionId') || 'standalone');
      const src = String(req.headers['x-stream-source'] || parsedUrl.searchParams.get('source') || 'standalone');
      state.mjpegSessionId = sid;
      state.mjpegSeenAt = now;
      state.mjpegSource = src;
      state.mjpegSenderIp = isProxiedRequest(req)
        ? String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim()
        : cleanIp(req.socket.remoteAddress);
      state.mjpegFrame = frameBuf;
      state.mjpegFrameId++;

      state.mjpegWindowFrames++;
      state.mjpegWindowBytes += frameBuf.length;
      const elapsedMs = now - state.mjpegWindowStart;
      if (elapsedMs >= 1000) {
        state.mjpegFps = Math.round((state.mjpegWindowFrames * 1000) / elapsedMs);
        state.mjpegMbps = Number(((state.mjpegWindowBytes * 8) / (elapsedMs / 1000) / 1_000_000).toFixed(1));
        state.mjpegWindowFrames = 0;
        state.mjpegWindowBytes = 0;
        state.mjpegWindowStart = now;
      }

      for (const clientRes of state.mjpegClients) {
        writeMjpegFrameToClient(clientRes, frameBuf);
      }

      sendJson(res, 200, { ok: true, id: state.mjpegFrameId });
    } catch (err) {
      sendJson(res, 400, { error: String(err.message || err) });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/stream/stop') {
    state.mjpegSessionId = null;
    state.mjpegSeenAt = 0;
    state.mjpegFrame = null;
    state.mjpegFps = 0;
    state.mjpegMbps = 0;
    closeAllMjpegClients();
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/stream/mjpeg') {
    setCorsHeaders(res);
    res.writeHead(200, {
      'Content-Type': `multipart/x-mixed-replace; boundary=${MJPEG_BOUNDARY}`,
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Pragma': 'no-cache',
      'Connection': 'keep-alive'
    });
    if (req.socket) req.socket.setNoDelay(true);
    state.mjpegClients.add(res);

    if (state.mjpegFrame && (now - state.mjpegSeenAt) < MJPEG_TIMEOUT_MS) {
      writeMjpegFrameToClient(res, state.mjpegFrame);
    }

    req.on('close', () => {
      state.mjpegClients.delete(res);
    });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/stream/frame.jpg') {
    if (!state.mjpegFrame || (now - state.mjpegSeenAt) >= MJPEG_TIMEOUT_MS) {
      res.writeHead(204);
      res.end();
      return;
    }
    setCorsHeaders(res);
    res.writeHead(200, {
      'Content-Type': 'image/jpeg',
      'Content-Length': state.mjpegFrame.length
    });
    res.end(state.mjpegFrame);
    return;
  }

  // --- VIEWER ENDPOINTS ---
  if (req.method === 'POST' && pathname === '/api/viewer/register') {
    try {
      const body = await readJsonBody(req);
      if (!body.viewerId) return sendJson(res, 400, { error: 'viewerId required' });
      state.viewerId = String(body.viewerId);
      state.viewerSeenAt = now;
      state.offer = null;
      state.answer = null;
      state.senderCandidates = [];
      state.viewerCandidates = [];
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/viewer/poll') {
    const viewerId = parsedUrl.searchParams.get('viewerId');
    const afterCandId = Number(parsedUrl.searchParams.get('afterCandId') || 0);
    if (viewerId && (viewerId === state.viewerId || !state.viewerId)) {
      state.viewerId = viewerId;
      state.viewerSeenAt = now;
    }

    const senderActive = Boolean(state.senderSessionId && (now - state.senderSeenAt) < TIMEOUT_MS);
    const mjpegActive = Boolean(state.mjpegSessionId && (now - state.mjpegSeenAt) < MJPEG_TIMEOUT_MS);
    const offer = senderActive && state.offer && state.offer.viewerId === viewerId ? state.offer : null;
    const candidates = senderActive
      ? state.senderCandidates.filter((c) => c.viewerId === viewerId && c.id > afterCandId)
      : [];

    sendJson(res, 200, {
      senderActive,
      senderIp: senderActive ? state.senderIp : null,
      offer,
      candidates,
      mjpegActive,
      mjpegSessionId: mjpegActive ? state.mjpegSessionId : null,
      mjpegSource: mjpegActive ? state.mjpegSource : null,
      mjpegStats: mjpegActive ? { fps: state.mjpegFps, mbps: state.mjpegMbps } : null,
      tunnelUrl: state.tunnelUrl
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/viewer/answer') {
    try {
      const body = await readJsonBody(req);
      if (!body.viewerId || !body.sessionId || !body.answer) {
        return sendJson(res, 400, { error: 'missing fields' });
      }
      if (body.viewerId === state.viewerId) {
        state.viewerSeenAt = now;
        state.answer = {
          viewerId: String(body.viewerId),
          sessionId: String(body.sessionId),
          type: body.answer.type,
          sdp: body.answer.sdp
        };
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/viewer/candidate') {
    try {
      const body = await readJsonBody(req);
      if (body.viewerId === state.viewerId && body.candidate) {
        state.viewerSeenAt = now;
        const canRewrite = !isProxiedRequest(req) && isPrivateIp(state.serverLanIpForSender);
        const serverIp = canRewrite ? state.serverLanIpForSender : null;
        pushCandidate(
          state.viewerCandidates,
          String(body.sessionId || ''),
          String(body.viewerId),
          body.candidate,
          serverIp
        );
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  // --- SENDER ENDPOINTS ---
  if (req.method === 'GET' && pathname === '/api/sender/poll') {
    const sessionId = parsedUrl.searchParams.get('sessionId');
    const afterCandId = Number(parsedUrl.searchParams.get('afterCandId') || 0);
    if (sessionId) {
      state.senderSessionId = sessionId;
      state.senderSeenAt = now;
      recordSenderNetwork(req);
    }

    const viewerActive = Boolean(state.viewerId && (now - state.viewerSeenAt) < TIMEOUT_MS);
    const answer = viewerActive && state.answer && state.answer.sessionId === sessionId ? state.answer : null;
    const candidates = viewerActive
      ? state.viewerCandidates.filter((c) => c.sessionId === sessionId && c.id > afterCandId)
      : [];

    sendJson(res, 200, {
      viewerActive,
      viewerId: viewerActive ? state.viewerId : null,
      answer,
      candidates
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/sender/offer') {
    try {
      const body = await readJsonBody(req);
      if (!body.sessionId || !body.viewerId || !body.offer) {
        return sendJson(res, 400, { error: 'missing fields' });
      }
      const sid = String(body.sessionId);
      const vid = String(body.viewerId);

      state.senderSessionId = sid;
      state.senderSeenAt = now;
      recordSenderNetwork(req);

      const isRemote = Boolean(body.remote) || isProxiedRequest(req) || !isPrivateIp(state.senderIp);

      state.senderCandidates = state.senderCandidates.filter((c) => c.sessionId === sid && c.viewerId === vid);
      state.viewerCandidates = state.viewerCandidates.filter((c) => c.sessionId === sid && c.viewerId === vid);
      if (state.answer && (state.answer.sessionId !== sid || state.answer.viewerId !== vid)) {
        state.answer = null;
      }

      state.offer = {
        sessionId: sid,
        viewerId: vid,
        type: body.offer.type,
        sdp: body.offer.sdp,
        remote: isRemote
      };
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/sender/candidate') {
    try {
      const body = await readJsonBody(req);
      if (body.sessionId && body.viewerId && body.candidate) {
        state.senderSessionId = String(body.sessionId);
        state.senderSeenAt = now;
        recordSenderNetwork(req);
        const canRewrite = !isProxiedRequest(req) && isPrivateIp(state.senderIp);
        pushCandidate(
          state.senderCandidates,
          String(body.sessionId),
          String(body.viewerId),
          body.candidate,
          canRewrite ? state.senderIp : null
        );
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/sender/stop') {
    try {
      const body = await readJsonBody(req);
      if (!body.sessionId || body.sessionId === state.senderSessionId) {
        state.senderSessionId = null;
        state.senderSeenAt = 0;
        state.offer = null;
        state.answer = null;
        state.senderCandidates = [];
        state.viewerCandidates = [];
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  sendJson(res, 404, { error: 'not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  const ips = getLanIps();
  console.log('====================================================');
  console.log('  LAN Screen Cast — Приёмник (Компак 2) запущен');
  console.log('====================================================');
  console.log(`  Открыть просмотр на этом ПК: http://localhost:${PORT}`);
  if (ips.length > 0) {
    console.log('  Локальный адрес (LAN):');
    for (const ip of ips) {
      console.log(`    -> ${ip}:${PORT}`);
    }
  }
  if (ACCESS_KEY) {
    console.log(`  Пароль доступа (для входа извне): ${ACCESS_KEY}`);
  } else {
    console.log('  Режим: локальная сеть (без пароля)');
  }
  console.log('====================================================');
  console.log('  Нажмите Ctrl+C для выхода.');
});
