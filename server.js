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

let globalTunnelUrl = String(process.env.TUNNEL_URL || '').trim() || null;
const rooms = new Map();

function sanitizeRoom(raw) {
  const cleaned = String(raw || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
  if (!cleaned) return 'default';
  return cleaned.slice(0, 32);
}

function getRoom(roomName) {
  const key = sanitizeRoom(roomName);
  let room = rooms.get(key);
  if (!room) {
    room = {
      name: key,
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
    rooms.set(key, room);
  }
  return room;
}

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

function pushCandidate(room, list, sessionId, viewerId, candidateObj, fallbackIpv4) {
  if (!candidateObj || !candidateObj.candidate) return;
  list.push({
    id: room.nextCandId++,
    sessionId,
    viewerId,
    candidate: candidateObj
  });

  if (fallbackIpv4) {
    const direct = synthesizeIpv4Candidate(candidateObj, fallbackIpv4);
    if (direct) {
      list.push({
        id: room.nextCandId++,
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

function recordSenderNetwork(room, req) {
  if (isProxiedRequest(req)) {
    const fwd = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    room.senderIp = fwd || null;
    room.serverLanIpForSender = null;
    return;
  }
  const remoteIp = cleanIp(req.socket.remoteAddress);
  const localIp = cleanIp(req.socket.localAddress);
  if (isIpv4(remoteIp)) room.senderIp = remoteIp;
  if (isIpv4(localIp)) room.serverLanIpForSender = localIp;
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

function closeAllMjpegClients(room) {
  for (const clientRes of room.mjpegClients) {
    try {
      clientRes.end();
    } catch {}
  }
  room.mjpegClients.clear();
}

function serveViewerHtml(res) {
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

  // Static viewer page for /, /viewer.html, /lan, /out, or any custom /<room>
  if (
    req.method === 'GET' &&
    (pathname === '/' ||
      pathname === '/viewer.html' ||
      (!pathname.startsWith('/api/') && /^\/[a-zA-Z0-9_-]{1,32}\/?$/.test(pathname)))
  ) {
    serveViewerHtml(res);
    return;
  }

  // Internal localhost-only endpoint for start-viewer-remote.bat to publish Cloudflare tunnel URL
  if (req.method === 'POST' && pathname === '/api/internal/tunnel') {
    if (!isDirectLocalhost(req)) {
      return sendJson(res, 403, { error: 'localhost only' });
    }
    try {
      const body = await readJsonBody(req);
      globalTunnelUrl = body.tunnelUrl ? String(body.tunnelUrl).trim() : null;
      sendJson(res, 200, { ok: true, tunnelUrl: globalTunnelUrl });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  const roomParam = parsedUrl.searchParams.get('room') || 'default';
  const room = getRoom(roomParam);

  // Public info check (only returns details when authorized)
  if (req.method === 'GET' && pathname === '/api/info') {
    const authed = isAuthorized(req, parsedUrl);
    if (!authed) {
      return sendJson(res, 200, {
        ok: true,
        room: room.name,
        authRequired: Boolean(ACCESS_KEY),
        authenticated: false,
        supportsMjpegStream: true
      });
    }
    const viewerActive = Boolean(room.viewerId && (now - room.viewerSeenAt) < TIMEOUT_MS);
    const senderActive = Boolean(room.senderSessionId && (now - room.senderSeenAt) < TIMEOUT_MS);
    const mjpegActive = Boolean(room.mjpegSessionId && (now - room.mjpegSeenAt) < MJPEG_TIMEOUT_MS);
    const localDirect = isDirectLocalhost(req);

    sendJson(res, 200, {
      ok: true,
      room: room.name,
      authRequired: Boolean(ACCESS_KEY),
      authenticated: true,
      port: PORT,
      hostname: os.hostname(),
      ips: getLanIps(),
      tunnelUrl: globalTunnelUrl,
      accessKey: localDirect && ACCESS_KEY ? ACCESS_KEY : null,
      supportsMjpegStream: true,
      viewerActive,
      senderActive,
      mjpegActive,
      senderIp: senderActive ? room.senderIp : (mjpegActive ? room.mjpegSenderIp : null)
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
      room.mjpegSessionId = sid;
      room.mjpegSeenAt = now;
      room.mjpegSource = src;
      room.mjpegSenderIp = isProxiedRequest(req)
        ? String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim()
        : cleanIp(req.socket.remoteAddress);
      room.mjpegFrame = frameBuf;
      room.mjpegFrameId++;

      room.mjpegWindowFrames++;
      room.mjpegWindowBytes += frameBuf.length;
      const elapsedMs = now - room.mjpegWindowStart;
      if (elapsedMs >= 1000) {
        room.mjpegFps = Math.round((room.mjpegWindowFrames * 1000) / elapsedMs);
        room.mjpegMbps = Number(((room.mjpegWindowBytes * 8) / (elapsedMs / 1000) / 1_000_000).toFixed(1));
        room.mjpegWindowFrames = 0;
        room.mjpegWindowBytes = 0;
        room.mjpegWindowStart = now;
      }

      for (const clientRes of room.mjpegClients) {
        writeMjpegFrameToClient(clientRes, frameBuf);
      }

      sendJson(res, 200, { ok: true, id: room.mjpegFrameId });
    } catch (err) {
      sendJson(res, 400, { error: String(err.message || err) });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/stream/stop') {
    room.mjpegSessionId = null;
    room.mjpegSeenAt = 0;
    room.mjpegFrame = null;
    room.mjpegFps = 0;
    room.mjpegMbps = 0;
    closeAllMjpegClients(room);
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
    room.mjpegClients.add(res);

    if (room.mjpegFrame && (now - room.mjpegSeenAt) < MJPEG_TIMEOUT_MS) {
      writeMjpegFrameToClient(res, room.mjpegFrame);
    }

    req.on('close', () => {
      room.mjpegClients.delete(res);
    });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/stream/frame.jpg') {
    if (!room.mjpegFrame || (now - room.mjpegSeenAt) >= MJPEG_TIMEOUT_MS) {
      res.writeHead(204);
      res.end();
      return;
    }
    setCorsHeaders(res);
    res.writeHead(200, {
      'Content-Type': 'image/jpeg',
      'Content-Length': room.mjpegFrame.length
    });
    res.end(room.mjpegFrame);
    return;
  }

  // --- VIEWER ENDPOINTS ---
  if (req.method === 'POST' && pathname === '/api/viewer/register') {
    try {
      const body = await readJsonBody(req);
      if (!body.viewerId) return sendJson(res, 400, { error: 'viewerId required' });
      room.viewerId = String(body.viewerId);
      room.viewerSeenAt = now;
      room.offer = null;
      room.answer = null;
      room.senderCandidates = [];
      room.viewerCandidates = [];
      sendJson(res, 200, { ok: true, room: room.name });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/viewer/poll') {
    const viewerId = parsedUrl.searchParams.get('viewerId');
    const afterCandId = Number(parsedUrl.searchParams.get('afterCandId') || 0);
    if (viewerId && (viewerId === room.viewerId || !room.viewerId)) {
      room.viewerId = viewerId;
      room.viewerSeenAt = now;
    }

    const senderActive = Boolean(room.senderSessionId && (now - room.senderSeenAt) < TIMEOUT_MS);
    const mjpegActive = Boolean(room.mjpegSessionId && (now - room.mjpegSeenAt) < MJPEG_TIMEOUT_MS);
    const offer = senderActive && room.offer && room.offer.viewerId === viewerId ? room.offer : null;
    const candidates = senderActive
      ? room.senderCandidates.filter((c) => c.viewerId === viewerId && c.id > afterCandId)
      : [];

    sendJson(res, 200, {
      room: room.name,
      senderActive,
      senderIp: senderActive ? room.senderIp : null,
      offer,
      candidates,
      mjpegActive,
      mjpegSessionId: mjpegActive ? room.mjpegSessionId : null,
      mjpegSource: mjpegActive ? room.mjpegSource : null,
      mjpegStats: mjpegActive ? { fps: room.mjpegFps, mbps: room.mjpegMbps } : null,
      tunnelUrl: globalTunnelUrl
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/viewer/answer') {
    try {
      const body = await readJsonBody(req);
      if (!body.viewerId || !body.sessionId || !body.answer) {
        return sendJson(res, 400, { error: 'missing fields' });
      }
      if (body.viewerId === room.viewerId) {
        room.viewerSeenAt = now;
        room.answer = {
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
      if (body.viewerId === room.viewerId && body.candidate) {
        room.viewerSeenAt = now;
        const canRewrite = !isProxiedRequest(req) && isPrivateIp(room.serverLanIpForSender);
        const serverIp = canRewrite ? room.serverLanIpForSender : null;
        pushCandidate(
          room,
          room.viewerCandidates,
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
      room.senderSessionId = sessionId;
      room.senderSeenAt = now;
      recordSenderNetwork(room, req);
    }

    const viewerActive = Boolean(room.viewerId && (now - room.viewerSeenAt) < TIMEOUT_MS);
    const answer = viewerActive && room.answer && room.answer.sessionId === sessionId ? room.answer : null;
    const candidates = viewerActive
      ? room.viewerCandidates.filter((c) => c.sessionId === sessionId && c.id > afterCandId)
      : [];

    sendJson(res, 200, {
      room: room.name,
      viewerActive,
      viewerId: viewerActive ? room.viewerId : null,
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

      room.senderSessionId = sid;
      room.senderSeenAt = now;
      recordSenderNetwork(room, req);

      const isRemote = Boolean(body.remote) || isProxiedRequest(req) || !isPrivateIp(room.senderIp);

      room.senderCandidates = room.senderCandidates.filter((c) => c.sessionId === sid && c.viewerId === vid);
      room.viewerCandidates = room.viewerCandidates.filter((c) => c.sessionId === sid && c.viewerId === vid);
      if (room.answer && (room.answer.sessionId !== sid || room.answer.viewerId !== vid)) {
        room.answer = null;
      }

      room.offer = {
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
        room.senderSessionId = String(body.sessionId);
        room.senderSeenAt = now;
        recordSenderNetwork(room, req);
        const canRewrite = !isProxiedRequest(req) && isPrivateIp(room.senderIp);
        pushCandidate(
          room,
          room.senderCandidates,
          String(body.sessionId),
          String(body.viewerId),
          body.candidate,
          canRewrite ? room.senderIp : null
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
      if (!body.sessionId || body.sessionId === room.senderSessionId) {
        room.senderSessionId = null;
        room.senderSeenAt = 0;
        room.offer = null;
        room.answer = null;
        room.senderCandidates = [];
        room.viewerCandidates = [];
      }
      sendJson(res, 200, { ok: true });
    } catch {
      sendJson(res, 400, { error: 'invalid json' });
    }
    return;
  }

  sendJson(res, 404, { error: 'not found' });
});

function encodeIpv4Base36(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const num = (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  return num.toString(36);
}

server.listen(PORT, '0.0.0.0', () => {
  const ips = getLanIps();
  const encodedIps = ips.slice(0, 2).map(encodeIpv4Base36).filter(Boolean);
  const lanLink = encodedIps.length > 0
    ? `lan://${encodedIps.join('.')}${PORT !== 8765 ? ':' + PORT.toString(36) : ''}`
    : null;
  console.log('====================================================');
  console.log('  LAN Screen Cast — Сервер запущен (порт ' + PORT + ')');
  console.log('====================================================');
  console.log(`  Открыть просмотр: http://localhost:${PORT}`);
  if (lanLink) {
    console.log(`  Автоссылка для локалки: ${lanLink}`);
  }
  if (ACCESS_KEY) {
    console.log('  Защита паролем (ACCESS_KEY): ВКЛЮЧЕНА');
  } else {
    console.log('  Защита паролем: отключена (локальный режим)');
  }
  console.log('====================================================');
});
