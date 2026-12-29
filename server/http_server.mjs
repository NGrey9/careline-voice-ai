// Hardened Zero-Dependency HTTP + RFC-6455 Twilio ConversationRelay Server for CareLine AI.
import { createServer } from 'node:http';
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  LANGUAGES,
  buildFhirHandoff,
  createCallSession,
  getGreetingCopy,
  getLanguageSafe,
  handleDtmfDigit,
  handleInterrupt,
  handlePromptTurn,
} from '../public/engine/triage_engine.mjs';
import { redactPhi } from '../public/engine/phi_redactor.mjs';
import { buildConversationRelayTwiml, verifyTwilioSignature } from './twilio_security.mjs';
import { acceptWebSocket, rejectUpgrade } from './ws_rfc6455.mjs';

const HERE = resolve(fileURLToPath(new URL('.', import.meta.url)));
const DEFAULT_PUBLIC = resolve(HERE, '..', 'public');
const MAX_BODY_BYTES = 64 * 1024;
const MAX_SESSIONS = 120;

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
});

const SECURITY_HEADERS = Object.freeze({
  'content-security-policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
});

function sendJson(res, status, payload, extra = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
    ...extra,
  });
  res.end(body);
}

export function resolveStaticFile(publicRoot, rawPath) {
  if (typeof rawPath !== 'string' || rawPath.includes('\0') || rawPath.includes('\\') || rawPath.startsWith('//')) {
    return null;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (decoded.includes('\0') || decoded.includes('\\') || decoded.includes('..') || decoded.startsWith('//')) {
    return null;
  }
  const cleanRel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  if (!cleanRel || cleanRel.startsWith('/')) return null;

  const rootReal = realpathSync(publicRoot);
  const candidate = resolve(rootReal, cleanRel);
  if (candidate !== rootReal && !candidate.startsWith(rootReal + sep)) return null;
  if (!existsSync(candidate)) return null;
  const st = lstatSync(candidate);
  if (st.isSymbolicLink() || !st.isFile()) return null;
  const fileReal = realpathSync(candidate);
  if (!fileReal.startsWith(rootReal + sep)) return null;
  return fileReal;
}

function readRawBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const fail = (statusCode, message) => {
      if (settled) return;
      settled = true;
      const err = new Error(message);
      err.statusCode = statusCode;
      rejectBody(err);
    };
    req.on('data', (c) => {
      if (settled) return;
      total += c.length;
      if (total > maxBytes) {
        req.pause();
        fail(413, `Payload exceeds ${maxBytes} bytes`);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolveBody(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', () => fail(400, 'Request stream error'));
  });
}

function guardJsonPost(req, res) {
  const ct = String(req.headers['content-type'] || '').toLowerCase().split(';')[0].trim();
  if (ct !== 'application/json') {
    sendJson(res, 415, { error: 'Content-Type must be application/json' });
    req.resume();
    return false;
  }
  if (String(req.headers['sec-fetch-site'] || '').toLowerCase() === 'cross-site') {
    sendJson(res, 403, { error: 'Cross-site POST blocked' });
    req.resume();
    return false;
  }
  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const reqHost = String(req.headers.host || '').toLowerCase();
      if (!reqHost || originHost !== reqHost) {
        sendJson(res, 403, { error: 'Cross-origin POST blocked' });
        req.resume();
        return false;
      }
    } catch {
      sendJson(res, 403, { error: 'Malformed Origin header' });
      req.resume();
      return false;
    }
  }
  return true;
}

function buildPublicBaseUrl(req, configuredBase) {
  if (configuredBase) return configuredBase.replace(/\/+$/, '');
  const rawProto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim().toLowerCase();
  const proto = rawProto === 'https' ? 'https' : 'http';
  const rawHost = String(req.headers.host || '127.0.0.1:4410').trim();
  const safeHost = /^[A-Za-z0-9.\-:\[\]]+$/.test(rawHost) ? rawHost : '127.0.0.1:4410';
  return `${proto}://${safeHost}`;
}

export function createCareLineServer({
  publicDir = DEFAULT_PUBLIC,
  twilioAuthToken = process.env.TWILIO_AUTH_TOKEN || '',
  publicBaseUrl = process.env.PUBLIC_BASE_URL || '',
} = {}) {
  const sessions = new Map();
  const openSockets = new Set();

  function putSession(session) {
    if (!sessions.has(session.callSid) && sessions.size >= MAX_SESSIONS) {
      const oldestKey = sessions.keys().next().value;
      sessions.delete(oldestKey);
    }
    sessions.set(session.callSid, session);
    return session;
  }

  const server = createServer(async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const rawUrl = req.url || '/';
      if (rawUrl.includes('\0') || rawUrl.includes('\\') || rawUrl.startsWith('//')) {
        return sendJson(res, 400, { error: 'Invalid request path' });
      }
      let parsedUrl;
      try {
        parsedUrl = new URL(rawUrl, 'http://localhost');
      } catch {
        return sendJson(res, 400, { error: 'Malformed URL' });
      }
      const pathname = parsedUrl.pathname;

      if (pathname === '/api/health' && method === 'GET') {
        return sendJson(res, 200, {
          ok: true,
          app: 'CareLine AI',
          protocol: 'Twilio ConversationRelay RFC-6455',
          activeSessions: sessions.size,
          maxSessions: MAX_SESSIONS,
          signatureEnforced: Boolean(twilioAuthToken),
        });
      }

      if (pathname === '/twiml' && (method === 'GET' || method === 'POST')) {
        const formParams = Object.create(null);
        if (method === 'POST') {
          let raw;
          try {
            raw = await readRawBody(req);
          } catch (err) {
            const code = err.statusCode || 400;
            if (code === 413) {
              sendJson(res, 413, { error: err.message }, { connection: 'close' });
              req.resume();
              return;
            }
            return sendJson(res, code, { error: err.message });
          }
          const usp = new URLSearchParams(raw);
          for (const [k, v] of usp.entries()) formParams[k] = v;
        }
        const base = buildPublicBaseUrl(req, publicBaseUrl);
        const fullUrl = `${base}${rawUrl}`;
        const sigCheck = verifyTwilioSignature({
          authToken: twilioAuthToken,
          signature: req.headers['x-twilio-signature'],
          fullUrl,
          formParams,
        });
        if (!sigCheck.ok) {
          return sendJson(res, 403, { error: sigCheck.reason });
        }
        const wsBase = base.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
        const reqLang = parsedUrl.searchParams.get('lang');
        const lang = reqLang && Object.hasOwn(LANGUAGES, reqLang) ? reqLang : 'en-US';
        const xml = buildConversationRelayTwiml({
          wsUrl: `${wsBase}/ws/conversation-relay`,
          welcomeGreeting: getGreetingCopy(lang),
          language: lang,
        });
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'content-type': 'text/xml; charset=utf-8',
          'cache-control': 'no-store',
          'content-length': Buffer.byteLength(xml),
        });
        res.end(xml);
        return;
      }

      if (pathname === '/api/triage/turn' && method === 'POST') {
        if (!guardJsonPost(req, res)) return;
        let body;
        try {
          const raw = await readRawBody(req);
          const parsed = raw.trim() ? JSON.parse(raw) : null;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return sendJson(res, 400, { error: 'JSON body must be a plain object' });
          }
          body = parsed;
        } catch (err) {
          const code = err.statusCode || 400;
          if (code === 413) {
            sendJson(res, 413, { error: err.message }, { connection: 'close' });
            req.resume();
            return;
          }
          return sendJson(res, code, { error: 'Malformed JSON body' });
        }
        const sid = typeof body.callSid === 'string' && body.callSid.trim() ? body.callSid.trim() : null;
        let session = sid && sessions.has(sid) ? sessions.get(sid) : putSession(createCallSession(body));
        if (typeof body.dtmf === 'string') {
          const out = handleDtmfDigit(session, body.dtmf);
          return sendJson(res, 200, { ok: true, ...out, handoff: buildFhirHandoff(session) });
        }
        if (body.interrupt === true) {
          const out = handleInterrupt(session, typeof body.utteranceUntilInterrupt === 'string' ? body.utteranceUntilInterrupt : '');
          return sendJson(res, 200, { ok: true, ...out });
        }
        if (typeof body.prompt !== 'string' || !body.prompt.trim()) {
          return sendJson(res, 400, { error: 'prompt, dtmf, or interrupt required' });
        }
        const out = handlePromptTurn(session, body.prompt);
        return sendJson(res, 200, { ok: true, ...out, handoff: buildFhirHandoff(session) });
      }

      if (pathname === '/api/phi/redact' && method === 'POST') {
        if (!guardJsonPost(req, res)) return;
        let body;
        try {
          const raw = await readRawBody(req);
          const parsed = raw.trim() ? JSON.parse(raw) : null;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return sendJson(res, 400, { error: 'JSON body must be a plain object' });
          }
          body = parsed;
        } catch (err) {
          const code = err.statusCode || 400;
          if (code === 413) {
            sendJson(res, 413, { error: err.message }, { connection: 'close' });
            req.resume();
            return;
          }
          return sendJson(res, code, { error: 'Malformed JSON body' });
        }
        return sendJson(res, 200, { ok: true, ...redactPhi(body.text ?? '') });
      }

      if (pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'Unknown API route' });
      if (method !== 'GET' && method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed' });

      const filePath = resolveStaticFile(publicDir, pathname);
      if (!filePath) return sendJson(res, 404, { error: 'Not found' });
      const ext = extname(filePath).toLowerCase();
      const bytes = readFileSync(filePath);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': MIME_TYPES[ext] || 'application/octet-stream',
        'content-length': bytes.length,
        'cache-control': 'no-cache',
      });
      if (method === 'HEAD') res.end();
      else res.end(bytes);
    } catch {
      if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error' });
    }
  });

  server.on('upgrade', (req, socket) => {
    const rawUrl = req.url || '/';
    if (rawUrl.includes('\0') || rawUrl.includes('\\') || rawUrl.startsWith('//')) {
      return rejectUpgrade(socket, 400, 'Bad Request');
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl, 'http://localhost');
    } catch {
      return rejectUpgrade(socket, 400, 'Bad Request');
    }
    if (parsedUrl.pathname !== '/ws/conversation-relay') {
      return rejectUpgrade(socket, 404, 'Not Found');
    }

    // CSWSH guard: if browser sends Origin header, enforce exact same-origin host match
    const origin = req.headers.origin;
    if (origin) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        const reqHost = String(req.headers.host || '').toLowerCase();
        if (!reqHost || originHost !== reqHost) {
          return rejectUpgrade(socket, 403, 'Forbidden');
        }
      } catch {
        return rejectUpgrade(socket, 403, 'Forbidden');
      }
    }

    // Verify Twilio signature against the exact ws:// / wss:// URL emitted in /twiml
    if (twilioAuthToken) {
      const wsBase = buildPublicBaseUrl(req, publicBaseUrl).replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
      const sigCheck = verifyTwilioSignature({
        authToken: twilioAuthToken,
        signature: req.headers['x-twilio-signature'],
        fullUrl: `${wsBase}${rawUrl}`,
      });
      if (!sigCheck.ok) {
        return rejectUpgrade(socket, 403, 'Forbidden');
      }
    }

    openSockets.add(socket);
    socket.on('close', () => openSockets.delete(socket));

    let session = putSession(createCallSession({ patientId: parsedUrl.searchParams.get('patientId') || 'PT_4821' }));
    let activeAbort = null;

    const conn = acceptWebSocket(req, socket, {
      onMessage(rawText) {
        let frame;
        try {
          frame = JSON.parse(rawText);
        } catch {
          return;
        }
        if (!frame || typeof frame !== 'object' || Array.isArray(frame)) return;

        if (frame.type === 'setup') {
          const requestedSid = typeof frame.callSid === 'string' && frame.callSid.trim() ? frame.callSid.trim() : null;
          if (requestedSid && sessions.has(requestedSid) && requestedSid !== session.callSid) {
            conn.sendJson({ type: 'error', error: 'Duplicate active callSid rejected' });
            return;
          }
          const prevSid = session.callSid;
          const nextParams = frame.customParameters && typeof frame.customParameters === 'object' ? frame.customParameters : {};
          session = createCallSession({
            callSid: requestedSid || prevSid,
            patientId: nextParams.patientId || session.patientId,
            language: nextParams.language || session.language,
          });
          if (prevSid !== session.callSid) sessions.delete(prevSid);
          putSession(session);
          conn.sendJson({ type: 'text', token: getGreetingCopy(session.language), last: true });
          return;
        }

        if (frame.type === 'interrupt') {
          if (activeAbort) {
            activeAbort.abort();
            activeAbort = null;
          }
          handleInterrupt(session, typeof frame.utteranceUntilInterrupt === 'string' ? frame.utteranceUntilInterrupt : '');
          return;
        }

        if (frame.type === 'dtmf') {
          const digitStr = typeof frame.digit === 'string' ? frame.digit : '';
          const res = handleDtmfDigit(session, digitStr);
          for (const act of res.actions) conn.sendJson(act);
          return;
        }

        if (frame.type === 'prompt') {
          if (activeAbort) activeAbort.abort();
          activeAbort = new AbortController();
          const { signal } = activeAbort;
          const promptStr = typeof frame.voicePrompt === 'string' ? frame.voicePrompt : '';
          const res = handlePromptTurn(session, promptStr);
          if (!signal.aborted) {
            for (const act of res.actions) conn.sendJson(act);
          }
        }
      },
      onClose() {
        if (activeAbort) activeAbort.abort();
      },
    });
    if (!conn) openSockets.delete(socket);
  });

  const origClose = server.close.bind(server);
  server.close = (cb) => {
    for (const s of openSockets) {
      try { s.destroy(); } catch {}
    }
    openSockets.clear();
    return origClose(cb);
  };

  return server;
}
