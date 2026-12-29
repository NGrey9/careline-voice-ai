import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactPhi } from '../public/engine/phi_redactor.mjs';
import {
  buildTwilioSignatureBaseString,
  computeTwilioSignatureBrowser,
  verifyTwilioSignatureBrowser,
} from '../public/engine/twilio_sig_browser.mjs';
import {
  createCallSession,
  detectRedFlag,
  handleDtmfDigit,
  handleInterrupt,
  handlePromptTurn,
} from '../public/engine/triage_engine.mjs';
import {
  buildConversationRelayTwiml,
  computeTwilioSignature,
  validateExternalApiUrl,
  verifyTwilioSignature,
} from '../server/twilio_security.mjs';
import { createCareLineServer, resolveStaticFile } from '../server/http_server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function rawHttp(port, rawPath, method = 'GET', headers = {}) {
  return new Promise((resolveReq, rejectReq) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolveReq({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', rejectReq);
    req.end();
  });
}

function wsRawUpgrade({ port, path: reqPath = '/ws/conversation-relay', headers = {} }) {
  return new Promise((resolveUp, rejectUp) => {
    const timer = setTimeout(() => { sock.destroy(); rejectUp(new Error('wsRawUpgrade timeout')); }, 3000);
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      const key = crypto.randomBytes(16).toString('base64');
      const lines = [
        `GET ${reqPath} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
        '',
        '',
      ];
      sock.write(lines.join('\r\n'));
    });
    let head = '';
    const onData = (chunk) => {
      head += chunk.toString('utf8');
      const idx = head.indexOf('\r\n\r\n');
      if (idx !== -1) {
        clearTimeout(timer);
        sock.off('data', onData);
        const statusLine = head.slice(0, head.indexOf('\r\n'));
        const status = Number(statusLine.split(' ')[1] || 0);
        resolveUp({ status, sock, rest: Buffer.from(head.slice(idx + 4), 'utf8') });
      }
    };
    sock.on('data', onData);
    sock.on('error', (e) => { clearTimeout(timer); rejectUp(e); });
  });
}

function sendMaskedText(sock, text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, 0x80 | payload.length]);
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  }
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i += 1) masked[i] = payload[i] ^ mask[i & 3];
  sock.write(Buffer.concat([header, mask, masked]));
}

function readNextWsText(sock) {
  return new Promise((resolveMsg, rejectMsg) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => rejectMsg(new Error('WS read timeout')), 3000);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < 2) return;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      }
      if (buf.length < off + len) return;
      clearTimeout(timer);
      sock.off('data', onData);
      resolveMsg(buf.subarray(off, off + len).toString('utf8'));
    };
    sock.on('data', onData);
    sock.on('error', (e) => { clearTimeout(timer); rejectMsg(e); });
  });
}

test('01. PHI redaction scrubs SSN, MRN, DOB formats, phones, emails, and API keys', () => {
  const fakeOpenAi = ['sk', 'liveSecretToken1234567890'].join('-');
  const fakeGemini = 'AI' + 'zaSyTestFakeKey12345678901234567890';
  const fakeSlack = ['xo' + 'xb', '1234567890', 'abcdef123456'].join('-');
  const probes = [
    'SSN 123-45-6789',
    'MRN-884210',
    'DOB 04/19/1978, 4-19-1978, and 04 19 1978',
    'Digits 04191978',
    'Call 415-555-0194 or +1 (415) 555-0194 or 4155550194',
    'Email elena.m@clinic.org',
    `Key ${fakeOpenAi}`,
    `Gemini ${fakeGemini}`,
    `Slack ${fakeSlack}`,
  ];
  for (const p of probes) {
    const out = redactPhi(p, ['04191978']);
    assert.ok(out.redactions >= 1, `Expected redaction for: ${p}`);
    assert.equal(out.text.includes('123-45-6789'), false);
    assert.equal(out.text.includes('MRN-884210'), false);
    assert.equal(out.text.includes('04191978'), false);
    assert.equal(out.text.includes('04 19 1978'), false);
    assert.equal(out.text.includes('415-555-0194'), false);
    assert.equal(out.text.includes('4155550194'), false);
    assert.equal(out.text.includes('elena.m@clinic.org'), false);
    assert.equal(out.text.includes(fakeOpenAi), false);
    assert.equal(out.text.includes(fakeGemini.slice(0, 16)), false);
    assert.equal(out.text.includes(fakeSlack.slice(0, 14)), false);
  }
});

test('02. PHI redaction resists { toString: "boom" }, Object.create(null), null, and numbers', () => {
  const hostile = { toString: 'boom' };
  const nullProto = Object.create(null);
  assert.deepEqual(redactPhi(hostile), { text: '', redactions: 0, categories: [] });
  assert.deepEqual(redactPhi(nullProto), { text: '', redactions: 0, categories: [] });
  assert.deepEqual(redactPhi(null), { text: '', redactions: 0, categories: [] });
  assert.deepEqual(redactPhi(undefined), { text: '', redactions: 0, categories: [] });
  assert.deepEqual(redactPhi(123456789), { text: '', redactions: 0, categories: [] });
});

test('03. PHI redaction completes 100k-char adversarial payload in linear time (<50ms)', () => {
  const big = `${'A'.repeat(50000)} 415-555-0194 ${'9'.repeat(49980)}`;
  const t0 = performance.now();
  const out = redactPhi(big);
  const dt = performance.now() - t0;
  assert.equal(out.text.includes('415-555-0194'), false);
  assert.ok(dt < 50, `Expected <50ms, got ${dt.toFixed(2)}ms`);
});

test('04. Deterministic Red-Flag Matrix detects EN cardiac, airway, stroke, and self-harm', () => {
  assert.equal(detectRedFlag('I have crushing chest pain').esiLevel, 1);
  assert.equal(detectRedFlag('I think I am having a heart attack').esiLevel, 1);
  assert.equal(detectRedFlag('I cannot breathe').esiLevel, 1);
  assert.equal(detectRedFlag('slurred speech and face droop').ruleId, 'STROKE_FAST');
  assert.equal(detectRedFlag('I want to kill myself').ruleId, 'CRISIS_SELF_HARM');
});

test('05. Deterministic Red-Flag Matrix detects Spanish & Vietnamese ESI-1 emergencies', () => {
  assert.equal(detectRedFlag('Tengo dolor de pecho o un infarto').esiLevel, 1);
  assert.equal(detectRedFlag('Tôi bị đau ngực và khó thở').esiLevel, 1);
});

test('06. Session creation resists Object.prototype pollution (constructor / toString)', () => {
  const protoSess = createCallSession({ patientId: 'constructor', language: 'toString' });
  assert.equal(protoSess.patientId, 'PT_4821');
  assert.equal(protoSess.language, 'en-US');
});

test('07. DTMF security gate rejects 8-digit DOB without pendingAction', () => {
  const noPending = createCallSession({ patientId: 'PT_4821' });
  let npRes;
  for (const d of '04191978') npRes = handleDtmfDigit(noPending, d);
  assert.equal(npRes.status, 'no_pending_action');
  assert.equal(noPending.dobVerified, false);
});

test('08. Live EN -> VI language switch emits Twilio language frame and ESI-3 pediatric triage', () => {
  const ped = createCallSession({ patientId: 'PT_7319', language: 'en-US' });
  const r1 = handlePromptTurn(ped, 'Con tôi bị sốt 38.9 độ, nói tiếng Việt nhé');
  assert.equal(ped.language, 'vi-VN');
  assert.equal(ped.esiLevel, 3);
  assert.ok(r1.actions.some((a) => a.type === 'language' && a.ttsLanguage === 'vi-VN'));
});

test('09. Live EN -> ES language switch emits Twilio es-ES language control frame', () => {
  const esSess = createCallSession({ patientId: 'PT_4821', language: 'en-US' });
  const res = handlePromptTurn(esSess, 'Hola, necesito hablar en español por favor');
  assert.equal(esSess.language, 'es-ES');
  assert.ok(res.actions.some((a) => a.type === 'language' && a.ttsLanguage === 'es-ES'));
});

test('10. Valid 8-digit DTMF DOB verifies identity and generates HL7 FHIR R4 Bundle', () => {
  const ped = createCallSession({ patientId: 'PT_7319', language: 'en-US' });
  handlePromptTurn(ped, 'Con tôi bị sốt 38.9 độ, nói tiếng Việt nhé');
  let lastDtmf;
  for (const d of '11082019') lastDtmf = handleDtmfDigit(ped, d);
  assert.equal(lastDtmf.status, 'verified');
  assert.equal(ped.dobVerified, true);
  assert.equal(ped.handoffData.resourceType, 'Bundle');
  assert.equal(ped.handoffData.type, 'collection');
  assert.equal(ped.handoffData.entry.length, 2);
});

test('11. Already-verified session never locks or ends on extra DTMF digits', () => {
  const ped = createCallSession({ patientId: 'PT_7319', language: 'en-US' });
  handlePromptTurn(ped, 'Con tôi bị sốt 38.9 độ, nói tiếng Việt nhé');
  for (const d of '11082019') handleDtmfDigit(ped, d);
  for (let i = 0; i < 24; i += 1) {
    assert.equal(handleDtmfDigit(ped, '9').status, 'already_verified');
  }
  assert.equal(ped.dtmfLocked, false);
  assert.equal(ped.ended, false);
});

test('12. 3-strike DTMF lockout triggers human handoff after 3 mismatched 8-digit attempts', () => {
  const lockSess = createCallSession({ patientId: 'PT_4821' });
  handlePromptTurn(lockSess, 'I need a prescription refill');
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    let res;
    for (const d of '99999999') res = handleDtmfDigit(lockSess, d);
    if (attempt < 3) assert.equal(res.status, 'mismatch');
    else assert.equal(res.status, 'locked');
  }
  assert.equal(lockSess.dtmfLocked, true);
  assert.equal(lockSess.ended, true);
});

test('13. Barge-in handleInterrupt scrubs PHI and never slices [REDACTED_*] mid-token', () => {
  const intSess = createCallSession({ patientId: 'PT_4821' });
  const intOut = handleInterrupt(intSess, 'My phone number is definitely right here at 415-555-0194 and DOB 04191978');
  assert.equal(intOut.aborted, true);
  assert.ok(intSess.redactionsTotal >= 2);
  assert.equal(intSess.transcript.at(-1).text.includes('415-555-0194'), false);
  assert.equal(intSess.transcript.at(-1).text.includes('04191978'), false);
  assert.equal(intSess.transcript.at(-1).text.includes('[REDACTED_P…'), false);
});

test('14. Null and malformed prompt inputs degrade gracefully without throwing', () => {
  const res = handlePromptTurn(null, null);
  assert.ok(typeof res.reply === 'string' && res.reply.length > 0);
});

test('15. Server Twilio HMAC-SHA1 verification enforces exact match and rejects tampering', () => {
  const token = 'test_twilio_secret_token_32chars';
  const url = 'https://clinic.example.com/twiml';
  const params = { CallSid: 'CA123', From: '+14155550100' };
  const sig = computeTwilioSignature(token, url, params);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: sig, fullUrl: url, formParams: params }).ok, true);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: 'bad_sig', fullUrl: url, formParams: params }).ok, false);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: sig, fullUrl: url, formParams: { ...params, CallSid: 'CA999' } }).ok, false);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: '', fullUrl: url, formParams: params }).ok, false);
});

test('16. Browser Web Crypto HMAC-SHA1 matches server node:crypto byte-for-byte & resists hostile objects', async () => {
  const token = 'careline_demo_twilio_token_2026';
  const vectors = [
    { url: 'https://careline-demo.example.com/twiml', params: {} },
    { url: 'https://careline-demo.example.com/twiml', params: { To: '+18005550100', CallSid: 'CA9901842a', From: '+14155550194' } },
    { url: 'wss://careline-demo.example.com/ws/conversation-relay?patientId=PT_4821', params: {} },
  ];
  for (const v of vectors) {
    const serverSig = computeTwilioSignature(token, v.url, v.params);
    const browserRes = await computeTwilioSignatureBrowser(token, v.url, v.params);
    assert.equal(browserRes.signature, serverSig, `Browser vs server HMAC mismatch for ${v.url}`);
    const okCheck = await verifyTwilioSignatureBrowser({
      authToken: token,
      signature: serverSig,
      fullUrl: v.url,
      formParams: v.params,
    });
    assert.equal(okCheck.ok, true);
    const tampered = await verifyTwilioSignatureBrowser({
      authToken: token,
      signature: serverSig,
      fullUrl: v.url,
      formParams: { ...v.params, CallSid: 'CA_TAMPERED' },
    });
    assert.equal(tampered.ok, false);
  }
  const safeBase = buildTwilioSignatureBaseString({ toString: 'boom' }, { k: { toString: 'boom' } });
  assert.equal(safeBase.baseString, 'k');
  assert.equal(typeof computeTwilioSignature({ toString: 'boom' }, { toString: 'boom' }, { a: { toString: 'boom' } }), 'string');
});

test('17. TwiML XML escaping and external API SSRF allowlist enforce strict boundaries', () => {
  const xml = buildConversationRelayTwiml({ wsUrl: 'wss://a.test/ws?x=1&y=2', welcomeGreeting: 'Hi <patient> & "guest"' });
  assert.equal(xml.includes('&amp;'), true);
  assert.equal(xml.includes('&lt;patient&gt;'), true);
  assert.equal(xml.includes('&quot;guest&quot;'), true);

  assert.equal(validateExternalApiUrl('https://api.openai.com/v1/chat/completions'), 'https://api.openai.com/v1/chat/completions');
  assert.throws(() => validateExternalApiUrl('http://api.openai.com/v1'));
  assert.throws(() => validateExternalApiUrl('https://evil.example.com/v1'));
  assert.throws(() => validateExternalApiUrl('https://api.openai.com/v1?key=secret'));
  assert.throws(() => validateExternalApiUrl({ toString: 'boom' }));
});

test('18. Hardened HTTP server sets CSP/XFO/nosniff headers and blocks path traversal & // URLs', async () => {
  const server = createCareLineServer({ twilioAuthToken: 'tok_18', publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    assert.equal(home.headers.get('x-content-type-options'), 'nosniff');
    assert.match(home.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);
    await home.text();

    const health = await fetch(`${base}/api/health`);
    assert.equal(health.status, 200);
    const hJson = await health.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.signatureEnforced, true);

    const pub = path.join(ROOT, 'public');
    assert.equal(resolveStaticFile(pub, '/../package.json'), null);
    assert.equal(resolveStaticFile(pub, '/%2e%2e/package.json'), null);

    const ds = await rawHttp(port, '//evil.test/x');
    assert.equal(ds.status, 400);
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('19. /twiml enforces HMAC-SHA1 on GET & POST and allowlists query lang parameter', async () => {
  const token = 'twilio_hmac_test_secret_019';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const badTwiml = await fetch(`${base}/twiml`, { method: 'POST', body: 'CallSid=CA1' });
    assert.equal(badTwiml.status, 403);
    await badTwiml.text();

    const sigGet = computeTwilioSignature(token, 'https://clinic.test/twiml?lang=xx-INVALID', {});
    const okGet = await fetch(`${base}/twiml?lang=xx-INVALID`, { headers: { 'x-twilio-signature': sigGet } });
    assert.equal(okGet.status, 200);
    const getXml = await okGet.text();
    assert.match(getXml, /<ConversationRelay/);
    assert.match(getXml, /language="en-US"/);
    assert.equal(getXml.includes('xx-INVALID'), false);

    const sigPost = computeTwilioSignature(token, 'https://clinic.test/twiml', { CallSid: 'CA99' });
    const okPost = await fetch(`${base}/twiml`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-twilio-signature': sigPost },
      body: 'CallSid=CA99',
    });
    assert.equal(okPost.status, 200);
    await okPost.text();
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('20. /twiml neutralizes hostile X-Forwarded-Proto: javascript header', async () => {
  const devSrv = createCareLineServer({ twilioAuthToken: '', publicBaseUrl: '' });
  await new Promise((r) => devSrv.listen(0, '127.0.0.1', r));
  try {
    const devRes = await fetch(`http://127.0.0.1:${devSrv.address().port}/twiml`, {
      headers: { 'x-forwarded-proto': 'javascript' },
    });
    const devXml = await devRes.text();
    assert.equal(devXml.includes('javascript:'), false);
    assert.match(devXml, /url="ws:\/\//);
  } finally {
    const closed = new Promise((r) => devSrv.close(r));
    devSrv.closeAllConnections?.();
    await closed;
  }
});

test('21. JSON API enforces 415/403/400/413 guards and serves /api/phi/redact cleanly', async () => {
  const server = createCareLineServer({ twilioAuthToken: 'tok_21', publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const r415 = await fetch(`${base}/api/triage/turn`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' });
    assert.equal(r415.status, 415);
    await r415.text();

    const r403 = await fetch(`${base}/api/triage/turn`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.test' }, body: '{}' });
    assert.equal(r403.status, 403);
    await r403.text();

    const r400 = await fetch(`${base}/api/triage/turn`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{bad' });
    assert.equal(r400.status, 400);
    await r400.text();

    const r413 = await fetch(`${base}/api/triage/turn`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ prompt: 'A'.repeat(70 * 1024) }) });
    assert.equal(r413.status, 413);
    await r413.text();

    const rPhi = await fetch(`${base}/api/phi/redact`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'SSN 123-45-6789' }),
    });
    assert.equal(rPhi.status, 200);
    const phiJson = await rPhi.json();
    assert.equal(phiJson.text.includes('123-45-6789'), false);
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('22. RFC-6455 /ws/conversation-relay blocks CSWSH Origin, unsigned same-origin, and wrong-protocol signatures', async () => {
  const token = 'ws_hmac_secret_token_022';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const cswsh = await wsRawUpgrade({ port, headers: { Origin: 'https://attacker.evil' } });
    assert.equal(cswsh.status, 403);
    cswsh.sock.destroy();

    const spoof = await wsRawUpgrade({ port, headers: { Origin: `http://127.0.0.1:${port}` } });
    assert.equal(spoof.status, 403);
    spoof.sock.destroy();

    const badProtoSig = computeTwilioSignature(token, 'https://clinic.test/ws/conversation-relay', {});
    const wrongProto = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': badProtoSig } });
    assert.equal(wrongProto.status, 403);
    wrongProto.sock.destroy();
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('23. RFC-6455 /ws/conversation-relay accepts signed wss:// setup and blocks callSid hijacking', async () => {
  const token = 'ws_hmac_secret_token_023';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const sig = computeTwilioSignature(token, 'wss://clinic.test/ws/conversation-relay', {});
    const live = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': sig } });
    assert.equal(live.status, 101);

    sendMaskedText(live.sock, JSON.stringify({ type: 'setup', callSid: 'CA_LIVE_23' }));
    const greet = JSON.parse(await readNextWsText(live.sock));
    assert.equal(greet.type, 'text');
    assert.match(greet.token, /CareLine Clinical Triage/);

    const hijack = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': sig } });
    assert.equal(hijack.status, 101);
    sendMaskedText(hijack.sock, JSON.stringify({ type: 'setup', callSid: 'CA_LIVE_23', customParameters: { patientId: 'PT_7319' } }));
    const hijackResp = JSON.parse(await readNextWsText(hijack.sock));
    assert.equal(hijackResp.type, 'error');
    hijack.sock.destroy();
    live.sock.destroy();
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('24. RFC-6455 /ws/conversation-relay handles interrupt, hostile frames, and cardiac 911 escalation', async () => {
  const token = 'ws_hmac_secret_token_024';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  try {
    const sig = computeTwilioSignature(token, 'wss://clinic.test/ws/conversation-relay', {});
    const live = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': sig } });
    assert.equal(live.status, 101);

    sendMaskedText(live.sock, JSON.stringify({ type: 'setup', callSid: 'CA_LIVE_24' }));
    await readNextWsText(live.sock);

    sendMaskedText(live.sock, JSON.stringify({ type: 'interrupt', utteranceUntilInterrupt: 'CareLine' }));
    sendMaskedText(live.sock, 'null');
    sendMaskedText(live.sock, JSON.stringify({ type: 'prompt', voicePrompt: { toString: 'boom' } }));
    sendMaskedText(live.sock, JSON.stringify({ type: 'prompt', voicePrompt: 'I have crushing chest pain in my left arm!' }));
    const alertFrame = JSON.parse(await readNextWsText(live.sock));
    assert.equal(alertFrame.type, 'text');
    assert.match(alertFrame.token, /911/);
    live.sock.destroy();
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});
