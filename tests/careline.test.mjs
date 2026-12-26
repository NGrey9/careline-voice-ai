import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import net from 'node:net';
import { redactPhi } from '../public/engine/phi_redactor.mjs';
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
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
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

test('1. PHI redaction scrubs SSN, MRN, DOB, phones, emails, API keys with zero leaks', () => {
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
  assert.equal(redactPhi(null).text, '');
});

test('2. Deterministic Red-Flag Clinical Safety, EN->VI Language Switch & 3-Strike DTMF Gate', () => {
  // Red-flag cardiac, airway, stroke & self-harm detection across EN / ES / VI
  assert.equal(detectRedFlag('I have crushing chest pain').esiLevel, 1);
  assert.equal(detectRedFlag('I think I am having a heart attack').esiLevel, 1);
  assert.equal(detectRedFlag('I cannot breathe').esiLevel, 1);
  assert.equal(detectRedFlag('Tengo dolor de pecho o un infarto').esiLevel, 1);
  assert.equal(detectRedFlag('Tôi bị đau ngực và khó thở').esiLevel, 1);
  assert.equal(detectRedFlag('slurred speech and face droop').ruleId, 'STROKE_FAST');
  assert.equal(detectRedFlag('I want to kill myself').ruleId, 'CRISIS_SELF_HARM');

  // Object.prototype lookup safety
  const protoSess = createCallSession({ patientId: 'constructor', language: 'toString' });
  assert.equal(protoSess.patientId, 'PT_4821');
  assert.equal(protoSess.language, 'en-US');

  // DTMF without pendingAction MUST NOT silently authorize Rx refill
  const noPending = createCallSession({ patientId: 'PT_4821' });
  let npRes;
  for (const d of '04191978') npRes = handleDtmfDigit(noPending, d);
  assert.equal(npRes.status, 'no_pending_action');
  assert.equal(noPending.dobVerified, false);

  // Language switch + pediatric urgent ESI-3 + DTMF DOB verify + FHIR R4 Bundle
  const ped = createCallSession({ patientId: 'PT_7319', language: 'en-US' });
  const r1 = handlePromptTurn(ped, 'Con tôi bị sốt 38.9 độ, nói tiếng Việt nhé');
  assert.equal(ped.language, 'vi-VN');
  assert.equal(ped.esiLevel, 3);
  assert.ok(r1.actions.some((a) => a.type === 'language' && a.ttsLanguage === 'vi-VN'));

  // Enter valid 8-digit DOB 11082019
  let lastDtmf;
  for (const d of '11082019') lastDtmf = handleDtmfDigit(ped, d);
  assert.equal(lastDtmf.status, 'verified');
  assert.equal(ped.dobVerified, true);
  assert.equal(ped.handoffData.resourceType, 'Bundle');
  assert.equal(ped.handoffData.type, 'collection');
  assert.equal(ped.handoffData.entry.length, 2);

  // Already-verified call MUST NOT lock on extra digits
  for (let i = 0; i < 24; i++) assert.equal(handleDtmfDigit(ped, '9').status, 'already_verified');
  assert.equal(ped.dtmfLocked, false);
  assert.equal(ped.ended, false);

  // 3-strike DTMF lockout (requires pendingAction)
  const lockSess = createCallSession({ patientId: 'PT_4821' });
  handlePromptTurn(lockSess, 'I need a prescription refill');
  for (let attempt = 1; attempt <= 3; attempt++) {
    let res;
    for (const d of '99999999') res = handleDtmfDigit(lockSess, d);
    if (attempt < 3) assert.equal(res.status, 'mismatch');
    else assert.equal(res.status, 'locked');
  }
  assert.equal(lockSess.dtmfLocked, true);
  assert.equal(lockSess.ended, true);

  // Interrupt redaction counts PHI and never slices [REDACTED_PHONE] mid-token
  const intSess = createCallSession({ patientId: 'PT_4821' });
  const intOut = handleInterrupt(intSess, 'My phone number is definitely right here at 415-555-0194 and DOB 04191978');
  assert.equal(intOut.aborted, true);
  assert.ok(intSess.redactionsTotal >= 2);
  assert.equal(intSess.transcript.at(-1).text.includes('415-555-0194'), false);
  assert.equal(intSess.transcript.at(-1).text.includes('04191978'), false);
  assert.equal(intSess.transcript.at(-1).text.includes('[REDACTED_P…'), false);

  // Null input safety
  assert.ok(handlePromptTurn(null, null).reply.length > 0);
});

test('3. Twilio HMAC-SHA1 signature verification, XML escaping & SSRF allowlist', () => {
  const token = 'test_twilio_secret_token_32chars';
  const url = 'https://clinic.example.com/twiml';
  const params = { CallSid: 'CA123', From: '+14155550100' };
  const sig = computeTwilioSignature(token, url, params);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: sig, fullUrl: url, formParams: params }).ok, true);
  assert.equal(verifyTwilioSignature({ authToken: token, signature: 'bad_sig', fullUrl: url, formParams: params }).ok, false);

  const xml = buildConversationRelayTwiml({ wsUrl: 'wss://a.test/ws?x=1&y=2', welcomeGreeting: 'Hi <patient> & "guest"' });
  assert.equal(xml.includes('&amp;'), true);
  assert.equal(xml.includes('&lt;patient&gt;'), true);

  assert.equal(validateExternalApiUrl('https://api.openai.com/v1/chat/completions'), 'https://api.openai.com/v1/chat/completions');
  assert.throws(() => validateExternalApiUrl('http://api.openai.com/v1'));
  assert.throws(() => validateExternalApiUrl('https://evil.example.com/v1'));
  assert.throws(() => validateExternalApiUrl('https://api.openai.com/v1?key=secret'));
});

test('4. Hardened HTTP server: /twiml HMAC GET+POST, 415/403/400/413, // -> 400, traversal guard', async () => {
  const token = 'twilio_hmac_test_secret_001';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // Security headers on /
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    assert.equal(home.headers.get('x-content-type-options'), 'nosniff');
    await home.text();

    // Static traversal
    const pub = path.join(ROOT, 'public');
    assert.equal(resolveStaticFile(pub, '/../package.json'), null);
    assert.equal(resolveStaticFile(pub, '/%2e%2e/package.json'), null);

    // // -> 400
    const ds = await rawHttp(port, '//evil.test/x');
    assert.equal(ds.status, 400);

    // /twiml rejects missing signature with 403
    const badTwiml = await fetch(`${base}/twiml`, { method: 'POST', body: 'CallSid=CA1' });
    assert.equal(badTwiml.status, 403);
    await badTwiml.text();

    // /twiml accepts valid signed GET (with invalid lang allowlisted back to en-US) and POST
    const sigGet = computeTwilioSignature(token, 'https://clinic.test/twiml?lang=xx-INVALID', {});
    const okGet = await fetch(`${base}/twiml?lang=xx-INVALID`, { headers: { 'x-twilio-signature': sigGet } });
    assert.equal(okGet.status, 200);
    const getXml = await okGet.text();
    assert.match(getXml, /<ConversationRelay/);
    assert.match(getXml, /language="en-US"/);
    assert.equal(getXml.includes('xx-INVALID'), false);

    // X-Forwarded-Proto: javascript MUST NOT leak into TwiML wsUrl (tested on dev server without configured publicBaseUrl)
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
      const c2 = new Promise((r) => devSrv.close(r));
      devSrv.closeAllConnections?.();
      await c2;
    }

    const sigPost = computeTwilioSignature(token, 'https://clinic.test/twiml', { CallSid: 'CA99' });
    const okPost = await fetch(`${base}/twiml`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-twilio-signature': sigPost },
      body: 'CallSid=CA99',
    });
    assert.equal(okPost.status, 200);
    await okPost.text();

    // POST API 415 / 403 / 400 / 413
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
  } finally {
    const closed = new Promise((r) => server.close(r));
    server.closeAllConnections?.();
    await closed;
  }
});

test('5. Live RFC-6455 /ws/conversation-relay: CSWSH 403, signed WS enforcement, barge-in & 911 escalation', async () => {
  const token = 'ws_hmac_secret_token_999';
  const server = createCareLineServer({ twilioAuthToken: token, publicBaseUrl: 'https://clinic.test' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();

  try {
    // Cross-origin CSWSH -> 403
    const cswsh = await wsRawUpgrade({ port, headers: { Origin: 'https://attacker.evil' } });
    assert.equal(cswsh.status, 403);
    cswsh.sock.destroy();

    // Spoofed same-origin WITHOUT X-Twilio-Signature when token is set -> MUST STILL BE 403!
    const spoof = await wsRawUpgrade({ port, headers: { Origin: `http://127.0.0.1:${port}` } });
    assert.equal(spoof.status, 403);
    spoof.sock.destroy();

    // Signing https:// instead of wss:// MUST return 403 (Twilio signs exact wss:// URL from /twiml!)
    const badProtoSig = computeTwilioSignature(token, 'https://clinic.test/ws/conversation-relay', {});
    const wrongProto = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': badProtoSig } });
    assert.equal(wrongProto.status, 403);
    wrongProto.sock.destroy();

    // Valid signed wss:// ConversationRelay WS connection -> 101 + setup + callSid hijack guard + cardiac 911
    const sig = computeTwilioSignature(token, 'wss://clinic.test/ws/conversation-relay', {});
    const live = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': sig } });
    assert.equal(live.status, 101);

    sendMaskedText(live.sock, JSON.stringify({ type: 'setup', callSid: 'CA_LIVE_1' }));
    const greet = JSON.parse(await readNextWsText(live.sock));
    assert.equal(greet.type, 'text');
    assert.match(greet.token, /CareLine Clinical Triage/);

    // Second client attempting to hijack CA_LIVE_1 via setup MUST receive error and NOT overwrite victim
    const hijack = await wsRawUpgrade({ port, headers: { 'X-Twilio-Signature': sig } });
    assert.equal(hijack.status, 101);
    sendMaskedText(hijack.sock, JSON.stringify({ type: 'setup', callSid: 'CA_LIVE_1', customParameters: { patientId: 'PT_7319', language: 'vi-VN' } }));
    const hijackResp = JSON.parse(await readNextWsText(hijack.sock));
    assert.equal(hijackResp.type, 'error');
    hijack.sock.destroy();

    // Barge-in interrupt + emergency cardiac prompt -> must emit 911 text + end handoff
    sendMaskedText(live.sock, JSON.stringify({ type: 'interrupt', utteranceUntilInterrupt: 'CareLine' }));
    sendMaskedText(live.sock, 'null'); // remote crash-safety check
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
