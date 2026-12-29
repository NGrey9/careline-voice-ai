// Browser & Node.js 20+ Web Crypto (crypto.subtle) Twilio X-Twilio-Signature HMAC-SHA1 Verifier.
// Byte-identical to server/twilio_security.mjs (Twilio exact spec: fullUrl + sorted(key + value)).

function safeStr(val) {
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return '';
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function buildTwilioSignatureBaseString(fullUrl, formParams = {}) {
  let payload = safeStr(fullUrl);
  let keyCount = 0;
  if (formParams && typeof formParams === 'object' && !Array.isArray(formParams)) {
    const keys = Object.keys(formParams).sort();
    keyCount = keys.length;
    for (const k of keys) {
      payload += k + safeStr(formParams[k]);
    }
  }
  return { baseString: payload, keyCount };
}

export async function computeTwilioSignatureBrowser(authToken, fullUrl, formParams = {}) {
  const tokenStr = safeStr(authToken);
  const { baseString, keyCount } = buildTwilioSignatureBaseString(fullUrl, formParams);
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(tokenStr),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const sigBuf = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(baseString));
  const signature = bytesToBase64(new Uint8Array(sigBuf));
  return { signature, baseString, keyCount };
}

export async function verifyTwilioSignatureBrowser({
  authToken,
  signature,
  fullUrl,
  formParams = {},
} = {}) {
  const tokenStr = safeStr(authToken);
  const { baseString, keyCount } = buildTwilioSignatureBaseString(fullUrl, formParams);
  if (!tokenStr) {
    return {
      ok: true,
      mode: 'dev_no_token',
      expected: '',
      baseString,
      keyCount,
      reason: 'Dev mode (empty auth token)',
    };
  }
  if (typeof signature !== 'string' || !signature.trim()) {
    return {
      ok: false,
      mode: 'rejected',
      expected: '',
      baseString,
      keyCount,
      reason: 'Missing X-Twilio-Signature header',
    };
  }
  const { signature: expected } = await computeTwilioSignatureBrowser(tokenStr, fullUrl, formParams);
  const provided = signature.trim();
  const valid = timingSafeEqualStrings(provided, expected);
  return valid
    ? {
        ok: true,
        mode: 'verified_hmac_sha1',
        expected,
        baseString,
        keyCount,
        reason: 'Constant-time HMAC-SHA1 match (HTTP 200)',
      }
    : {
        ok: false,
        mode: 'rejected',
        expected,
        baseString,
        keyCount,
        reason: 'X-Twilio-Signature mismatch (HTTP 403 Forbidden)',
      };
}
