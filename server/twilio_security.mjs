// Constant-time Twilio X-Twilio-Signature HMAC-SHA1 validator, TwiML builder & SSRF guard.
import crypto from 'node:crypto';

const ALLOWED_EXTERNAL_HOSTS = new Set([
  'api.openai.com',
  'api.twilio.com',
  'generativelanguage.googleapis.com',
]);

export function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function computeTwilioSignature(authToken, fullUrl, formParams = {}) {
  let payload = String(fullUrl);
  const keys = Object.keys(formParams || {}).sort();
  for (const k of keys) {
    payload += k + String(formParams[k] ?? '');
  }
  return crypto.createHmac('sha1', String(authToken)).update(payload, 'utf8').digest('base64');
}

export function verifyTwilioSignature({ authToken, signature, fullUrl, formParams = {} }) {
  if (!authToken) return { ok: true, mode: 'dev_no_token' };
  if (typeof signature !== 'string' || !signature.trim()) {
    return { ok: false, reason: 'Missing X-Twilio-Signature header' };
  }
  const expected = computeTwilioSignature(authToken, fullUrl, formParams);
  const a = Buffer.from(signature.trim(), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return { ok: false, reason: 'Invalid X-Twilio-Signature length' };
  const valid = crypto.timingSafeEqual(a, b);
  return valid ? { ok: true, mode: 'verified_hmac_sha1' } : { ok: false, reason: 'X-Twilio-Signature mismatch' };
}

export function buildConversationRelayTwiml({ wsUrl, welcomeGreeting, language = 'en-US' }) {
  const safeUrl = escapeXml(wsUrl);
  const safeGreeting = escapeXml(welcomeGreeting);
  const safeLang = escapeXml(language);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Connect>\n    <ConversationRelay url="${safeUrl}" welcomeGreeting="${safeGreeting}" language="${safeLang}" dtmfDetection="true" interruptible="true" />\n  </Connect>\n</Response>\n`;
}

export function validateExternalApiUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error('Malformed external API URL');
  }
  if (parsed.protocol !== 'https:') throw new Error('External API must use https:');
  if (parsed.username || parsed.password) throw new Error('External API URL cannot embed credentials');
  if (parsed.port && parsed.port !== '443') throw new Error('External API must use port 443');
  if (parsed.search || parsed.hash) throw new Error('External API URL cannot carry query/hash secrets');
  if (!ALLOWED_EXTERNAL_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Host "${parsed.hostname}" is not allowlisted`);
  }
  return parsed.toString();
}
