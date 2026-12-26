// Entrypoint for CareLine AI — Twilio ConversationRelay Clinical Voice AI Server.
import { createCareLineServer } from './http_server.mjs';

const rawPort = process.env.PORT ?? '4410';
if (!/^\d+$/.test(String(rawPort))) {
  console.error(`Invalid PORT: ${rawPort}`);
  process.exit(1);
}
const port = Number(rawPort);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error(`PORT out of range: ${port}`);
  process.exit(1);
}
const host = process.env.HOST || '127.0.0.1';
if (!process.env.TWILIO_AUTH_TOKEN) {
  console.warn('[WARN] TWILIO_AUTH_TOKEN is not set — Twilio HMAC-SHA1 verification is disabled (local dev only).');
}
const server = createCareLineServer();
server.listen(port, host, () => {
  console.log(`CareLine AI listening on http://${host}:${port} (TwiML: /twiml | WS: /ws/conversation-relay)`);
});
