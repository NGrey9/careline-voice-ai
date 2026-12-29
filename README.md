# CareLine AI — Multilingual Clinical Triage & DTMF-Verified Voice AI Agent

> Built for the **Twilio Voice AI Hackathon** (**Track 1: The Voice AI Agent** · `$30,000 USD` cash pool) — zero-dependency Node.js 20+ **Twilio ConversationRelay** RFC-6455 WebSocket server + offline judge-verifiable simulator with deterministic clinical red-flag safety, privacy-preserving 8-digit keypad DTMF DOB verification, real measured sub-300ms `AbortController` barge-in cancellation, live `en-US ↔ es-ES ↔ vi-VN` language switching, browser Web Crypto `X-Twilio-Signature` HMAC-SHA1 verification, and automatic PHI egress redaction.

> **Multi-Submission Transparency Note (Devpost):** `CareLine AI` is a 100% independent, freshly authored healthcare/clinical Voice AI Agent (Swiss Clinical Light UI, deterministic ESI-1..5 medical red-flag triage, 8-digit keypad DOB privacy gate, HL7 FHIR R4 triage bundle handoff, and PHI scrubbing), completely distinct from our separate Track 1 DevOps SRE build (`RelayOps`) and Track 2 Sci-Fi NPC (`Signal 9`).

---

## Core Clinical & Twilio ConversationRelay Capabilities

1. **Deterministic Red-Flag Clinical Safety Layer (`public/engine/triage_engine.mjs`):**
   - Evaluates every incoming utterance in `<1ms` BEFORE any routine flow across **English (`en-US`), Spanish (`es-ES`), and Vietnamese (`vi-VN`)**.
   - Detects ESI-1 / ESI-2 red flags (*Acute Coronary Syndrome / Chest Pain*, *Stroke FAST signs*, *Airway Anaphylaxis*, *Uncontrolled Hemorrhage*, *Acute Self-Harm / Suicide Crisis*) and immediately triggers a warm 911/988 escalation + `{ type: "end", handoffData }` valid HL7 FHIR R4 `Bundle` (`Encounter` + `Observation`) so an LLM can never misroute an emergency.
2. **Privacy-Preserving 8-Digit Keypad DTMF DOB Gate (`dtmf` frames):**
   - Patients enter sensitive Date of Birth (`MMDDYYYY`) silently on their phone keypad instead of speaking PHI aloud.
   - Verified via constant-time comparison with automatic **3-strike lockout** & live coordinator transfer before authorizing prescription refills or confirming same-day telehealth slots.
3. **Real-Time Multilingual Switching (`{ type: "language" }`) & Measured Sub-300ms Barge-In (`interrupt`):**
   - Emits real Twilio ConversationRelay `{ type: "language", ttsLanguage, transcriptionLanguage }` control frames mid-call when a caller switches to Vietnamese or Spanish.
   - Interactive mid-sentence chunked TTS streaming (`last: false`) + real `performance.now()` `AbortController` cancellation gauge immediately halts active TTS speech on incoming `interrupt` frames.
4. **Offline Browser Web Crypto `X-Twilio-Signature` HMAC-SHA1 Verifier (`public/engine/twilio_sig_browser.mjs`):**
   - Judges can test valid signatures (`HTTP 200`) vs tampered parameter attacks (`HTTP 403`) offline in Tab 2 (`Wire & HMAC`) using `crypto.subtle` HMAC-SHA1 verified byte-identical to `server/twilio_security.mjs`.
5. **Automatic PHI Egress Redaction (`public/engine/phi_redactor.mjs`):**
   - Deterministic, non-backtracking linear-time scrubbing of SSNs, MRNs, formatted & 8-digit DOBs, phone numbers, email addresses, and API keys across transcripts and logs (hardened against `{ toString: "boom" }` and `Object.create(null)` inputs).
6. **Production-Hardened RFC-6455 Server (`server/http_server.mjs`, `server/ws_rfc6455.mjs`, `server/twilio_security.mjs`):**
   - Zero third-party npm packages required (`Node.js >= 20`, **24/24 `node --test` tests passing**).
   - Constant-time `X-Twilio-Signature` HMAC-SHA1 validation on `GET`/`POST /twiml` AND `/ws/conversation-relay` (never bypassable via spoofed `Origin` when `TWILIO_AUTH_TOKEN` is set), CSWSH `403` Origin guard, bounded `MAX_SESSIONS=120`, `415`/`403`/`400`/`413`/`// -> 400`, and `realpathSync` static boundary protection.

---

## Quick Start (Zero Dependencies · Node.js >= 20)

```bash
# 1. Run full automated test suite (24/24 tests: PHI, triage, Web Crypto vs Node HMAC parity, HTTP & RFC-6455 WS)
npm test

# 2. Launch CareLine AI server locally
npm start
# Open http://127.0.0.1:4410
# TwiML Webhook: http://127.0.0.1:4410/twiml
# ConversationRelay WebSocket: ws://127.0.0.1:4410/ws/conversation-relay
```

### Connecting a Live Twilio Phone Number ($0 via Hackathon Promo Code)

1. Copy `.env.example` to `.env` and set `TWILIO_AUTH_TOKEN` + `PUBLIC_BASE_URL` (e.g. `https://<your-ngrok-or-render-host>`).
2. In Twilio Console -> Phone Numbers -> Voice Configuration, set **A Call Comes In** webhook (`HTTP POST`) to `https://<your-host>/twiml`.
3. Call your Twilio number — Twilio connects via `<ConversationRelay>` directly to `/ws/conversation-relay` with HMAC-SHA1 authentication enabled.

## License

MIT — Copyright (c) 2026 Thanh Nhan Nguyen (`NGrey9`, NhanNT Studio).
