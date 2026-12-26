# Twilio Voice AI Hackathon — Submission Dossier (`CareLine AI`)

- **Hackathon:** Twilio Voice AI Hackathon (`$30,000 USD` pure cash · `2 × $7,500` + `2 × $3,000` + `6 × $1,500` Honorable Mentions)
- **Track:** **Track 1 — The Voice AI Agent**
- **Project Name:** **CareLine AI**
- **Tagline:** Multilingual Clinical Intake, Zero-Hallucination 911 Red-Flag Triage & Keypad DTMF DOB Verification over Twilio ConversationRelay.
- **Builder:** Thanh Nhan Nguyen (`NGrey9` / NhanNT Studio)
- **License:** MIT
- **GitHub Repository:** `https://github.com/NGrey9/careline-voice-ai`
- **Live Interactive Demo:** `https://ngrey9.github.io/nhannt-studio/demos/careline-voice-ai/`

---

## 1. Problem & Clinical Voice AI Impact

Over 65% of outpatient clinic phone queues consist of routine prescription refills and same-day symptom inquiries — yet deploying naive voice LLMs on healthcare hotlines creates three severe risks:
1. **Life-Threatening Misrouting:** A caller experiencing cardiac chest pain or stroke signs can never wait through 30 seconds of chatbot small talk or be scheduled for "next Tuesday."
2. **Spoken PHI Leakage:** Reading Dates of Birth aloud in waiting rooms or over noisy PSTN lines leaks sensitive health identifiers and causes ASR transcription errors.
3. **Language Barriers:** Multilingual patients (`es-ES`, `vi-VN`) frequently switch languages mid-call when describing pediatric fevers or acute pain.

**CareLine AI** solves all three natively on **Twilio ConversationRelay**:
- Deterministic `<1ms` multilingual red-flag engine (`ESI-1` / `ESI-2`) with instant `<5ms` `AbortController` barge-in (`interrupt`) and `{ type: "end", handoffData }` 911 warm-transfer payload.
- Silent **8-digit phone keypad DTMF DOB verification** (`dtmf` frames) with constant-time validation and 3-strike lockout.
- Automatic mid-call `{ type: "language" }` frame switching (`en-US` ↔ `es-ES` ↔ `vi-VN`) and non-backtracking PHI egress redaction across transcripts & wire logs.

---

## 2. Two-Minute Demo Walkthrough Script

1. **0:00–0:35 — Routine Rx Refill + PHI Scrubbing + DTMF DOB Gate:** Start on **Live Triage Console**. Show automatic phone-number redaction (`[REDACTED_PHONE]`) in the caller transcript. Click **Auto** (or dial `04191978`) on the DTMF keypad — watch all 8 masked pips turn teal (`VERIFIED · 8/8`) and authorize `Lisinopril 10mg` (`RX-90412`) with zero spoken DOB!
2. **0:35–1:10 — Mid-Sentence Barge-In Cardiac 911 Override:** Click **⚡ 911 Chest Pain**. Show the `<5ms` `AbortController` barge-in interrupt halting the greeting and the deterministic **ESI-1 911 ALERT** overriding routine intake to emit immediate `{ type: "end", handoffData }` emergency transfer.
3. **1:10–1:40 — Live Vietnamese Pediatric Fever Switch (`en-US` → `vi-VN`):** Click **Pediatric Fever (VI)**. Switch to **Wire & TwiML** tab to show the real emitted Twilio `{ type: "language", ttsLanguage: "vi-VN", transcriptionLanguage: "vi-VN" }` control frame, verified `/twiml` XML, and valid HL7 FHIR R4 `Bundle` (`Encounter` + `Observation`) JSON handoff.
4. **1:40–2:00 — PHI Guard & Safety Audit:** Open **PHI Guard & Safety** tab to demonstrate live SSN/MRN/DOB/email/phone scrubbing and review verified `X-Twilio-Signature` HMAC-SHA1 + CSWSH `403` security invariants.
