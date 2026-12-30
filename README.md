# PauseProof — Pause before you click

**Live demo:** https://pauseproof.onrender.com
(Free hosting: the first visit after a quiet period can take about a minute.)

**PauseProof checks a suspicious message or link and shows very clearly its threat level, why it looks risky/malicious and says what to do next. Submitted links are never opened.**

## Three layers of checks:
1. **Known threats:** PhishTank(contains 4827 patterns of spams and non-spam messages) lookup of reported phishing links.
2. **Rule checks:** official-domain comparison and scam patterns like urgency, unauthorised OTPs.
3. **AI context:** Google Gemini reads wording and intent.

| Finding | Result |
|---|---|---|
| PhishTank confirms the link, or it does not match the named organisation's official domain | 100%, High Risk |
| Another rule detection | 60% +-, Suspicious |
| Only the AI is concerned, because AI is not fully credential | Unconfirmed, no score | 
| Nothing found and all needed checks completed | 0% |
| Nothing found but a check failed | Verification incomplete |

The score is a detection level of malicious input.

## Tech stack
React, TypeScript, Tailwind CSS, Vite, Node.js, Express, Zod, Google Gemini API, PhishTank, Render.

## Architecture
Browser (React) -> POST /api/analyze (Express)
    1. Validate input with Zod
    2. In parallel: PhishTank lookup and Gemini analysis
    3. Official-domain comparison and rule checks
    4. Combine into one signal, validate the response with Zod
Browser <- result, evidence, next steps
File	                                                            Purpose
server.ts	                                                        API, rate limit, combines the checks
server/geminiAnalyzer.ts	                                        Gemini request and reply validation
server/phishtank.ts	                                              Known-threat lookup
shared/domainVerifier.ts, shared/officialDomains.ts	              Link extraction and domain comparison
shared/detection.ts	                                              Rules and score
shared/schemas.ts	                                                Zod schemas
tests/	                                                          Automated tests

## API
POST /api/analyze with JSON such as:

## Run locally
Needs Node.js 22.18 or newer.

    npm install
    npm run dev

Copy `.env.example` to `.env` and set `GEMINI_API_KEY` (`PHISHTANK_APP_KEY` is optional). Open http://localhost:3000.

## Testing
`npm test` runs the automated tests. Rule checks on 1,561 held-out messages from the UCI SMS Spam Collection: precision 86.3%, recall 35.9%, F1 50.7%, accuracy 91.4% (calling everything safe would score about 87.7%). See `EVALUATION.md`.

## Limitations
- The rules miss some spam messages.
- I can't found PhishTank API keys because they stopped new user registration in 2020, and it remained closed as of June 2026.
- The attachment of screenshots can't be possible till now.
- Messages are sent to the PauseProof server(`render.com`) and `Gemini`. Do not paste real OTPs, PINs or passwords.
