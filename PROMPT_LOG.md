# Prompt Log

| # | Timestamp | Prompt Summary | Changes Made | Issues Found & Fixed |
|---|-----------|----------------|--------------|----------------------|
| 1 | 2026-11-27T12:05:33+05:30 | Initial request to build "PII Scrubber", a 100% client-side browser-only data sanitization tool with validators, detectors, 3 redaction modes, live diff view, CSV/TXT export, unit tests, and docs. | Created `validators.js`, `detectors.js`, `redactor.js`, `csv.js`, `index.html`, `styles.css`, `app.js`, `tests.html`, `tests.js`, `README.md`, and `PROMPT_LOG.md`. | 1. Fixed Node.js runner condition in `tests.js` for Windows file URLs.<br>2. Replaced a randomly Luhn-valid test number in `tests.js` with a Luhn-invalid one (`4921847291038472`).<br>3. Tightened `cardRe` in `detectors.js` so space-separated adjacent numbers do not bridge into a 19-digit candidate. |
