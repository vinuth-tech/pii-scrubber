# PII Scrubber

A 100% client-side, browser-only data sanitization and audit tool built with plain HTML, CSS, and vanilla JavaScript (ES modules). No backend, no build step, and zero network calls.

## Features

- **100% Client-Side Privacy**: Enforced via `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'none'; style-src 'self' 'unsafe-inline'">` and zero `fetch`/`XMLHttpRequest` usage.
- **6 Validated Entity Types**:
  - `EMAIL`: Standard email addresses.
  - `PHONE`: Indian mobile numbers (optional `+91` / `0` prefix, 10 digits starting with `6-9`, spaces/hyphens) and common international formats (`+<country>`).
  - `IP_ADDRESS`: IPv4 (each octet validated `0-255`, no invalid leading zeros) and IPv6 (full and compressed `::` notation).
  - `PAN`: Indian PAN format (`5 letters + 4 digits + 1 letter`), with the 4th character validated against official holder type codes (`P, C, H, F, A, B, G, J, L, T`).
  - `AADHAAR`: 12-digit Aadhaar (optional `4-4-4` grouping with spaces/hyphens, first digit `2-9`), validated using the **Verhoeff checksum**.
  - `CREDIT_CARD`: 13–19 digit card numbers (spaces/hyphens allowed), validated using the **Luhn algorithm**. Random 16-digit numbers that fail Luhn are skipped and counted.
- **Disambiguation & Overlap Resolution**: Keeps the longest, highest-priority valid match so 16-digit cards, 12-digit Aadhaar numbers, and 10-digit phone numbers are never confused.
- **Three Redaction Modes**:
  - **Full Mask**: `[REDACTED_EMAIL]` (or `[REDACTED]` when type labels are toggled off).
  - **Partial Mask**: Preserves safe context (e.g., `XXXX-XXXX-XXXX-1234`, `j***@example.com`, `192.168.X.X`, `XXXXXX3210`, `XXXXXXXX4F`).
  - **Consistent Pseudonymization**: Maps identical normalized values to the same per-type placeholder (`EMAIL_01`, `PHONE_01`, `CARD_01`, etc.) across the entire document, with an audit mapping table (original values hidden by default).
- **Live Side-by-Side Diff & Audit**:
  - Debounced live highlighting with colour-coded legend and synchronized scrolling.
  - Paginated diff preview for 1 MB+ inputs so the browser remains responsive.
  - Per-entity-type filter checkboxes, summary counts, and Luhn-failed skip counter.
- **CSV & TXT Export**:
  - Reads `.txt` and `.csv` via `FileReader`.
  - Sanitizes CSV files cell-by-cell (`csv.js`) to preserve commas, quotes, and row structure.
  - One-click download (`sanitized_<originalname>`) and copy to clipboard.
  - Dark mode toggle.

## How to Run

Because the app uses native ES modules (`<script type="module">`), serve the folder with any static HTTP server:

```bash
# Option 1: Python 3
python -m http.server 8080

# Option 2: Node.js
npx serve .
```

Then open:
- App: `http://localhost:8080/index.html`
- Unit Tests: `http://localhost:8080/tests.html`

You can also run the unit test suite in Node.js:
```bash
node tests.js
```

## Project Structure

```text
├── index.html      # Main UI + strict CSP meta tag
├── styles.css      # Responsive light/dark theme and entity highlight styles
├── app.js          # UI state, FileReader, debounced diff rendering, sync scroll, export
├── detectors.js    # Regex candidate extraction + overlap/disambiguation resolution
├── validators.js   # Luhn, Verhoeff, PAN, IPv4/IPv6, Phone, and Email validators
├── redactor.js     # Full Mask, Partial Mask, and Consistent Pseudonymizer
├── csv.js          # RFC 4180 CSV parser/serializer for cell-by-cell sanitization
├── tests.html      # Browser unit test runner
├── tests.js        # Unit tests (47 assertions)
├── PROMPT_LOG.md   # Mandatory prompt & change log
└── README.md       # Documentation
```

## How Each Validator Works

- **Luhn (`isValidLuhn`)**: Strips spaces/hyphens, checks 13–19 digits (rejecting all-identical digits), doubles every second digit from the right (subtracting 9 if > 9), and verifies `sum % 10 === 0`.
- **Verhoeff (`isValidAadhaar`)**: Strips spaces/hyphens, checks 12 digits starting with `2-9`, and folds digits from right to left through the dihedral group $D_5$ multiplication (`VERHOEFF_D`) and permutation (`VERHOEFF_P`) tables, verifying the final checksum state is `0`.
- **PAN (`isValidPAN`)**: Checks `[A-Z]{5}\d{4}[A-Z]` and verifies the 4th character is in `{P, C, H, F, A, B, G, J, L, T}`.
- **IP (`isValidIPv4`, `isValidIPv6`)**: IPv4 splits on `.`, rejects leading zeros (e.g. `01`), and checks `0 <= octet <= 255`. IPv6 validates 8 hex groups or compressed `::` notation.
- **Phone (`isValidPhone`)**: Validates Indian 10-digit numbers (`6-9` start, optional `+91`/`0`) and `+`-prefixed international numbers (8–15 digits).

## Privacy Approach

- Strict Content Security Policy (`connect-src 'none'`) blocks all outbound network requests at the browser level.
- Zero `fetch`, `XMLHttpRequest`, `WebSocket`, or external CDN assets.
- All DOM rendering uses `document.createTextNode()` and `.textContent` (never raw `innerHTML`) to prevent XSS.

## Known Limitations

- Opening `index.html` directly via `file://` may be blocked by Chromium/Firefox CORS restrictions on ES modules (`<script type="module">`); use a local static server as shown above.
- Context-free regexes cannot distinguish an arbitrary 10-digit non-phone ID starting with `6-9` from an Indian mobile number.
- Pseudonymization normalizes case and separators (`98765 43210` == `98765-43210`), though `+91 9876543210` and `9876543210` remain distinct keys unless normalized to the same prefix.
