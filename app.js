/**
 * app.js
 * Main UI controller for PII Scrubber.
 * Zero network calls (no fetch / XMLHttpRequest), strict DOM textContent escaping.
 */

import { computeVerhoeffDigit } from './validators.js';
import { detectEntities, ENTITY_TYPES } from './detectors.js';
import { redactText, REDACTION_MODES, createPseudonymizer } from './redactor.js';
import { sanitizeCSV } from './csv.js';

const PREVIEW_CHUNK_SIZE = 80000; // 80K chars per diff page so 1MB+ inputs stay smooth
const DEBOUNCE_MS = 180;

const state = {
  rawText: '',
  sanitizedText: '',
  fileName: '',
  fileExt: 'txt',
  isCSV: false,
  mode: REDACTION_MODES.FULL,
  typedFullMask: true,
  revealOriginals: false,
  enabledTypes: {
    EMAIL: true,
    PHONE: true,
    IP_ADDRESS: true,
    PAN: true,
    AADHAAR: true,
    CREDIT_CARD: true,
  },
  matches: [],
  replacements: [],
  mappings: [],
  previewPage: 0,
};

// DOM elements
const rawInput = document.getElementById('rawInput');
const fileInput = document.getElementById('fileInput');
const fileMeta = document.getElementById('fileMeta');
const loadSampleBtn = document.getElementById('loadSampleBtn');
const clearBtn = document.getElementById('clearBtn');
const copyBtn = document.getElementById('copyBtn');
const downloadBtn = document.getElementById('downloadBtn');
const csvModeToggle = document.getElementById('csvModeToggle');
const typedFullMaskToggle = document.getElementById('typedFullMaskToggle');
const typedMaskWrapper = document.getElementById('typedMaskWrapper');
const themeToggleBtn = document.getElementById('themeToggleBtn');
const originalDiff = document.getElementById('originalDiff');
const sanitizedDiff = document.getElementById('sanitizedDiff');
const activeModeBadge = document.getElementById('activeModeBadge');
const totalEntitiesStat = document.getElementById('totalEntitiesStat');
const luhnFailedStat = document.getElementById('luhnFailedStat');
const inputSizeStat = document.getElementById('inputSizeStat');
const perfStat = document.getElementById('perfStat');
const mappingSection = document.getElementById('mappingSection');
const mappingTableBody = document.getElementById('mappingTableBody');
const revealOriginalsToggle = document.getElementById('revealOriginalsToggle');
const originalColHeader = document.getElementById('originalColHeader');
const largePreviewBanner = document.getElementById('largePreviewBanner');
const largePreviewText = document.getElementById('largePreviewText');
const prevChunkBtn = document.getElementById('prevChunkBtn');
const nextChunkBtn = document.getElementById('nextChunkBtn');
const toastEl = document.getElementById('toast');

let debounceTimer = null;
let toastTimer = null;
let isSyncingScroll = false;

function showToast(message) {
  toastEl.textContent = message;
  toastEl.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.classList.add('hidden');
  }, 2400);
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Generate realistic fake sample data (using Verhoeff check digit for valid fake Aadhaar).
 */
function buildSampleText() {
  const aadhaar1 = '23456789012' + computeVerhoeffDigit('23456789012');
  const aadhaar2 = '98765432109' + computeVerhoeffDigit('98765432109');
  const fmtAadhaar1 = `${aadhaar1.slice(0, 4)}-${aadhaar1.slice(4, 8)}-${aadhaar1.slice(8, 12)}`;

  return [
    '=== Customer Support Audit Log (FAKE SAMPLE DATA) ===',
    'Ticket #101: User Rahul Sharma (rahul.sharma@example.com) called from +91 98765-43210.',
    'Follow-up email sent to RAHUL.SHARMA@example.com and priya.nair@sample.org.',
    `KYC details: PAN ABCPD1234F, Aadhaar ${fmtAadhaar1}, Secondary Aadhaar ${aadhaar2}.`,
    'Invalid PAN test (should NOT match): ABCZE1234F | Invalid Aadhaar (starts with 1): 1234-5678-9012',
    'Server access logs: client IP 192.168.10.45, gateway 10.0.0.1, invalid IP 999.168.1.1, IPv6 2001:db8::1.',
    'Payment Visa (valid Luhn): 4111-1111-1111-1111 | Mastercard (valid Luhn): 5500 0000 0000 0004',
    'Random 16-digit ref (invalid Luhn - skipped): 4111-1111-1111-1112 and 4921847291038472',
    'International contacts: US +1 (555) 234-5678, UK +44 20 7946 0958, Local 9876543210.',
    'Duplicate check: rahul.sharma@example.com | Phone 98765 43210 | Card 4111111111111111',
  ].join('\n');
}

/**
 * Render a text slice with highlighted spans safely using DOM TextNodes (no raw innerHTML).
 */
function renderHighlightedSlice(container, text, spans, startOffset, endOffset, isSanitized) {
  container.textContent = '';
  if (!text) return;

  const frag = document.createDocumentFragment();
  let cursor = startOffset;

  for (const sp of spans) {
    const spStart = isSanitized ? sp.sanStart : sp.start;
    const spEnd = isSanitized ? sp.sanEnd : sp.end;

    if (spEnd <= startOffset) continue;
    if (spStart >= endOffset) break;

    const clampedStart = Math.max(spStart, startOffset);
    const clampedEnd = Math.min(spEnd, endOffset);

    if (clampedStart > cursor) {
      frag.appendChild(document.createTextNode(text.slice(cursor, clampedStart)));
    }

    const mark = document.createElement('mark');
    mark.className = isSanitized ? `hl hl-SAN hl-${sp.type}` : `hl hl-${sp.type}`;
    mark.title = sp.type;
    mark.textContent = text.slice(clampedStart, clampedEnd);
    frag.appendChild(mark);

    cursor = clampedEnd;
  }

  if (cursor < endOffset) {
    frag.appendChild(document.createTextNode(text.slice(cursor, endOffset)));
  }

  container.appendChild(frag);
}

function renderDiffViews() {
  const text = state.rawText;
  const totalLen = text.length;

  if (totalLen <= PREVIEW_CHUNK_SIZE) {
    largePreviewBanner.classList.add('hidden');
    renderHighlightedSlice(originalDiff, text, state.matches, 0, totalLen, false);
    renderHighlightedSlice(sanitizedDiff, state.sanitizedText, state.replacements, 0, state.sanitizedText.length, true);
    return;
  }

  // Paginated diff preview for 1MB+ inputs so DOM stays responsive
  const totalPages = Math.ceil(totalLen / PREVIEW_CHUNK_SIZE);
  state.previewPage = Math.max(0, Math.min(state.previewPage, totalPages - 1));
  const origStart = state.previewPage * PREVIEW_CHUNK_SIZE;
  const origEnd = Math.min(origStart + PREVIEW_CHUNK_SIZE, totalLen);

  largePreviewBanner.classList.remove('hidden');
  largePreviewText.textContent =
    `Large input (${formatBytes(totalLen)}): showing diff page ${state.previewPage + 1} of ${totalPages} ` +
    `(full text is sanitized for Copy & Download).`;
  prevChunkBtn.disabled = state.previewPage === 0;
  nextChunkBtn.disabled = state.previewPage >= totalPages - 1;

  renderHighlightedSlice(originalDiff, text, state.matches, origStart, origEnd, false);

  // Align sanitized window offset with original window offset
  let startDelta = 0;
  let endDelta = 0;
  for (const r of state.replacements) {
    const diff = r.replacement.length - r.original.length;
    if (r.origEnd <= origStart) startDelta += diff;
    if (r.origEnd <= origEnd) endDelta += diff;
    else break;
  }
  const sanStart = Math.max(0, origStart + startDelta);
  const sanEnd = Math.min(state.sanitizedText.length, Math.max(sanStart, origEnd + endDelta));
  renderHighlightedSlice(sanitizedDiff, state.sanitizedText, state.replacements, sanStart, sanEnd, true);
}

function renderMappingTable() {
  const showTable = state.mode === REDACTION_MODES.PSEUDO && state.mappings.length > 0;
  mappingSection.classList.toggle('hidden', !showTable);
  if (!showTable) return;

  originalColHeader.classList.toggle('hidden', !state.revealOriginals);
  mappingTableBody.textContent = '';

  const frag = document.createDocumentFragment();
  for (const item of state.mappings) {
    const tr = document.createElement('tr');

    const tdPlaceholder = document.createElement('td');
    const code = document.createElement('code');
    code.textContent = item.placeholder;
    tdPlaceholder.appendChild(code);

    const tdType = document.createElement('td');
    tdType.textContent = item.type;

    const tdCount = document.createElement('td');
    tdCount.textContent = String(item.count);

    tr.appendChild(tdPlaceholder);
    tr.appendChild(tdType);
    tr.appendChild(tdCount);

    if (state.revealOriginals) {
      const tdOrig = document.createElement('td');
      tdOrig.textContent = item.original;
      tr.appendChild(tdOrig);
    }

    frag.appendChild(tr);
  }
  mappingTableBody.appendChild(frag);
}

function processInput() {
  const t0 = performance.now();
  const text = state.rawText;

  if (!text) {
    state.sanitizedText = '';
    state.matches = [];
    state.replacements = [];
    state.mappings = [];
    totalEntitiesStat.textContent = '0';
    luhnFailedStat.textContent = '0';
    inputSizeStat.textContent = '0 B';
    perfStat.textContent = '0 ms';
    for (const type of Object.values(ENTITY_TYPES)) {
      const el = document.getElementById(`count-${type}`);
      if (el) el.textContent = '0';
    }
    renderDiffViews();
    renderMappingTable();
    return;
  }

  let countsByType;
  let luhnFailedCount = 0;
  let totalEntities = 0;

  if (state.isCSV) {
    const csvRes = sanitizeCSV(text, state.mode, state.enabledTypes, {
      typedFullMask: state.typedFullMask,
    });
    state.sanitizedText = csvRes.sanitizedText;
    countsByType = csvRes.countsByType;
    luhnFailedCount = csvRes.luhnFailedCount;
    totalEntities = csvRes.totalEntities;
    state.mappings = csvRes.pseudonymizer.getMappings();

    // For visual diff highlighting on raw CSV, run detect + redact for display spans
    const det = detectEntities(text, state.enabledTypes);
    state.matches = det.matches;
    const visRed = redactText(text, det.matches, state.mode, {
      typedFullMask: state.typedFullMask,
      pseudonymizer: createPseudonymizer(),
    });
    state.replacements = visRed.replacements;
  } else {
    const det = detectEntities(text, state.enabledTypes);
    const red = redactText(text, det.matches, state.mode, {
      typedFullMask: state.typedFullMask,
    });
    state.matches = det.matches;
    state.sanitizedText = red.sanitizedText;
    state.replacements = red.replacements;
    state.mappings = red.pseudonymizer.getMappings();
    countsByType = det.countsByType;
    luhnFailedCount = det.luhnFailedCount;
    totalEntities = det.matches.length;
  }

  const elapsed = (performance.now() - t0).toFixed(1);

  totalEntitiesStat.textContent = String(totalEntities);
  luhnFailedStat.textContent = String(luhnFailedCount);
  inputSizeStat.textContent = formatBytes(new Blob([text]).size);
  perfStat.textContent = `${elapsed} ms`;

  for (const type of Object.values(ENTITY_TYPES)) {
    const el = document.getElementById(`count-${type}`);
    if (el) el.textContent = String(countsByType[type] || 0);
  }

  renderDiffViews();
  renderMappingTable();
}

function scheduleProcess() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(processInput, DEBOUNCE_MS);
}

// Event Listeners
rawInput.addEventListener('input', () => {
  state.rawText = rawInput.value;
  state.previewPage = 0;
  scheduleProcess();
});

fileInput.addEventListener('change', (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = () => {
    const content = typeof reader.result === 'string' ? reader.result : '';
    state.rawText = content;
    state.fileName = file.name;
    state.fileExt = file.name.toLowerCase().endsWith('.csv') ? 'csv' : 'txt';
    state.isCSV = state.fileExt === 'csv';
    csvModeToggle.checked = state.isCSV;
    state.previewPage = 0;

    rawInput.value = content;
    fileMeta.textContent = `${file.name} (${formatBytes(file.size)})`;
    processInput();
    showToast(`Loaded ${file.name}`);
  };
  reader.onerror = () => {
    showToast('Failed to read file.');
  };
  reader.readAsText(file);
  fileInput.value = '';
});

loadSampleBtn.addEventListener('click', () => {
  const sample = buildSampleText();
  state.rawText = sample;
  state.fileName = 'sample_log.txt';
  state.fileExt = 'txt';
  state.isCSV = false;
  csvModeToggle.checked = false;
  state.previewPage = 0;
  rawInput.value = sample;
  fileMeta.textContent = 'Sample text loaded';
  processInput();
  showToast('Sample noisy text loaded');
});

clearBtn.addEventListener('click', () => {
  state.rawText = '';
  state.fileName = '';
  state.fileExt = 'txt';
  state.isCSV = false;
  state.previewPage = 0;
  rawInput.value = '';
  csvModeToggle.checked = false;
  fileMeta.textContent = '';
  processInput();
  showToast('Cleared');
});

csvModeToggle.addEventListener('change', () => {
  state.isCSV = csvModeToggle.checked;
  state.fileExt = state.isCSV ? 'csv' : 'txt';
  processInput();
});

document.querySelectorAll('input[name="redactionMode"]').forEach((radio) => {
  radio.addEventListener('change', (e) => {
    state.mode = e.target.value;
    typedMaskWrapper.classList.toggle('hidden', state.mode !== REDACTION_MODES.FULL);
    const labels = {
      full: 'Full Mask',
      partial: 'Partial Mask',
      pseudo: 'Consistent Pseudonymization',
    };
    activeModeBadge.textContent = labels[state.mode] || state.mode;
    processInput();
  });
});

typedFullMaskToggle.addEventListener('change', () => {
  state.typedFullMask = typedFullMaskToggle.checked;
  processInput();
});

document.querySelectorAll('#entityFilters input[type="checkbox"]').forEach((cb) => {
  cb.addEventListener('change', () => {
    state.enabledTypes[cb.value] = cb.checked;
    processInput();
  });
});

revealOriginalsToggle.addEventListener('change', () => {
  state.revealOriginals = revealOriginalsToggle.checked;
  renderMappingTable();
});

copyBtn.addEventListener('click', async () => {
  if (!state.sanitizedText) {
    showToast('Nothing to copy');
    return;
  }
  try {
    await navigator.clipboard.writeText(state.sanitizedText);
    showToast('Sanitized output copied to clipboard');
  } catch {
    showToast('Clipboard copy failed');
  }
});

downloadBtn.addEventListener('click', () => {
  if (!state.sanitizedText) {
    showToast('Nothing to download');
    return;
  }
  const baseName = state.fileName || `output.${state.fileExt}`;
  const outName = baseName.startsWith('sanitized_') ? baseName : `sanitized_${baseName}`;
  const mimeType = state.isCSV ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
  const blob = new Blob([state.sanitizedText], { type: mimeType });
  const url = URL.createObjectURL(blob);

  const a = document.createElement('a');
  a.href = url;
  a.download = outName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);

  showToast(`Downloaded ${outName}`);
});

// Synchronized scrolling between Original and Sanitized panels
function syncScroll(source, target) {
  if (isSyncingScroll) return;
  isSyncingScroll = true;
  const maxSrc = source.scrollHeight - source.clientHeight;
  const maxTgt = target.scrollHeight - target.clientHeight;
  if (maxSrc > 0 && maxTgt > 0) {
    const ratio = source.scrollTop / maxSrc;
    target.scrollTop = ratio * maxTgt;
  } else {
    target.scrollTop = source.scrollTop;
  }
  target.scrollLeft = source.scrollLeft;
  requestAnimationFrame(() => {
    isSyncingScroll = false;
  });
}

originalDiff.addEventListener('scroll', () => syncScroll(originalDiff, sanitizedDiff));
sanitizedDiff.addEventListener('scroll', () => syncScroll(sanitizedDiff, originalDiff));

prevChunkBtn.addEventListener('click', () => {
  if (state.previewPage > 0) {
    state.previewPage--;
    renderDiffViews();
  }
});

nextChunkBtn.addEventListener('click', () => {
  state.previewPage++;
  renderDiffViews();
});

// Dark mode toggle
themeToggleBtn.addEventListener('click', () => {
  const html = document.documentElement;
  const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  html.setAttribute('data-theme', next);
  themeToggleBtn.textContent = next === 'dark' ? '☀️ Light Mode' : '🌙 Dark Mode';
});

// Initial render
processInput();
