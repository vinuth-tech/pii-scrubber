/**
 * detectors.js
 * Entity detection, validation, and overlap/disambiguation resolution.
 * Pure client-side module with zero external dependencies.
 */

import {
  isValidLuhn,
  isValidAadhaar,
  isValidPAN,
  isValidIPv4,
  isValidIPv6,
  isValidPhone,
  isValidEmail,
} from './validators.js';

export const ENTITY_TYPES = {
  CREDIT_CARD: 'CREDIT_CARD',
  AADHAAR: 'AADHAAR',
  PAN: 'PAN',
  EMAIL: 'EMAIL',
  IP_ADDRESS: 'IP_ADDRESS',
  PHONE: 'PHONE',
};

/**
 * Higher number = higher priority when two matches have equal length.
 */
const TYPE_PRIORITY = {
  CREDIT_CARD: 6,
  AADHAAR: 5,
  PAN: 4,
  EMAIL: 3,
  IP_ADDRESS: 2,
  PHONE: 1,
};

/**
 * Resolve overlapping matches by keeping the longest, highest-priority match.
 * Returns matches sorted by start offset ascending.
 * @param {Array<{type: string, value: string, start: number, end: number}>} candidates
 * @returns {Array<{type: string, value: string, start: number, end: number}>}
 */
export function resolveOverlaps(candidates) {
  const sorted = [...candidates].sort((a, b) => {
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    const prioDiff = (TYPE_PRIORITY[b.type] || 0) - (TYPE_PRIORITY[a.type] || 0);
    if (prioDiff !== 0) return prioDiff;
    return a.start - b.start;
  });

  const selected = [];
  for (const cand of sorted) {
    let overlaps = false;
    for (const sel of selected) {
      if (cand.start < sel.end && cand.end > sel.start) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) {
      selected.push(cand);
    }
  }

  selected.sort((a, b) => a.start - b.start);
  return selected;
}

/**
 * Detect and validate all PII entities in the given text.
 * @param {string} text
 * @param {Object} [enabledTypes] Map of ENTITY_TYPE -> boolean (defaults to all true)
 * @returns {{
 *   matches: Array<{type: string, value: string, start: number, end: number}>,
 *   luhnFailedCount: number,
 *   countsByType: Record<string, number>
 * }}
 */
export function detectEntities(text, enabledTypes = null) {
  if (!text || typeof text !== 'string') {
    return {
      matches: [],
      luhnFailedCount: 0,
      countsByType: {
        EMAIL: 0,
        PHONE: 0,
        IP_ADDRESS: 0,
        PAN: 0,
        AADHAAR: 0,
        CREDIT_CARD: 0,
      },
    };
  }

  const isEnabled = (type) => !enabledTypes || enabledTypes[type] !== false;
  const candidates = [];
  let luhnFailedCount = 0;

  // 1. EMAIL
  if (isEnabled(ENTITY_TYPES.EMAIL)) {
    const emailRe = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
    let m;
    while ((m = emailRe.exec(text)) !== null) {
      if (isValidEmail(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.EMAIL,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 2. PAN (5 letters, 4 digits, 1 letter; 4th letter validated)
  if (isEnabled(ENTITY_TYPES.PAN)) {
    const panRe = /\b[A-Za-z]{5}\d{4}[A-Za-z]\b/g;
    let m;
    while ((m = panRe.exec(text)) !== null) {
      if (isValidPAN(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.PAN,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 3. IP_ADDRESS (IPv4 and IPv6)
  if (isEnabled(ENTITY_TYPES.IP_ADDRESS)) {
    const ipv4Re = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
    let m;
    while ((m = ipv4Re.exec(text)) !== null) {
      if (isValidIPv4(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.IP_ADDRESS,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }

    const ipv6Re = /(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])/g;
    while ((m = ipv6Re.exec(text)) !== null) {
      if (isValidIPv6(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.IP_ADDRESS,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 4. CREDIT_CARD (13-19 digits, spaces or hyphens allowed, Luhn validated)
  // Always check Luhn-failed count when CREDIT_CARD is enabled
  if (isEnabled(ENTITY_TYPES.CREDIT_CARD)) {
    const cardRe = /(?<![\d+])(?:\d{13,19}|\d{4}(?:[ \t-]\d{4}){2,3}(?:[ \t-]\d{1,3})?|\d{4}[ \t-]\d{6}[ \t-]\d{5})(?!\d)/g;
    let m;
    while ((m = cardRe.exec(text)) !== null) {
      const raw = m[0];
      const digitsOnly = raw.replace(/[ \t-]/g, '');
      if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
        if (isValidLuhn(raw)) {
          candidates.push({
            type: ENTITY_TYPES.CREDIT_CARD,
            value: raw,
            start: m.index,
            end: m.index + raw.length,
          });
        } else {
          luhnFailedCount++;
        }
      }
    }
  }

  // 5. AADHAAR (12 digits, optional 4-4-4 grouping, first digit 2-9, Verhoeff validated)
  if (isEnabled(ENTITY_TYPES.AADHAAR)) {
    const aadhaarRe = /(?<![\d+])(?:[2-9]\d{3}[ \t-]\d{4}[ \t-]\d{4}|[2-9]\d{11})(?!\d)/g;
    let m;
    while ((m = aadhaarRe.exec(text)) !== null) {
      if (isValidAadhaar(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.AADHAAR,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 6. PHONE (Indian and international)
  if (isEnabled(ENTITY_TYPES.PHONE)) {
    // Indian: optional +91 / 0, 10 digits starting with 6-9, spaces or hyphens allowed
    const indianPhoneRe = /(?<!\d)(?:\+91[ \t-]?|0)?[6-9]\d{4}[ \t-]?\d{5}(?!\d)/g;
    let m;
    while ((m = indianPhoneRe.exec(text)) !== null) {
      if (isValidPhone(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.PHONE,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }

    // International: +country code followed by digits/spaces/hyphens/parens
    const intlPhoneRe = /(?<!\d)\+\d{1,3}(?:[ \t-]?\(\d{1,4}\))?(?:[ \t-]?\d{2,5}){2,4}(?!\d)/g;
    while ((m = intlPhoneRe.exec(text)) !== null) {
      if (isValidPhone(m[0])) {
        candidates.push({
          type: ENTITY_TYPES.PHONE,
          value: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  const matches = resolveOverlaps(candidates);

  const countsByType = {
    EMAIL: 0,
    PHONE: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
  for (const match of matches) {
    countsByType[match.type] = (countsByType[match.type] || 0) + 1;
  }

  return {
    matches,
    luhnFailedCount,
    countsByType,
  };
}
