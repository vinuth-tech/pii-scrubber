/**
 * redactor.js
 * Redaction engine supporting Full Mask, Partial Mask, and Consistent Pseudonymization.
 * Zero network calls, zero external dependencies.
 */

import { ENTITY_TYPES } from './detectors.js';

export const REDACTION_MODES = {
  FULL: 'full',
  PARTIAL: 'partial',
  PSEUDO: 'pseudo',
};

const PSEUDO_PREFIX = {
  [ENTITY_TYPES.EMAIL]: 'EMAIL',
  [ENTITY_TYPES.PHONE]: 'PHONE',
  [ENTITY_TYPES.IP_ADDRESS]: 'IP',
  [ENTITY_TYPES.PAN]: 'PAN',
  [ENTITY_TYPES.AADHAAR]: 'AADHAAR',
  [ENTITY_TYPES.CREDIT_CARD]: 'CARD',
};

/**
 * Normalize an entity value so formatting differences map to the same key.
 * @param {string} type
 * @param {string} value
 * @returns {string}
 */
export function normalizeEntity(type, value) {
  const trimmed = String(value).trim();
  switch (type) {
    case ENTITY_TYPES.EMAIL:
      return trimmed.toLowerCase();
    case ENTITY_TYPES.PAN:
      return trimmed.toUpperCase();
    case ENTITY_TYPES.PHONE:
      return trimmed.replace(/[\s\-()]/g, '');
    case ENTITY_TYPES.AADHAAR:
    case ENTITY_TYPES.CREDIT_CARD:
      return trimmed.replace(/[\s-]/g, '');
    case ENTITY_TYPES.IP_ADDRESS:
      return trimmed.toLowerCase();
    default:
      return trimmed;
  }
}

/**
 * Create a stateful pseudonymizer that can be reused across text or CSV cells.
 */
export function createPseudonymizer() {
  const counters = {};
  const map = new Map();

  return {
    /**
     * Get or create a consistent placeholder for (type, value).
     * @param {string} type
     * @param {string} value
     * @returns {string}
     */
    getPlaceholder(type, value) {
      const norm = normalizeEntity(type, value);
      const key = `${type}:${norm}`;
      let entry = map.get(key);
      if (!entry) {
        counters[type] = (counters[type] || 0) + 1;
        const prefix = PSEUDO_PREFIX[type] || type;
        const numStr = String(counters[type]).padStart(2, '0');
        const placeholder = `${prefix}_${numStr}`;
        entry = {
          placeholder,
          type,
          normalized: norm,
          original: value,
          count: 0,
        };
        map.set(key, entry);
      }
      entry.count += 1;
      return entry.placeholder;
    },

    /**
     * Return all recorded mappings for display in the audit table.
     * @returns {Array<{placeholder: string, type: string, count: number, original: string}>}
     */
    getMappings() {
      return Array.from(map.values()).map((e) => ({
        placeholder: e.placeholder,
        type: e.type,
        count: e.count,
        original: e.original,
      }));
    },
  };
}

/**
 * Compute partial mask for a single entity.
 * @param {string} type
 * @param {string} value
 * @returns {string}
 */
export function partialMask(type, value) {
  switch (type) {
    case ENTITY_TYPES.CREDIT_CARD: {
      const digits = value.replace(/[\s-]/g, '');
      const last4 = digits.slice(-4);
      return `XXXX-XXXX-XXXX-${last4}`;
    }
    case ENTITY_TYPES.AADHAAR: {
      const digits = value.replace(/[\s-]/g, '');
      const last4 = digits.slice(-4);
      return `XXXX-XXXX-${last4}`;
    }
    case ENTITY_TYPES.PHONE: {
      const digits = value.replace(/[^\d]/g, '');
      const last4 = digits.slice(-4);
      const maskLen = Math.max(6, digits.length - 4);
      return `${'X'.repeat(maskLen)}${last4}`;
    }
    case ENTITY_TYPES.EMAIL: {
      const atIdx = value.indexOf('@');
      if (atIdx <= 0) return '***@***';
      const firstChar = value[0];
      const domain = value.slice(atIdx + 1);
      return `${firstChar}***@${domain}`;
    }
    case ENTITY_TYPES.PAN: {
      const upper = value.trim().toUpperCase();
      const last2 = upper.slice(-2);
      return `XXXXXXXX${last2}`;
    }
    case ENTITY_TYPES.IP_ADDRESS: {
      if (value.includes(':')) {
        const parts = value.split(':');
        const prefix = parts.slice(0, 2).join(':');
        return `${prefix}:XXXX:XXXX`;
      }
      const octets = value.split('.');
      if (octets.length === 4) {
        return `${octets[0]}.${octets[1]}.X.X`;
      }
      return 'X.X.X.X';
    }
    default:
      return '[REDACTED]';
  }
}

/**
 * Redact detected matches in text according to the chosen mode.
 * Returns sanitized text plus segment metadata for the diff viewer.
 *
 * @param {string} text
 * @param {Array<{type: string, value: string, start: number, end: number}>} matches
 * @param {string} mode - 'full' | 'partial' | 'pseudo'
 * @param {Object} [options]
 * @param {boolean} [options.typedFullMask=true] - Use [REDACTED_TYPE] vs [REDACTED]
 * @param {ReturnType<typeof createPseudonymizer>} [options.pseudonymizer]
 * @returns {{
 *   sanitizedText: string,
 *   replacements: Array<{type: string, original: string, replacement: string, origStart: number, origEnd: number, sanStart: number, sanEnd: number}>,
 *   pseudonymizer: ReturnType<typeof createPseudonymizer>
 * }}
 */
export function redactText(text, matches, mode = REDACTION_MODES.FULL, options = {}) {
  const {
    typedFullMask = true,
    pseudonymizer = createPseudonymizer(),
  } = options;

  if (!matches || matches.length === 0) {
    return {
      sanitizedText: text,
      replacements: [],
      pseudonymizer,
    };
  }

  const chunks = [];
  const replacements = [];
  let cursor = 0;
  let sanCursor = 0;

  for (const match of matches) {
    if (match.start > cursor) {
      const plain = text.slice(cursor, match.start);
      chunks.push(plain);
      sanCursor += plain.length;
    }

    let replacement;
    if (mode === REDACTION_MODES.FULL) {
      replacement = typedFullMask ? `[REDACTED_${match.type}]` : '[REDACTED]';
    } else if (mode === REDACTION_MODES.PARTIAL) {
      replacement = partialMask(match.type, match.value);
    } else if (mode === REDACTION_MODES.PSEUDO) {
      replacement = pseudonymizer.getPlaceholder(match.type, match.value);
    } else {
      replacement = '[REDACTED]';
    }

    chunks.push(replacement);
    replacements.push({
      type: match.type,
      original: match.value,
      replacement,
      origStart: match.start,
      origEnd: match.end,
      sanStart: sanCursor,
      sanEnd: sanCursor + replacement.length,
    });

    sanCursor += replacement.length;
    cursor = match.end;
  }

  if (cursor < text.length) {
    chunks.push(text.slice(cursor));
  }

  return {
    sanitizedText: chunks.join(''),
    replacements,
    pseudonymizer,
  };
}
