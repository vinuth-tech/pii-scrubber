/**
 * validators.js
 * Pure validation functions for PII entities.
 * Zero network calls, zero external dependencies.
 */

/**
 * Verhoeff algorithm multiplication table (d), permutation table (p), and inverse table (inv).
 */
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/**
 * Valid 4th-character holder type codes for Indian PAN numbers.
 */
const VALID_PAN_HOLDER_TYPES = new Set(['P', 'C', 'H', 'F', 'A', 'B', 'G', 'J', 'L', 'T']);

/**
 * Strip spaces, hyphens, and parentheses from a numeric string.
 * @param {string} value
 * @returns {string}
 */
export function stripSeparators(value) {
  return String(value).replace(/[\s\-()]/g, '');
}

/**
 * Validate a credit card number using the Luhn (mod 10) algorithm.
 * Rejects non-digits, lengths outside 13-19, and all-same-digit sequences.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidLuhn(raw) {
  const digits = String(raw).replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  // Reject trivial all-identical digits like 0000000000000000
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Compute the Verhoeff check digit for a digit string (without check digit).
 * Useful for generating/testing valid Aadhaar numbers.
 * @param {string} numStr
 * @returns {number}
 */
export function computeVerhoeffDigit(numStr) {
  let c = 0;
  const reversed = String(numStr).split('').reverse();
  for (let i = 0; i < reversed.length; i++) {
    const digit = reversed[i].charCodeAt(0) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][digit]];
  }
  return VERHOEFF_INV[c];
}

/**
 * Validate an Indian Aadhaar number (12 digits, first digit 2-9, Verhoeff checksum).
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidAadhaar(raw) {
  const digits = String(raw).replace(/[\s-]/g, '');
  if (!/^[2-9]\d{11}$/.test(digits)) {
    return false;
  }
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }

  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
  }
  return c === 0;
}

/**
 * Validate an Indian PAN number: 5 letters, 4 digits, 1 letter,
 * with 4th letter in VALID_PAN_HOLDER_TYPES.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidPAN(raw) {
  const normalized = String(raw).trim().toUpperCase();
  if (!/^[A-Z]{5}\d{4}[A-Z]$/.test(normalized)) {
    return false;
  }
  return VALID_PAN_HOLDER_TYPES.has(normalized[3]);
}

/**
 * Validate an IPv4 address (4 octets each 0-255, no leading zeros unless "0").
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidIPv4(raw) {
  const parts = String(raw).trim().split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith('0')) {
      return false;
    }
    const num = Number(part);
    if (num < 0 || num > 255) {
      return false;
    }
  }
  return true;
}

/**
 * Validate an IPv6 address (full or compressed :: notation).
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidIPv6(raw) {
  const str = String(raw).trim();
  if (!str.includes(':')) return false;
  // Disallow triple colons
  if (str.includes(':::')) return false;

  const doubleColonParts = str.split('::');
  if (doubleColonParts.length > 2) return false;

  const isHexGroup = (g) => /^[0-9a-fA-F]{1,4}$/.test(g);

  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    if (left.length + right.length >= 8) return false;
    return left.every(isHexGroup) && right.every(isHexGroup);
  }

  const groups = str.split(':');
  return groups.length === 8 && groups.every(isHexGroup);
}

/**
 * Validate an IP address (IPv4 or IPv6).
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidIP(raw) {
  return isValidIPv4(raw) || isValidIPv6(raw);
}

/**
 * Validate a phone number (Indian or international format).
 * Indian: optional +91 or 0 prefix, 10 digits starting with 6-9.
 * International: +<country code> followed by 7-15 total digits.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidPhone(raw) {
  const trimmed = String(raw).trim();
  const digits = trimmed.replace(/[^\d]/g, '');

  // Indian with +91 or 91 or 0 prefix
  if (/^\+?91[\s-]?\d{5}[\s-]?\d{5}$/.test(trimmed) || /^\+?91[6-9]\d{9}$/.test(trimmed.replace(/[\s-]/g, ''))) {
    const core = digits.slice(-10);
    return /^[6-9]\d{9}$/.test(core);
  }
  if (/^0[6-9]\d{9}$/.test(digits)) {
    return true;
  }
  // Plain 10-digit Indian mobile
  if (!trimmed.startsWith('+') && digits.length === 10) {
    return /^[6-9]\d{9}$/.test(digits);
  }
  // International format starting with +
  if (trimmed.startsWith('+')) {
    return digits.length >= 8 && digits.length <= 15 && !/^0+$/.test(digits);
  }
  return false;
}

/**
 * Validate an email address.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidEmail(raw) {
  return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(String(raw).trim());
}
