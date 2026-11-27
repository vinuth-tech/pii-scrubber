/**
 * tests.js
 * Unit tests for PII Scrubber (validators, detectors, redactor, CSV).
 * Runs both in Node.js (`node tests.js`) and in the browser (`tests.html`).
 */

import {
  isValidLuhn,
  isValidAadhaar,
  computeVerhoeffDigit,
  isValidPAN,
  isValidIPv4,
  isValidIPv6,
  isValidPhone,
  isValidEmail,
} from './validators.js';
import { detectEntities, ENTITY_TYPES } from './detectors.js';
import { redactText, REDACTION_MODES, createPseudonymizer } from './redactor.js';
import { parseCSV, sanitizeCSV } from './csv.js';

export function runAllTests() {
  const results = [];

  function assert(name, condition, detail = '') {
    results.push({ name, passed: Boolean(condition), detail });
  }

  function assertEqual(name, actual, expected) {
    const passed = actual === expected;
    results.push({
      name,
      passed,
      detail: passed ? '' : `Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    });
  }

  // --- 1. Luhn Credit Card Validation ---
  assert('Luhn accepts valid 16-digit Visa test card', isValidLuhn('4111-1111-1111-1111'));
  assert('Luhn accepts valid 16-digit Mastercard test card', isValidLuhn('5500 0000 0000 0004'));
  assert('Luhn accepts valid 15-digit Amex test card', isValidLuhn('378282246310005'));
  assert('Luhn rejects invalid check digit', !isValidLuhn('4111-1111-1111-1112'));
  assert('Luhn rejects random 16-digit number failing checksum', !isValidLuhn('4921847291038472'));
  assert('Luhn rejects all-zeros 16-digit number', !isValidLuhn('0000000000000000'));
  assert('Luhn rejects too-short 12-digit number', !isValidLuhn('411111111111'));

  // --- 2. Verhoeff Aadhaar Validation ---
  const validAadhaar1 = '23456789012' + computeVerhoeffDigit('23456789012');
  const validAadhaar2 = '98765432109' + computeVerhoeffDigit('98765432109');
  const formattedAadhaar = `${validAadhaar1.slice(0, 4)}-${validAadhaar1.slice(4, 8)}-${validAadhaar1.slice(8, 12)}`;
  // Flip last digit to guarantee invalid checksum
  const lastDigit = Number(validAadhaar1[11]);
  const invalidAadhaar = validAadhaar1.slice(0, 11) + String((lastDigit + 1) % 10);

  assert('Verhoeff accepts valid 12-digit Aadhaar', isValidAadhaar(validAadhaar1));
  assert('Verhoeff accepts formatted 4-4-4 Aadhaar', isValidAadhaar(formattedAadhaar));
  assert('Verhoeff accepts second valid Aadhaar', isValidAadhaar(validAadhaar2));
  assert('Verhoeff rejects Aadhaar with bad checksum', !isValidAadhaar(invalidAadhaar));
  assert('Verhoeff rejects Aadhaar starting with 0 or 1', !isValidAadhaar('123456789012'));
  assert('Verhoeff rejects 11-digit number', !isValidAadhaar('23456789012'));

  // --- 3. PAN Format Validation ---
  assert('PAN accepts valid individual PAN (P)', isValidPAN('ABCDE1234F') === false && isValidPAN('ABCPD1234F'));
  assert('PAN accepts valid company PAN (C)', isValidPAN('AABCC1234D'));
  assert('PAN rejects invalid 4th holder letter (Z)', !isValidPAN('ABCZE1234F'));
  assert('PAN rejects wrong digit/letter pattern', !isValidPAN('ABCD12345F'));

  // --- 4. IP Address Validation ---
  assert('IPv4 accepts 192.168.1.1', isValidIPv4('192.168.1.1'));
  assert('IPv4 accepts 0.0.0.0 and 255.255.255.255', isValidIPv4('0.0.0.0') && isValidIPv4('255.255.255.255'));
  assert('IPv4 rejects octet > 255', !isValidIPv4('192.168.1.256'));
  assert('IPv4 rejects leading zero octet', !isValidIPv4('192.168.01.1'));
  assert('IPv6 accepts compressed address', isValidIPv6('2001:db8::1'));
  assert('IPv6 rejects timestamp like 12:05:33', !isValidIPv6('12:05:33'));

  // --- 5. Phone Format Validation ---
  assert('Phone accepts 10-digit Indian mobile', isValidPhone('9876543210'));
  assert('Phone accepts +91 with space/hyphen', isValidPhone('+91 98765-43210'));
  assert('Phone accepts 0-prefixed Indian mobile', isValidPhone('09876543210'));
  assert('Phone rejects 10-digit starting with 5', !isValidPhone('5876543210'));
  assert('Phone accepts US international format', isValidPhone('+1 (555) 234-5678'));
  assert('Phone accepts UK international format', isValidPhone('+44 20 7946 0958'));

  // --- 6. Email Validation ---
  assert('Email accepts standard address', isValidEmail('rahul.sharma@example.com'));
  assert('Email rejects missing TLD', !isValidEmail('rahul@localhost'));

  // --- 7. Disambiguation & Overlap Resolution ---
  const mixedText = `Card: 4111-1111-1111-1111, BadCard: 4111-1111-1111-1112, Aadhaar: ${formattedAadhaar}, Phone: +91 98765 43210`;
  const det = detectEntities(mixedText);
  assertEqual('Detects 1 valid card', det.countsByType.CREDIT_CARD, 1);
  assertEqual('Tracks 1 Luhn-failed card', det.luhnFailedCount, 1);
  assertEqual('Detects 1 valid Aadhaar', det.countsByType.AADHAAR, 1);
  assertEqual('Detects 1 valid Phone', det.countsByType.PHONE, 1);
  assertEqual('Total matches is 3 (no overlap duplicates)', det.matches.length, 3);

  // --- 8. Redaction Modes & Pseudonymization Consistency ---
  const doc = `Contact Rahul@Example.com or rahul@example.com. Alt: priya@test.org. Phone: 98765 43210 and 98765-43210.`;
  const docDet = detectEntities(doc);
  const pseudoRes = redactText(doc, docDet.matches, REDACTION_MODES.PSEUDO);
  assert(
    'Pseudonymization normalizes case for emails',
    pseudoRes.sanitizedText.includes('Contact EMAIL_01 or EMAIL_01. Alt: EMAIL_02.')
  );
  assert(
    'Pseudonymization normalizes spaces/hyphens for phones',
    pseudoRes.sanitizedText.includes('Phone: PHONE_01 and PHONE_01.')
  );
  const mappings = pseudoRes.pseudonymizer.getMappings();
  const email01 = mappings.find((m) => m.placeholder === 'EMAIL_01');
  assertEqual('Mapping count for EMAIL_01 is 2', email01 && email01.count, 2);

  // Partial Mask checks
  const partialSample = `Card 4111-1111-1111-1234, Email jdoe@example.com, IP 192.168.10.45, PAN ABCPD1234F`;
  const pDet = detectEntities(partialSample);
  const pRes = redactText(partialSample, pDet.matches, REDACTION_MODES.PARTIAL);
  assert('Partial mask email format', pRes.sanitizedText.includes('j***@example.com'));
  assert('Partial mask IP format', pRes.sanitizedText.includes('192.168.X.X'));
  assert('Partial mask PAN keeps last 2 chars', pRes.sanitizedText.includes('XXXXXXXX4F'));

  // --- 9. CSV Structure Preservation ---
  const csvInput = `name,email,note\n"Sharma, Rahul",rahul@example.com,"Call +91 98765 43210"\nPriya,RAHUL@example.com,ok`;
  const csvRes = sanitizeCSV(csvInput, REDACTION_MODES.PSEUDO, null, {});
  const parsedOut = parseCSV(csvRes.sanitizedText);
  assertEqual('CSV row count preserved', parsedOut.rows.length, 3);
  assertEqual('CSV quoted comma cell preserved', parsedOut.rows[1][0], 'Sharma, Rahul');
  assertEqual('CSV cross-row email pseudonym consistent', parsedOut.rows[1][1], 'EMAIL_01');
  assertEqual('CSV cross-row normalized email consistent', parsedOut.rows[2][1], 'EMAIL_01');
  assertEqual('CSV quoted cell phone redacted', parsedOut.rows[1][2], 'Call PHONE_01');

  return results;
}

// Run automatically if executed directly in Node.js
const isNode = typeof process !== 'undefined' && process.versions && process.versions.node;
if (isNode && process.argv[1] && process.argv[1].endsWith('tests.js')) {
  const results = runAllTests();
  let failed = 0;
  for (const r of results) {
    if (r.passed) {
      console.log(`PASS: ${r.name}`);
    } else {
      failed++;
      console.error(`FAIL: ${r.name} -> ${r.detail}`);
    }
  }
  console.log(`\nTotal: ${results.length}, Passed: ${results.length - failed}, Failed: ${failed}`);
  if (failed > 0) process.exit(1);
}
