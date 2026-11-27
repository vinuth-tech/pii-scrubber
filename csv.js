/**
 * csv.js
 * RFC 4180-compliant CSV parser and serializer that preserves rows, commas,
 * newlines inside quoted fields, and quoting when sanitizing cell by cell.
 */

import { detectEntities } from './detectors.js';
import { redactText, createPseudonymizer } from './redactor.js';

/**
 * Parse a CSV string into a 2D array of cell strings, preserving line ending style.
 * @param {string} text
 * @returns {{ rows: string[][], lineEnding: string }}
 */
export function parseCSV(text) {
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n';
  const rows = [];
  let currentRow = [];
  let currentCell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < text.length && text[i + 1] === '"') {
          currentCell += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        currentCell += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        currentRow.push(currentCell);
        currentCell = '';
      } else if (ch === '\r') {
        if (i + 1 < text.length && text[i + 1] === '\n') {
          i++;
        }
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
      } else if (ch === '\n') {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
      } else {
        currentCell += ch;
      }
    }
  }

  // Push final cell/row if non-empty or if trailing comma existed
  if (currentCell.length > 0 || currentRow.length > 0) {
    currentRow.push(currentCell);
    rows.push(currentRow);
  }

  return { rows, lineEnding };
}

/**
 * Escape and quote a CSV cell if it contains commas, quotes, or newlines.
 * @param {string} cell
 * @returns {string}
 */
export function serializeCSVCell(cell) {
  const str = String(cell);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Serialize a 2D array of cells back into a CSV string.
 * @param {string[][]} rows
 * @param {string} [lineEnding='\n']
 * @returns {string}
 */
export function serializeCSV(rows, lineEnding = '\n') {
  return rows.map((row) => row.map(serializeCSVCell).join(',')).join(lineEnding);
}

/**
 * Sanitize a CSV string cell-by-cell so commas, quotes, and row structure remain valid.
 * Shares a single Pseudonymizer across all cells for document-wide consistency.
 *
 * @param {string} csvText
 * @param {string} mode
 * @param {Object} enabledTypes
 * @param {Object} [options]
 * @returns {{
 *   sanitizedText: string,
 *   luhnFailedCount: number,
 *   countsByType: Record<string, number>,
 *   totalEntities: number,
 *   pseudonymizer: ReturnType<typeof createPseudonymizer>
 * }}
 */
export function sanitizeCSV(csvText, mode, enabledTypes, options = {}) {
  const { rows, lineEnding } = parseCSV(csvText);
  const pseudonymizer = options.pseudonymizer || createPseudonymizer();
  let luhnFailedCount = 0;
  let totalEntities = 0;
  const countsByType = {
    EMAIL: 0,
    PHONE: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };

  const sanitizedRows = rows.map((row) =>
    row.map((cell) => {
      if (!cell) return cell;
      const detection = detectEntities(cell, enabledTypes);
      luhnFailedCount += detection.luhnFailedCount;
      totalEntities += detection.matches.length;
      for (const [type, count] of Object.entries(detection.countsByType)) {
        countsByType[type] = (countsByType[type] || 0) + count;
      }
      if (detection.matches.length === 0) {
        return cell;
      }
      const { sanitizedText } = redactText(cell, detection.matches, mode, {
        ...options,
        pseudonymizer,
      });
      return sanitizedText;
    })
  );

  return {
    sanitizedText: serializeCSV(sanitizedRows, lineEnding),
    luhnFailedCount,
    countsByType,
    totalEntities,
    pseudonymizer,
  };
}
