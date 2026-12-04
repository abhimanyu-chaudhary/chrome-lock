/**
 * Local Cryptography Service for Chrome Lock
 * Uses standard Web Crypto API (SubtleCrypto) with PBKDF2 (SHA-256) & 100,000 iterations.
 * 100% offline, zero network transmissions, zero external dependencies.
 */

// Convert ArrayBuffer to Hex String
function bufferToHex(buffer) {
  const byteArray = new Uint8Array(buffer);
  let hexString = '';
  for (let i = 0; i < byteArray.byteLength; i++) {
    hexString += byteArray[i].toString(16).padStart(2, '0');
  }
  return hexString;
}

// Convert Hex String to Uint8Array
function hexToBuffer(hexString) {
  const bytes = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < hexString.length; i += 2) {
    bytes[i / 2] = parseInt(hexString.substring(i, i + 2), 16);
  }
  return bytes;
}

// Generate a cryptographically secure random salt (16 bytes)
export function generateSaltHex() {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  return bufferToHex(salt);
}

/**
 * Derives a PBKDF2 key digest using SHA-256 and 100,000 iterations.
 * @param {string} text - Plaintext string (password or normalized answer)
 * @param {string} saltHex - Hex-encoded salt
 * @returns {Promise<string>} Hex-encoded hash
 */
export async function hashWithSalt(text, saltHex) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(text),
    { name: 'PBKDF2' },
    false,
    ['deriveBits', 'deriveKey']
  );

  const saltBuffer = hexToBuffer(saltHex);

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBuffer,
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMaterial,
    256
  );

  return bufferToHex(derivedBits);
}

/**
 * Verifies a candidate text against a stored salt and hash.
 * @param {string} candidate
 * @param {string} storedHashHex
 * @param {string} storedSaltHex
 * @returns {Promise<boolean>}
 */
export async function verifyHash(candidate, storedHashHex, storedSaltHex) {
  if (!candidate || !storedHashHex || !storedSaltHex) return false;
  const computedHash = await hashWithSalt(candidate, storedSaltHex);
  return computedHash === storedHashHex;
}

/**
 * Normalizes security answer (lowercase, trimmed, collapsed whitespace)
 * @param {string} answer
 */
export function normalizeAnswer(answer) {
  if (!answer) return '';
  return answer.trim().toLowerCase().replace(/\s+/g, ' ');
}
