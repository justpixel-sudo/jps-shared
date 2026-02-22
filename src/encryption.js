/**
 * AES-256-GCM encryption with PBKDF2 key derivation.
 * Used for file/backup encryption and general data encryption.
 * All operations run in the browser via Web Crypto API — no keys leave the device.
 */

const PBKDF2_ITERATIONS = 600_000;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;

async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encrypt(data, password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const key = await deriveKey(password, salt);

  let plaintext;
  if (typeof data === 'string') {
    plaintext = enc.encode(data);
  } else if (data instanceof ArrayBuffer) {
    plaintext = new Uint8Array(data);
  } else {
    plaintext = data;
  }

  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);

  const result = new Uint8Array(SALT_LENGTH + IV_LENGTH + ciphertext.byteLength);
  result.set(salt, 0);
  result.set(iv, SALT_LENGTH);
  result.set(new Uint8Array(ciphertext), SALT_LENGTH + IV_LENGTH);
  return result.buffer;
}

export async function decrypt(encryptedData, password) {
  const data = new Uint8Array(encryptedData);

  if (data.length < SALT_LENGTH + IV_LENGTH + 1) {
    throw new Error('Invalid encrypted data: too short');
  }

  const salt = data.slice(0, SALT_LENGTH);
  const iv = data.slice(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
  const ciphertext = data.slice(SALT_LENGTH + IV_LENGTH);
  const key = await deriveKey(password, salt);

  try {
    const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
    return new TextDecoder().decode(decrypted);
  } catch {
    throw new Error('Decryption failed: wrong password or corrupted data');
  }
}

export async function sha256(data) {
  let buffer;
  if (typeof data === 'string') {
    buffer = new TextEncoder().encode(data);
  } else if (data instanceof ArrayBuffer) {
    buffer = data;
  } else {
    buffer = data.buffer || data;
  }
  const hash = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export function checkPasswordStrength(password) {
  if (!password) return { score: 0, label: 'Very Weak', feedback: 'Password is required' };

  let score = 0;
  const feedback = [];

  if (password.length >= 12) score++;
  else feedback.push('At least 12 characters');

  if (password.length >= 16) score++;

  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
  else feedback.push('Mix uppercase and lowercase');

  if (/\d/.test(password)) score++;
  else feedback.push('Include a number');

  if (/[^a-zA-Z0-9]/.test(password)) score++;
  else feedback.push('Include a special character');

  const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  return {
    score: Math.min(score, 4),
    label: labels[Math.min(score, 4)],
    feedback: feedback.length > 0 ? feedback.join('. ') : 'Strong password',
  };
}
