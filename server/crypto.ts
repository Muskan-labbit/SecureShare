import crypto from 'node:crypto';

export const ENCRYPTION_ALGORITHM = 'aes-256-gcm';
export const SCRYPT_KEY_LENGTH = 64;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

export interface WrappedKeyEnvelope {
  wrappedDekB64: string;
  wrapIvB64: string;
  wrapAuthTagB64: string;
  fileIvB64: string;
  fileAuthTagB64: string;
  sha256Hex: string;
  ciphertextSizeBytes: number;
  keyFingerprint: string;
}

let masterKeyBuffer: Buffer | null = null;
let masterKeySource: 'env' | 'ephemeral_memory' = 'ephemeral_memory';
let masterKeyFingerprint = '';

export function initMasterKey(): { source: 'env' | 'ephemeral_memory'; fingerprint: string } {
  const envKey = process.env.MASTER_ENCRYPTION_KEY?.trim();
  if (envKey && /^[0-9a-fA-F]{64}$/.test(envKey)) {
    masterKeyBuffer = Buffer.from(envKey, 'hex');
    masterKeySource = 'env';
  } else {
    masterKeyBuffer = crypto.randomBytes(32);
    masterKeySource = 'ephemeral_memory';
  }
  masterKeyFingerprint = crypto.createHash('sha256').update(masterKeyBuffer).digest('hex').slice(0, 16);
  return { source: masterKeySource, fingerprint: masterKeyFingerprint };
}

export function getMasterKeyMeta(): { source: 'env' | 'ephemeral_memory'; fingerprint: string } {
  if (!masterKeyBuffer) {
    return initMasterKey();
  }
  return { source: masterKeySource, fingerprint: masterKeyFingerprint };
}

function getMasterKey(): Buffer {
  if (!masterKeyBuffer) {
    initMasterKey();
  }
  return masterKeyBuffer!;
}

/**
 * Generates a cryptographically strong random token and returns both the raw
 * token (shown once to the sender) and its SHA-256 hash (stored server-side).
 */
export function generateOpaqueToken(bytes = 32): { rawToken: string; tokenHash: string; tokenPrefix: string } {
  const rawToken = crypto.randomBytes(bytes).toString('base64url');
  const tokenHash = hashToken(rawToken);
  const tokenPrefix = rawToken.slice(0, 8);
  return { rawToken, tokenHash, tokenPrefix };
}

export function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function sha256Hex(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

/**
 * Hashes a user or link password using Node.js scrypt with a unique 16-byte salt.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      SCRYPT_KEY_LENGTH,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
      (err, key) => {
        if (err) reject(err);
        else resolve(key);
      },
    );
  });
  return `scrypt:${SCRYPT_N}:${SCRYPT_R}:${SCRYPT_P}:${salt}:${derived.toString('hex')}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(':');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];
  if (!Number.isFinite(n) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) {
    return false;
  }
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      expectedHex.length / 2,
      { N: n, r, p },
      (err, key) => {
        if (err) reject(err);
        else resolve(key);
      },
    );
  });
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

/**
 * Performs AES-256-GCM envelope encryption:
 * 1) Generates a unique 256-bit Data Encryption Key (DEK) per file.
 * 2) Encrypts plaintext bytes with DEK, 96-bit IV, and AAD binding fileId + ownerId.
 * 3) Wraps DEK with the server Master Key (KEK), separate 96-bit IV, and AAD binding fileId.
 */
export function encryptFileEnvelope(
  plaintext: Buffer,
  fileId: string,
  ownerId: string,
): { ciphertext: Buffer; envelope: WrappedKeyEnvelope } {
  const kek = getMasterKey();
  const dek = crypto.randomBytes(32);
  const fileIv = crypto.randomBytes(12);
  const wrapIv = crypto.randomBytes(12);
  const plaintextHash = sha256Hex(plaintext);

  try {
    const fileCipher = crypto.createCipheriv(ENCRYPTION_ALGORITHM, dek, fileIv);
    fileCipher.setAAD(Buffer.from(`secretshare:file:${fileId}:${ownerId}`, 'utf8'));
    const ciphertext = Buffer.concat([fileCipher.update(plaintext), fileCipher.final()]);
    const fileAuthTag = fileCipher.getAuthTag();

    const wrapCipher = crypto.createCipheriv(ENCRYPTION_ALGORITHM, kek, wrapIv);
    wrapCipher.setAAD(Buffer.from(`secretshare:dek:${fileId}`, 'utf8'));
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapAuthTag = wrapCipher.getAuthTag();

    return {
      ciphertext,
      envelope: {
        wrappedDekB64: wrappedDek.toString('base64'),
        wrapIvB64: wrapIv.toString('base64'),
        wrapAuthTagB64: wrapAuthTag.toString('base64'),
        fileIvB64: fileIv.toString('base64'),
        fileAuthTagB64: fileAuthTag.toString('base64'),
        sha256Hex: plaintextHash,
        ciphertextSizeBytes: ciphertext.length,
        keyFingerprint: masterKeyFingerprint,
      },
    };
  } finally {
    dek.fill(0);
  }
}

/**
 * Unwraps the per-file DEK and decrypts the ciphertext with strict AES-256-GCM
 * authentication tag and SHA-256 integrity checks.
 */
export function decryptFileEnvelope(
  ciphertext: Buffer,
  envelope: WrappedKeyEnvelope,
  fileId: string,
  ownerId: string,
): Buffer {
  const kek = getMasterKey();
  const wrapIv = Buffer.from(envelope.wrapIvB64, 'base64');
  const wrapAuthTag = Buffer.from(envelope.wrapAuthTagB64, 'base64');
  const wrappedDek = Buffer.from(envelope.wrappedDekB64, 'base64');

  const wrapDecipher = crypto.createDecipheriv(ENCRYPTION_ALGORITHM, kek, wrapIv);
  wrapDecipher.setAAD(Buffer.from(`secretshare:dek:${fileId}`, 'utf8'));
  wrapDecipher.setAuthTag(wrapAuthTag);
  const dek = Buffer.concat([wrapDecipher.update(wrappedDek), wrapDecipher.final()]);

  try {
    const fileIv = Buffer.from(envelope.fileIvB64, 'base64');
    const fileAuthTag = Buffer.from(envelope.fileAuthTagB64, 'base64');
    const fileDecipher = crypto.createDecipheriv(ENCRYPTION_ALGORITHM, dek, fileIv);
    fileDecipher.setAAD(Buffer.from(`secretshare:file:${fileId}:${ownerId}`, 'utf8'));
    fileDecipher.setAuthTag(fileAuthTag);
    const plaintext = Buffer.concat([fileDecipher.update(ciphertext), fileDecipher.final()]);

    const actualHash = sha256Hex(plaintext);
    if (!timingSafeHexEqual(actualHash, envelope.sha256Hex)) {
      throw new Error('Integrity check failed: decrypted payload hash mismatch.');
    }
    return plaintext;
  } finally {
    dek.fill(0);
  }
}
