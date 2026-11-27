import crypto from 'node:crypto';
import type { AuditLogEntry } from '../src/types.js';

// In-memory runtime fallback secrets (never hardcoded literals, never written to files)
const RUNTIME_SESSION_SECRET = crypto.randomBytes(32);
const RUNTIME_VAULT_KEY = crypto.randomBytes(32);

function getSessionSecret(): Buffer {
  const envSecret = process.env.SESSION_SECRET;
  if (envSecret && envSecret.length >= 16) {
    return crypto.createHash('sha256').update(envSecret).digest();
  }
  return RUNTIME_SESSION_SECRET;
}

function getVaultMasterKey(): Buffer {
  const envKey = process.env.VAULT_MASTER_KEY;
  if (envKey && envKey.length >= 16) {
    return crypto.createHash('sha256').update(envKey).digest();
  }
  return RUNTIME_VAULT_KEY;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export interface SessionPayload {
  userId: string;
  role: string;
  exp: number;
}

export function signSessionToken(userId: string, role: string, ttlMs = 1000 * 60 * 60 * 12): string {
  const payload: SessionPayload = {
    userId,
    role,
    exp: Date.now() + ttlMs,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, providedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', getSessionSecret()).update(encoded).digest('base64url');
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!payload.userId || !payload.exp || Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/**
 * Per-client derived encryption key (HKDF-like SHA-256 derivation using workspaceId + client salt).
 * Guarantees Client A's vault cannot be decrypted under Client B's context.
 */
export function deriveWorkspaceKey(workspaceId: string, workspaceSalt: string): Buffer {
  return crypto
    .createHmac('sha256', getVaultMasterKey())
    .update(`uprotek-workspace:${workspaceId}:${workspaceSalt}`)
    .digest();
}

export function encryptForWorkspace(
  plaintext: string,
  workspaceId: string,
  workspaceSalt: string
): { encryptedValue: string; iv: string; authTag: string } {
  const key = deriveWorkspaceKey(workspaceId, workspaceSalt);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    encryptedValue: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

export function decryptForWorkspace(
  encryptedValue: string,
  iv: string,
  authTag: string,
  workspaceId: string,
  workspaceSalt: string
): string {
  const key = deriveWorkspaceKey(workspaceId, workspaceSalt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(authTag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encryptedValue, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function computeAuditHash(
  entryWithoutHash: Omit<AuditLogEntry, 'entryHash'>
): string {
  const canonical = JSON.stringify({
    id: entryWithoutHash.id,
    workspaceId: entryWithoutHash.workspaceId,
    missionId: entryWithoutHash.missionId ?? '',
    timestamp: entryWithoutHash.timestamp,
    actorId: entryWithoutHash.actorId,
    action: entryWithoutHash.action,
    target: entryWithoutHash.target,
    result: entryWithoutHash.result,
    details: entryWithoutHash.details,
    prevHash: entryWithoutHash.prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function verifyAuditChain(entries: AuditLogEntry[]): { valid: boolean; brokenIndex: number } {
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (i > 0 && e.prevHash !== entries[i - 1].entryHash) {
      return { valid: false, brokenIndex: i };
    }
    const { entryHash, ...rest } = e;
    const expected = computeAuditHash(rest);
    if (expected !== entryHash) {
      return { valid: false, brokenIndex: i };
    }
  }
  return { valid: true, brokenIndex: -1 };
}
