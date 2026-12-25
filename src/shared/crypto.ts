import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

export function generateOpaqueToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function generateId(prefix: string): string {
  return `${prefix}_${randomUUID().replaceAll('-', '')}`;
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function hmacHex(secret: string, value: string): string {
  return createHmac('sha256', secret).update(value, 'utf8').digest('hex');
}

export function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function safeEqualString(a: string, b: string): boolean {
  return safeEqualHex(sha256Hex(a), sha256Hex(b));
}

export function computeTargetRef(hmacKey: string, namespace: string, normalizedValue: string): string {
  return hmacHex(hmacKey, `${namespace}:${normalizedValue}`);
}

export function computeSessionRef(hmacKey: string, sessionId: string): string {
  return hmacHex(hmacKey, `session:${sessionId}`);
}
