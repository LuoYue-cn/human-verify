import { isIP } from 'node:net';
import { invalidRequest } from './errors.ts';
import type { CompleteIntent, CreateTransactionInput, VerifyInput } from './types.ts';

const SITE_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const ACTION_RE = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const OP_ID_RE = /^[A-Za-z0-9._:-]{16,128}$/;
const EVIDENCE_ID_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const REF_RE = /^[A-Za-z0-9._-]{16,128}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const EMAIL_RE = /^[^\s@<>(),;:"[\]\\]+@[^\s@<>(),;:"[\]\\]+\.[^\s@<>(),;:"[\]\\]{2,}$/;

export function ensurePlainObject(value: unknown, allowedKeys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw invalidRequest('Request body must be a JSON object.', 'body_not_object');
  }
  const obj = value as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw invalidRequest(`Unexpected field: ${key}.`, 'unexpected_field');
    }
  }
  return obj;
}

export function readString(obj: Record<string, unknown>, key: string, maxLen = 256): string {
  const val = obj[key];
  if (typeof val !== 'string') {
    throw invalidRequest(`Field ${key} must be a string.`, 'invalid_field_type');
  }
  if (val.length === 0 || val.length > maxLen) {
    throw invalidRequest(`Field ${key} length is invalid.`, 'invalid_field_length');
  }
  return val;
}

export function readOptionalString(obj: Record<string, unknown>, key: string, maxLen = 4096): string | undefined {
  const val = obj[key];
  if (val === undefined) {
    return undefined;
  }
  if (typeof val !== 'string' || val.length === 0 || val.length > maxLen) {
    throw invalidRequest(`Field ${key} is invalid.`, 'invalid_field');
  }
  return val;
}

export function validateOrigin(rawOrigin: string, requireHttps = false): string {
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw invalidRequest('embedOrigin must be a valid origin.', 'invalid_origin');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw invalidRequest('embedOrigin protocol must be http or https.', 'invalid_origin_protocol');
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw invalidRequest('HTTPS origin is required in production.', 'https_required');
  }
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw invalidRequest('embedOrigin must not include credentials, path, query, or fragment.', 'origin_not_exact');
  }
  if (parsed.origin !== rawOrigin) {
    throw invalidRequest('embedOrigin must be normalized.', 'origin_not_normalized');
  }
  return parsed.origin;
}

export function validateOpaqueRef(value: string, field: string): string {
  if (!REF_RE.test(value) || value.includes('@')) {
    throw invalidRequest(`Field ${field} must be an opaque reference.`, 'invalid_ref');
  }
  return value;
}

export function validateOpaqueToken(value: string, field: string): string {
  if (!TOKEN_RE.test(value)) {
    throw invalidRequest(`Field ${field} format is invalid.`, 'invalid_token_format');
  }
  return value;
}

export function validateSiteId(value: string): string {
  if (!SITE_ID_RE.test(value)) {
    throw invalidRequest('Invalid siteId format.', 'invalid_site_id');
  }
  return value;
}

export function validateAction(value: string): string {
  if (!ACTION_RE.test(value)) {
    throw invalidRequest('Invalid action format.', 'invalid_action');
  }
  return value;
}

export function validateOperationId(value: string): string {
  if (!OP_ID_RE.test(value)) {
    throw invalidRequest('Invalid operationId format.', 'invalid_operation_id');
  }
  return value;
}

export function validateEvidenceId(value: string): string {
  if (!EVIDENCE_ID_RE.test(value)) {
    throw invalidRequest('Invalid evidenceId format.', 'invalid_evidence_id');
  }
  return value;
}

export function normalizeEmail(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  if (normalized.length < 5 || normalized.length > 254 || !EMAIL_RE.test(normalized)) {
    throw invalidRequest('Please provide a valid email address.', 'invalid_email');
  }
  const [local, domain] = normalized.split('@');
  if (!local || !domain || local.length > 64 || domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) {
    throw invalidRequest('Please provide a valid email address.', 'invalid_email');
  }
  return normalized;
}

export function normalizeDisplayName(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 80) {
    throw invalidRequest('Display name must be between 1 and 80 characters.', 'invalid_display_name');
  }
  return trimmed;
}

export function parseCreateTransactionBody(body: unknown, requireHttps: boolean): CreateTransactionInput {
  const obj = ensurePlainObject(body, [
    'siteId',
    'action',
    'sessionRef',
    'operationId',
    'targetRef',
    'embedOrigin',
  ]);
  return {
    siteId: validateSiteId(readString(obj, 'siteId', 64)),
    action: validateAction(readString(obj, 'action', 64)),
    sessionRef: validateOpaqueRef(readString(obj, 'sessionRef', 128), 'sessionRef'),
    operationId: validateOperationId(readString(obj, 'operationId', 128)),
    targetRef: validateOpaqueRef(readString(obj, 'targetRef', 128), 'targetRef'),
    embedOrigin: validateOrigin(readString(obj, 'embedOrigin', 256), requireHttps),
  };
}

export function parseStatusBody(body: unknown): { transactionToken: string } {
  const obj = ensurePlainObject(body, ['transactionToken']);
  return {
    transactionToken: validateOpaqueToken(readString(obj, 'transactionToken', 128), 'transactionToken'),
  };
}

export function parseCompleteBody(body: unknown): {
  transactionToken: string;
  intent: CompleteIntent;
  providerToken?: string;
} {
  const obj = ensurePlainObject(body, ['transactionToken', 'intent', 'providerToken']);
  const transactionToken = validateOpaqueToken(readString(obj, 'transactionToken', 128), 'transactionToken');
  const intent = readString(obj, 'intent', 32);
  if (intent !== 'continue' && intent !== 'provider' && intent !== 'claim') {
    throw invalidRequest('Field intent must be continue, provider, or claim.', 'invalid_intent');
  }
  const providerToken = readOptionalString(obj, 'providerToken', 4096);
  if (intent === 'provider' && !providerToken) {
    throw invalidRequest('providerToken is required for provider intent.', 'missing_provider_token');
  }
  if (intent !== 'provider' && providerToken !== undefined) {
    throw invalidRequest('providerToken is only valid for provider intent.', 'unexpected_provider_token');
  }
  return { transactionToken, intent, providerToken };
}

export function parsePendingEmailBody(body: unknown): { transactionToken: string; evidenceId: string } {
  const obj = ensurePlainObject(body, ['transactionToken', 'evidenceId']);
  return {
    transactionToken: validateOpaqueToken(readString(obj, 'transactionToken', 128), 'transactionToken'),
    evidenceId: validateEvidenceId(readString(obj, 'evidenceId', 128)),
  };
}

export function parseAttestBody(body: unknown): {
  transactionToken: string;
  method: 'email';
  evidenceId: string;
} {
  const obj = ensurePlainObject(body, ['transactionToken', 'method', 'evidenceId']);
  const method = readString(obj, 'method', 32);
  if (method !== 'email') {
    throw invalidRequest('Unsupported attestation method.', 'invalid_method');
  }
  return {
    transactionToken: validateOpaqueToken(readString(obj, 'transactionToken', 128), 'transactionToken'),
    method,
    evidenceId: validateEvidenceId(readString(obj, 'evidenceId', 128)),
  };
}

export function parseVerifyBody(body: unknown): VerifyInput {
  const obj = ensurePlainObject(body, [
    'verificationToken',
    'siteId',
    'action',
    'sessionRef',
    'operationId',
    'targetRef',
  ]);
  return {
    verificationToken: validateOpaqueToken(readString(obj, 'verificationToken', 128), 'verificationToken'),
    siteId: validateSiteId(readString(obj, 'siteId', 64)),
    action: validateAction(readString(obj, 'action', 64)),
    sessionRef: validateOpaqueRef(readString(obj, 'sessionRef', 128), 'sessionRef'),
    operationId: validateOperationId(readString(obj, 'operationId', 128)),
    targetRef: validateOpaqueRef(readString(obj, 'targetRef', 128), 'targetRef'),
  };
}

export function deriveNetworkGroup(rawIp: string | undefined): string | undefined {
  if (!rawIp) {
    return undefined;
  }
  const cleaned = rawIp.trim().replace(/^::ffff:/, '');
  const version = isIP(cleaned);
  if (version === 4) {
    const parts = cleaned.split('.');
    return `v4:${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (version === 6) {
    const expanded = expandIpv6(cleaned);
    if (!expanded) {
      return undefined;
    }
    return `v6:${expanded.slice(0, 4).join(':')}/64`;
  }
  return undefined;
}

function expandIpv6(ip: string): string[] | undefined {
  const parts = ip.split('::');
  if (parts.length > 2) {
    return undefined;
  }
  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) {
    return undefined;
  }
  const middle = Array.from({ length: missing }, () => '0');
  return [...left, ...middle, ...right].map((g) => g.padStart(4, '0'));
}

export function resolveClientIp(
  remoteAddress: string | undefined,
  forwardedForHeader: string | undefined,
  trustedProxyIps: ReadonlySet<string>,
): string | undefined {
  const remote = remoteAddress?.trim().replace(/^::ffff:/, '');
  if (!remote || !trustedProxyIps.has(remote) || !forwardedForHeader) {
    return remote;
  }
  // Walk right-to-left skipping trusted proxies to avoid spoofing via leftmost header values.
  const hops = forwardedForHeader
    .split(',')
    .map((h) => h.trim().replace(/^::ffff:/, ''))
    .filter((h) => isIP(h) !== 0);
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = hops[i];
    if (!trustedProxyIps.has(hop)) {
      return hop;
    }
  }
  return remote;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
