import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { AppError, invalidRequest } from './errors.ts';

const MAX_BODY_BYTES = 16 * 1024;

export function getOrCreateRequestId(req: IncomingMessage): string {
  const incoming = req.headers['x-request-id'];
  if (typeof incoming === 'string' && /^[A-Za-z0-9._-]{8,64}$/.test(incoming)) {
    return incoming;
  }
  return randomUUID();
}

export function applyBaseSecurityHeaders(res: ServerResponse, requestId: string): void {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Request-Id', requestId);
}

export async function readJsonBody(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<unknown> {
  const contentType = req.headers['content-type'] ?? '';
  if (!contentType.toLowerCase().startsWith('application/json')) {
    throw invalidRequest('Content-Type must be application/json.', 'invalid_content_type');
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > maxBytes) {
      throw invalidRequest('Request body is too large.', 'body_too_large');
    }
    chunks.push(buf);
  }
  if (total === 0) {
    throw invalidRequest('Request body cannot be empty.', 'empty_body');
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  try {
    return JSON.parse(raw);
  } catch {
    throw invalidRequest('Request body must be valid JSON.', 'invalid_json');
  }
}

export async function readFormBody(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > maxBytes) {
      throw invalidRequest('Form body is too large.', 'body_too_large');
    }
    chunks.push(buf);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

export function sendJson(res: ServerResponse, status: number, payload: unknown, requestId: string): void {
  applyBaseSecurityHeaders(res, requestId);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}

export function sendError(res: ServerResponse, err: unknown, requestId: string): { status: number; code: string; reason: string } {
  applyBaseSecurityHeaders(res, requestId);
  if (err instanceof AppError) {
    if (err.retryAfterSec !== undefined) {
      res.setHeader('Retry-After', String(err.retryAfterSec));
    }
    res.statusCode = err.status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ code: err.code, message: err.message }));
    return { status: err.status, code: err.code, reason: err.reason ?? err.code.toLowerCase() };
  }
  res.statusCode = 503;
  res.setHeader('Retry-After', '2');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(
    JSON.stringify({
      code: 'TEMPORARILY_UNAVAILABLE',
      message: 'Service is temporarily unavailable. Please retry safely.',
    }),
  );
  return { status: 503, code: 'TEMPORARILY_UNAVAILABLE', reason: 'internal_error' };
}

export function sendHtml(res: ServerResponse, status: number, html: string, requestId: string, csp: string): void {
  applyBaseSecurityHeaders(res, requestId);
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Content-Security-Policy', csp);
  res.end(html);
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) {
    return out;
  }
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) {
      continue;
    }
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        // Ignore malformed percent-encoded cookie values instead of throwing 503.
      }
    }
  }
  return out;
}

export function logStructured(
  logger: ((line: string) => void) | undefined,
  entry: Record<string, string | number | boolean | undefined>,
): void {
  if (!logger) {
    return;
  }
  logger(JSON.stringify({ ts: new Date().toISOString(), ...entry }));
}
