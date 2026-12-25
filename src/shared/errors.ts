import type { PublicErrorCode } from './types.ts';

export class AppError extends Error {
  readonly status: number;
  readonly code: PublicErrorCode;
  readonly retryAfterSec?: number;
  readonly reason?: string;

  constructor(
    status: number,
    code: PublicErrorCode,
    message: string,
    options?: { retryAfterSec?: number; reason?: string },
  ) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.retryAfterSec = options?.retryAfterSec;
    this.reason = options?.reason;
  }
}

export function invalidRequest(message: string, reason = 'invalid_request'): AppError {
  return new AppError(400, 'INVALID_REQUEST', message, { reason });
}

export function unauthorized(message = 'Authentication required.', reason = 'unauthorized'): AppError {
  return new AppError(401, 'UNAUTHORIZED', message, { reason });
}

export function forbidden(message = 'Access denied.', reason = 'forbidden'): AppError {
  return new AppError(403, 'FORBIDDEN', message, { reason });
}

export function stateConflict(message = 'Transaction state does not allow this operation.', reason = 'state_conflict'): AppError {
  return new AppError(409, 'STATE_CONFLICT', message, { reason });
}

export function operationConflict(message = 'Operation binding conflicts with an existing record.', reason = 'operation_conflict'): AppError {
  return new AppError(409, 'OPERATION_CONFLICT', message, { reason });
}

export function restartRequired(message = 'Verification must be restarted for this operation.', reason = 'restart_required'): AppError {
  return new AppError(409, 'RESTART_REQUIRED', message, { reason });
}

export function expiredError(message = 'Verification transaction or token has expired.', reason = 'expired'): AppError {
  return new AppError(410, 'EXPIRED', message, { reason });
}

export function verificationRejected(message = 'Verification could not be accepted.', reason = 'verification_rejected'): AppError {
  return new AppError(422, 'VERIFICATION_REJECTED', message, { reason });
}

export function rateLimited(retryAfterSec: number, reason = 'rate_limited'): AppError {
  const safeRetry = Math.max(1, Math.ceil(retryAfterSec));
  return new AppError(429, 'RATE_LIMITED', 'Too many requests. Please try again later.', {
    retryAfterSec: safeRetry,
    reason,
  });
}

export function temporarilyUnavailable(reason = 'dependency_unavailable', retryAfterSec = 2): AppError {
  return new AppError(
    503,
    'TEMPORARILY_UNAVAILABLE',
    'Verification service is temporarily unavailable. Please retry safely.',
    { retryAfterSec: Math.max(1, Math.ceil(retryAfterSec)), reason },
  );
}
