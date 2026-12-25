import http from 'node:http';
import {
  applyBaseSecurityHeaders,
  getOrCreateRequestId,
  logStructured,
  parseCookies,
  readFormBody,
  readJsonBody,
  sendError,
  sendHtml,
  sendJson,
} from '../shared/http.ts';
import { AppError, invalidRequest } from '../shared/errors.ts';
import { readOptionalString, readString, ensurePlainObject } from '../shared/validation.ts';
import {
  buildEmailConfirmPage,
  buildMailboxPage,
  buildRecoverPage,
  buildRegistrationPage,
  DEMO_CSS,
  SIGNUP_JS,
} from './pages.ts';
import type { DemoAppService } from './service.ts';

export function createDemoServer(
  service: DemoAppService,
  options?: { logger?: (line: string) => void },
): http.Server {
  const config = service.config;
  const logger = options?.logger;
  const signupJs = SIGNUP_JS.replaceAll('__VERIFIER_ORIGIN__', config.verifierOrigin);

  const pageCsp = [
    "default-src 'none'",
    `script-src 'self' ${config.verifierOrigin}`,
    "style-src 'self'",
    `frame-src ${config.verifierOrigin}`,
    "connect-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');

  const staticPageCsp = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "connect-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');

  return http.createServer(async (req, res) => {
    const startMs = Date.now();
    const requestId = getOrCreateRequestId(req);
    const method = req.method ?? 'GET';

    let status = 200;
    let reason = 'ok';
    let logPath = req.url ?? '/';

    try {
      let url: URL;
      try {
        url = new URL(req.url ?? '/', config.origin);
      } catch {
        throw invalidRequest('Malformed request URL.', 'invalid_url');
      }
      logPath = url.pathname;
      const cookies = parseCookies(req.headers.cookie);
      if (method === 'GET' && url.pathname === '/healthz') {
        sendJson(res, 200, { ok: true }, requestId);
        return;
      }

      if (method === 'GET' && url.pathname === '/assets/demo.css') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/css; charset=utf-8');
        res.end(DEMO_CSS);
        return;
      }

      if (method === 'GET' && url.pathname === '/assets/signup.js') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(signupJs);
        return;
      }

      if (method === 'GET' && url.pathname === '/') {
        const ctx = service.ensureSession(cookies.ht_session);
        if (ctx.setCookieHeader) {
          res.setHeader('Set-Cookie', ctx.setCookieHeader);
        }
        const html = buildRegistrationPage({
          csrfToken: ctx.session.csrf_token,
          siteId: config.siteId,
          action: config.action,
          verifierOrigin: config.verifierOrigin,
          enableDevMailbox: config.enableDevMailbox,
        });
        sendHtml(res, 200, html, requestId, pageCsp);
        return;
      }

      if (method === 'GET' && url.pathname === '/recover') {
        const ctx = service.ensureSession(cookies.ht_session);
        if (ctx.setCookieHeader) {
          res.setHeader('Set-Cookie', ctx.setCookieHeader);
        }
        const opId = url.searchParams.get('operationId') ?? '';
        let statusMessage: string | undefined;
        let errorMessage: string | undefined;
        let email: string | undefined;
        let displayName: string | undefined;
        let opStatus: string | undefined;

        if (opId) {
          try {
            const info = service.getOperationStatus({ session: ctx.session, operationId: opId });
            opStatus = String(info.status);
            email = String(info.email);
            displayName = String(info.displayName);
            statusMessage = typeof info.message === 'string' ? info.message : undefined;
          } catch (err) {
            errorMessage = err instanceof AppError ? err.message : '无法查询该操作状态。';
          }
        }
        sendHtml(
          res,
          200,
          buildRecoverPage({
            csrfToken: ctx.session.csrf_token,
            operationId: opId,
            statusMessage,
            errorMessage,
            email,
            displayName,
            opStatus,
          }),
          requestId,
          staticPageCsp,
        );
        return;
      }

      if (method === 'GET' && url.pathname === '/confirm-email') {
        const token = url.searchParams.get('token') ?? '';
        const info = service.inspectEmailToken(token);
        sendHtml(
          res,
          info.valid ? 200 : 400,
          buildEmailConfirmPage({
            token,
            valid: info.valid,
            emailMasked: info.emailMasked,
            reason: info.reason,
          }),
          requestId,
          staticPageCsp,
        );
        return;
      }

      if (method === 'POST' && url.pathname === '/confirm-email') {
        const form = await readFormBody(req);
        const token = form.get('token') ?? '';
        const result = await service.confirmEmailToken(token);
        sendHtml(
          res,
          200,
          buildEmailConfirmPage({
            token: '',
            valid: true,
            completed: true,
            message: result.message,
          }),
          requestId,
          staticPageCsp,
        );
        return;
      }

      if (method === 'GET' && url.pathname === '/dev/mailbox') {
        if (!config.enableDevMailbox) {
          status = 404;
          reason = 'mailbox_disabled';
          sendJson(res, 404, { code: 'INVALID_REQUEST', message: 'Not found.' }, requestId);
          return;
        }
        const items = service.store.listMailboxMessages(30);
        sendHtml(res, 200, buildMailboxPage(items), requestId, staticPageCsp);
        return;
      }

      if (method === 'GET' && url.pathname === '/api/session') {
        const ctx = service.ensureSession(cookies.ht_session);
        if (ctx.setCookieHeader) {
          res.setHeader('Set-Cookie', ctx.setCookieHeader);
        }
        sendJson(res, 200, { csrfToken: ctx.session.csrf_token }, requestId);
        return;
      }

      if (method === 'GET' && url.pathname === '/api/registration/status') {
        const ctx = service.requireSession(cookies.ht_session);
        const opId = url.searchParams.get('operationId') ?? '';
        if (!opId) throw invalidRequest('Missing operationId.');
        const info = service.getOperationStatus({ session: ctx.session, operationId: opId });
        sendJson(res, 200, info, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/registration/prepare') {
        const ctx = service.requireSession(cookies.ht_session);
        const csrfHeader = typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined;
        service.assertCsrf(ctx.session, csrfHeader);

        const body = ensurePlainObject(await readJsonBody(req), ['email', 'displayName', 'operationId', 'restart']);
        const email = readString(body, 'email', 254);
        const displayName = readString(body, 'displayName', 80);
        const operationId = readOptionalString(body, 'operationId', 128);
        const restart = body.restart === true;

        const out = await service.prepareRegistration({
          sessionId: ctx.sessionId,
          session: ctx.session,
          email,
          displayName,
          operationId,
          restart,
        });
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/email-challenge/start') {
        const ctx = service.requireSession(cookies.ht_session);
        const csrfHeader = typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined;
        service.assertCsrf(ctx.session, csrfHeader);

        const body = ensurePlainObject(await readJsonBody(req), ['operationId', 'transactionToken']);
        const operationId = readString(body, 'operationId', 128);
        const transactionToken = readOptionalString(body, 'transactionToken', 128);

        const out = await service.startEmailChallenge({
          sessionId: ctx.sessionId,
          session: ctx.session,
          operationId,
          transactionToken,
        });
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/registration/submit') {
        const ctx = service.requireSession(cookies.ht_session);
        const csrfHeader = typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined;
        service.assertCsrf(ctx.session, csrfHeader);

        const body = ensurePlainObject(await readJsonBody(req), [
          'operationId',
          'email',
          'displayName',
          'verificationToken',
        ]);
        const operationId = readString(body, 'operationId', 128);
        const email = readString(body, 'email', 254);
        const displayName = readString(body, 'displayName', 80);
        const verificationToken = readOptionalString(body, 'verificationToken', 128);

        const out = await service.submitRegistration({
          sessionId: ctx.sessionId,
          session: ctx.session,
          operationId,
          email,
          displayName,
          verificationToken,
        });
        sendJson(res, 200, out, requestId);
        return;
      }

      status = 404;
      reason = 'not_found';
      sendJson(res, 404, { code: 'INVALID_REQUEST', message: 'Route not found.' }, requestId);
    } catch (err) {
      const info = sendError(res, err, requestId);
      status = info.status;
      reason = info.reason;
    } finally {
      logStructured(logger, {
        service: 'demo-app',
        requestId,
        method,
        path: logPath,
        status,
        reason,
        durationMs: Date.now() - startMs,
      });
    }
  });
}
