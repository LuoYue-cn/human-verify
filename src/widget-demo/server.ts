import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {
  applyBaseSecurityHeaders,
  getOrCreateRequestId,
  logStructured,
  parseCookies,
  readJsonBody,
  sendError,
  sendHtml,
  sendJson,
} from '../shared/http.ts';
import { invalidRequest } from '../shared/errors.ts';
import { ensurePlainObject, readOptionalString, readString } from '../shared/validation.ts';
import { buildWidgetDemoPage, WIDGET_DEMO_CSS, WIDGET_DEMO_JS } from './pages.ts';
import type { WidgetDemoService } from './service.ts';

const SDK_PATH = path.resolve(import.meta.dirname, '../sdk/human-check.js');

export function createWidgetDemoServer(
  service: WidgetDemoService,
  options?: { logger?: (line: string) => void },
): http.Server {
  const config = service.config;
  const logger = options?.logger;
  const sdkEsmSource = fs.readFileSync(SDK_PATH, 'utf8');
  if (!sdkEsmSource.includes('export function mountHumanCheck(')) {
    throw new Error('Expected export function mountHumanCheck in src/sdk/human-check.js.');
  }
  const sdkClassicSource = `(() => {\n'use strict';\n${sdkEsmSource.replace(
    'export function mountHumanCheck(',
    'window.__hcMountHumanCheck = function mountHumanCheck(',
  )}\n})();\n`;
  const clientJs = WIDGET_DEMO_JS;

  // Host page scripts load strictly same-origin; only the embedded iframe stays cross-origin.
  const pageCsp = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    `frame-src ${config.verifierOrigin}`,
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

      if (method === 'GET' && url.pathname === '/assets/widget-demo.css') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/css; charset=utf-8');
        res.end(WIDGET_DEMO_CSS);
        return;
      }

      if (method === 'GET' && url.pathname === '/assets/human-check.js') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(sdkEsmSource);
        return;
      }

      if (method === 'GET' && url.pathname === '/assets/human-check.classic.js') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(sdkClassicSource);
        return;
      }

      if (method === 'GET' && url.pathname === '/assets/widget-demo.js') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(clientJs);
        return;
      }

      if (method === 'GET' && url.pathname === '/') {
        // Redirect loopback host aliases (e.g. 127.0.0.1:4100 -> localhost:4100) so browser Origin matches exact allowlisted CORS/CSP.
        const expectedHost = new URL(config.origin).host;
        const reqHost = typeof req.headers.host === 'string' ? req.headers.host.toLowerCase() : '';
        const isLoopbackAlias =
          reqHost &&
          reqHost !== expectedHost.toLowerCase() &&
          /^(localhost|127\.0\.0\.1|\[\:\:1\])(:\d+)?$/.test(reqHost) &&
          /^(localhost|127\.0\.0\.1|\[\:\:1\])(:\d+)?$/.test(expectedHost.toLowerCase());
        if (isLoopbackAlias) {
          applyBaseSecurityHeaders(res, requestId);
          res.statusCode = 302;
          res.setHeader('Location', `${config.origin}/`);
          res.end();
          return;
        }
        const ctx = service.ensureSession(cookies.hc_demo_session);
        if (ctx.setCookieHeader) {
          res.setHeader('Set-Cookie', ctx.setCookieHeader);
        }
        const widgetCfg = await service.getVerifierWidgetConfig();
        sendHtml(
          res,
          200,
          buildWidgetDemoPage({
            csrfToken: ctx.session.csrf_token,
            siteId: config.siteId,
            action: config.action,
            verifierOrigin: config.verifierOrigin,
            verificationMode: widgetCfg.verificationMode,
            providerConfigured: widgetCfg.providerConfigured,
          }),
          requestId,
          pageCsp,
        );
        return;
      }

      if (method === 'GET' && url.pathname === '/api/session') {
        const ctx = service.ensureSession(cookies.hc_demo_session);
        if (ctx.setCookieHeader) {
          res.setHeader('Set-Cookie', ctx.setCookieHeader);
        }
        sendJson(res, 200, { csrfToken: ctx.session.csrf_token }, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/check/prepare') {
        const ctx = service.requireSession(cookies.hc_demo_session);
        const csrfHeader = typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined;
        service.assertCsrf(ctx.session, csrfHeader);
        const body = ensurePlainObject(await readJsonBody(req), ['operationId']);
        const operationId = readOptionalString(body, 'operationId', 128);
        const out = await service.prepareCheck({
          sessionId: ctx.sessionId,
          session: ctx.session,
          operationId,
        });
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/api/check/verify') {
        const ctx = service.requireSession(cookies.hc_demo_session);
        const csrfHeader = typeof req.headers['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'] : undefined;
        service.assertCsrf(ctx.session, csrfHeader);
        const body = ensurePlainObject(await readJsonBody(req), ['operationId', 'verificationToken']);
        const operationId = readString(body, 'operationId', 128);
        const verificationToken = readString(body, 'verificationToken', 128);
        const out = await service.redeemCheck({
          sessionId: ctx.sessionId,
          session: ctx.session,
          operationId,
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
        service: 'widget-demo',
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
