import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { VerifierConfig } from '../shared/config.ts';
import { invalidRequest, forbidden } from '../shared/errors.ts';
import {
  applyBaseSecurityHeaders,
  getOrCreateRequestId,
  logStructured,
  readJsonBody,
  sendError,
  sendHtml,
  sendJson,
} from '../shared/http.ts';
import {
  deriveNetworkGroup,
  parseAttestBody,
  parseCompleteBody,
  parseCreateTransactionBody,
  parsePendingEmailBody,
  parseStatusBody,
  parseVerifyBody,
  resolveClientIp,
  validateOrigin,
  validateSiteId,
} from '../shared/validation.ts';
import { VerifierService } from './service.ts';
import { buildWidgetHtml, WIDGET_CSS, WIDGET_JS } from './widget-assets.ts';

const SDK_PATH = path.resolve(import.meta.dirname, '../sdk/human-check.js');

export function createVerifierServer(
  service: VerifierService,
  options?: { logger?: (line: string) => void },
): http.Server {
  const config: VerifierConfig = service.config;
  const sdkSource = fs.readFileSync(SDK_PATH, 'utf8');
  const logger = options?.logger;

  return http.createServer(async (req, res) => {
    const startMs = Date.now();
    const requestId = getOrCreateRequestId(req);
    const method = req.method ?? 'GET';
    const rawIp = resolveClientIp(
      req.socket.remoteAddress,
      typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : undefined,
      config.trustedProxyIps,
    );
    const networkGroup = deriveNetworkGroup(rawIp);
    const meta = {
      requestId,
      origin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
      secFetchSite: typeof req.headers['sec-fetch-site'] === 'string' ? req.headers['sec-fetch-site'] : undefined,
      networkGroup,
    };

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
      if (method === 'GET' && url.pathname === '/healthz') {
        sendJson(res, 200, { ok: true }, requestId);
        return;
      }

      if (method === 'GET' && url.pathname === '/v1/widget-config') {
        const siteIdParam = validateSiteId(url.searchParams.get('siteId') ?? '');
        sendJson(res, 200, service.getPublicWidgetConfig(siteIdParam), requestId);
        return;
      }

      if (method === 'GET' && url.pathname === '/sdk/human-check.js') {
        applyBaseSecurityHeaders(res, requestId);
        // Cross-origin ES module imports (<script type="module"> / import ... from) require CORS headers.
        // Only reflect origins configured in enabled sites; never allow credentials.
        const reqOrigin = meta.origin;
        if (reqOrigin) {
          let allowed = false;
          for (const site of config.sites.values()) {
            if (site.enabled && site.allowedOrigins.includes(reqOrigin)) {
              allowed = true;
              break;
            }
          }
          if (allowed) {
            res.setHeader('Access-Control-Allow-Origin', reqOrigin);
            res.setHeader('Vary', 'Origin');
            res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
          }
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(sdkSource);
        return;
      }

      if (method === 'GET' && url.pathname === '/widget/widget.css') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/css; charset=utf-8');
        res.end(WIDGET_CSS);
        return;
      }

      if (method === 'GET' && url.pathname === '/widget/widget.js') {
        applyBaseSecurityHeaders(res, requestId);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.end(WIDGET_JS);
        return;
      }

      if (method === 'GET' && url.pathname === '/widget') {
        const siteIdParam = url.searchParams.get('siteId') ?? '';
        const originParam = url.searchParams.get('origin') ?? '';
        const instanceIdParam = url.searchParams.get('instanceId') ?? '';

        const siteId = validateSiteId(siteIdParam);
        const embedOrigin = validateOrigin(originParam, config.env === 'production');
        if (!/^[A-Za-z0-9_-]{8,64}$/.test(instanceIdParam)) {
          throw invalidRequest('Invalid instanceId parameter.', 'invalid_instance_id');
        }
        const site = service.getSiteOrThrow(siteId);
        if (!site.allowedOrigins.includes(embedOrigin)) {
          throw forbidden('Origin is not allowed to embed this site widget.', 'frame_origin_denied');
        }

        const providerConfigured = Boolean(
          site.turnstileEnabled && site.turnstileSiteKey && site.turnstileSecretKey,
        );
        const scriptSrc = providerConfigured
          ? "'self' https://challenges.cloudflare.com"
          : "'self'";
        const frameSrc = providerConfigured
          ? 'https://challenges.cloudflare.com'
          : "'none'";
        const connectSrc = providerConfigured
          ? "'self' https://challenges.cloudflare.com"
          : "'self'";
        const csp = [
          "default-src 'none'",
          `script-src ${scriptSrc}`,
          "style-src 'self'",
          "img-src 'self'",
          `connect-src ${connectSrc}`,
          `frame-src ${frameSrc}`,
          `frame-ancestors ${embedOrigin}`,
          "base-uri 'none'",
          "form-action 'none'",
        ].join('; ');

        const html = buildWidgetHtml({
          siteId,
          embedOrigin,
          instanceId: instanceIdParam,
          turnstileEnabled: providerConfigured,
          turnstileSiteKey: site.turnstileSiteKey,
          strictUnconfigured: site.verificationMode === 'strict' && !providerConfigured,
        });
        sendHtml(res, 200, html, requestId, csp);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/transactions') {
        const auth = service.authenticateService(req.headers.authorization, 'tx:create');
        const input = parseCreateTransactionBody(await readJsonBody(req), config.env === 'production');
        const out = await service.createTransaction(input, auth, meta);
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/transactions/status') {
        const input = parseStatusBody(await readJsonBody(req));
        const out = await service.getStatus(input.transactionToken, meta);
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/transactions/complete') {
        const input = parseCompleteBody(await readJsonBody(req));
        const out = await service.completeTransaction(input, meta);
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/transactions/pending-email') {
        const auth = service.authenticateService(req.headers.authorization, 'tx:attest');
        const input = parsePendingEmailBody(await readJsonBody(req));
        const out = await service.beginPendingEmail(input, auth);
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/transactions/attest') {
        const auth = service.authenticateService(req.headers.authorization, 'tx:attest');
        const input = parseAttestBody(await readJsonBody(req));
        const out = await service.attest(input, auth);
        sendJson(res, 200, out, requestId);
        return;
      }

      if (method === 'POST' && url.pathname === '/v1/verify') {
        const auth = service.authenticateService(req.headers.authorization, 'tx:verify');
        const input = parseVerifyBody(await readJsonBody(req));
        const out = await service.verify(input, auth);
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
        service: 'verifier',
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
