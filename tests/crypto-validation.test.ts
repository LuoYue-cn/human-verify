import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadDemoConfig, loadVerifierConfig } from '../src/shared/config.ts';
import { parseCookies } from '../src/shared/http.ts';
import {
  computeSessionRef,
  computeTargetRef,
  generateOpaqueToken,
  safeEqualHex,
  sha256Hex,
} from '../src/shared/crypto.ts';
import {
  deriveNetworkGroup,
  escapeHtml,
  normalizeEmail,
  parseCreateTransactionBody,
  resolveClientIp,
  validateOrigin,
} from '../src/shared/validation.ts';

describe('crypto & validation helpers', () => {
  it('generates high-entropy opaque tokens and digests without plaintext collision', () => {
    const t1 = generateOpaqueToken(32);
    const t2 = generateOpaqueToken(32);
    assert.notEqual(t1, t2);
    assert.ok(t1.length >= 43);
    assert.ok(safeEqualHex(sha256Hex(t1), sha256Hex(t1)));
    assert.equal(safeEqualHex(sha256Hex(t1), sha256Hex(t2)), false);
  });

  it('computes keyed HMAC references so raw email never leaves business backend', () => {
    const email = normalizeEmail('  User.Name@Example.COM ');
    assert.equal(email, 'user.name@example.com');
    const refA = computeTargetRef('secret-a', 'email', email);
    const refB = computeTargetRef('secret-b', 'email', email);
    assert.notEqual(refA, refB);
    assert.equal(refA.includes('@'), false);
    const sessionRef = computeSessionRef('secret-s', 'sess-123');
    assert.equal(sessionRef.length, 64);
  });

  it('rejects raw email as targetRef and rejects malformed origins', () => {
    assert.throws(() =>
      parseCreateTransactionBody(
        {
          siteId: 'demo-signup',
          action: 'signup_email',
          sessionRef: 'a'.repeat(32),
          operationId: 'op_1234567890abcdef',
          targetRef: 'user@example.com',
          embedOrigin: 'http://localhost:4100',
        },
        false,
      ),
    );
    assert.throws(() => validateOrigin('https://example.com/path', true));
    assert.throws(() => validateOrigin('http://example.com', true));
    assert.equal(validateOrigin('https://example.com', true), 'https://example.com');
  });

  it('derives network groups and only trusts X-Forwarded-For from configured proxies', () => {
    assert.equal(deriveNetworkGroup('203.0.113.42'), 'v4:203.0.113.0/24');
    assert.equal(deriveNetworkGroup('2001:db8:abcd:0012::1'), 'v6:2001:0db8:abcd:0012/64');
    assert.equal(resolveClientIp('198.51.100.7', '1.2.3.4', new Set()), '198.51.100.7');
    assert.equal(
      resolveClientIp('10.0.0.2', '8.8.8.8, 198.51.100.9, 10.0.0.3', new Set(['10.0.0.2', '10.0.0.3'])),
      '198.51.100.9',
    );
  });

  it('escapes HTML safely', () => {
    assert.equal(escapeHtml('<script>"x"&\'y\'</script>'), '&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;');
  });

  it('ignores malformed percent-encoded cookies instead of throwing URIError', () => {
    const parsed = parseCookies('ok=hello%20world; bad=%E0%A4%A; empty=; another=123');
    assert.equal(parsed.ok, 'hello world');
    assert.equal(parsed.bad, undefined);
    assert.equal(parsed.another, '123');
  });

  it('enforces production configuration guards', () => {
    assert.throws(() =>
      loadVerifierConfig({
        APP_ENV: 'production',
        VERIFIER_ORIGIN: 'http://verify.example.com',
        DEMO_ORIGIN: 'https://app.example.com',
      }),
    );
    assert.throws(() =>
      loadVerifierConfig({
        APP_ENV: 'production',
        VERIFIER_ORIGIN: 'https://verify.example.com',
        DEMO_ORIGIN: 'https://app.example.com',
        POLICY_PROFILE: 'demo-stepup',
        VERIFIER_API_KEYS_JSON: JSON.stringify([
          { keyId: 'k1', siteId: 'demo-signup', secret: 'A'.repeat(32), scopes: ['tx:create'] },
        ]),
      }),
    );
    assert.throws(() =>
      loadDemoConfig({
        APP_ENV: 'production',
        DEMO_ORIGIN: 'https://app.example.com',
        VERIFIER_ORIGIN: 'https://verify.example.com',
        DEMO_ENABLE_DEV_MAILBOX: 'true',
        DEMO_TX_CREATE_KEY: 'C'.repeat(32),
        DEMO_TX_ATTEST_KEY: 'A'.repeat(32),
        DEMO_TX_VERIFY_KEY: 'V'.repeat(32),
        DEMO_SESSION_HMAC_KEY: 'S'.repeat(32),
        DEMO_TARGET_HMAC_KEY: 'T'.repeat(32),
      }),
    );
  });
});
