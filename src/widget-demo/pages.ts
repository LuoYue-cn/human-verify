import { escapeHtml } from '../shared/validation.ts';

export const WIDGET_DEMO_CSS = `
:root {
  color-scheme: light;
  --bg: #f4f6fa;
  --card: #ffffff;
  --text: #0f172a;
  --muted: #526074;
  --border: #e2e8f0;
  --primary: #0b57d0;
  --primary-hover: #0842a0;
  --primary-active: #06327a;
  --primary-text: #ffffff;
  --ok-bg: #f0fdf4;
  --ok-border: #86efac;
  --ok-text: #14532d;
  --ok-accent: #15803d;
  --warn-bg: #fffbeb;
  --warn-border: #fcd34d;
  --warn-text: #78350f;
  --err-bg: #fef2f2;
  --err-border: #fca5a5;
  --err-text: #7f1d1d;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  min-height: 100vh;
  min-height: 100svh;
  padding: 28px 16px;
  display: flex;
  align-items: center;
  justify-content: center;
  background-color: var(--bg);
  background-image:
    radial-gradient(880px 420px at 50% -6%, rgba(11, 87, 208, 0.09), transparent 65%),
    radial-gradient(640px 360px at 90% 100%, rgba(15, 118, 110, 0.06), transparent 70%);
  color: var(--text);
  font-family: system-ui, -apple-system, "PingFang SC", "HarmonyOS Sans SC", "MiSans", "Noto Sans SC", "Microsoft YaHei", sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.wrap {
  width: 100%;
  max-width: 448px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 18px;
  padding: 22px 22px 18px;
  box-shadow:
    0 20px 48px -26px rgba(15, 23, 42, 0.22),
    0 2px 8px rgba(15, 23, 42, 0.04);
}

.hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}

.brand-row {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.logo {
  width: 42px;
  height: 42px;
  border-radius: 12px;
  background: linear-gradient(145deg, #0b57d0 0%, #1d4ed8 55%, #0f4c81 100%);
  color: #ffffff;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  box-shadow: 0 8px 18px -10px rgba(11, 87, 208, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.28);
}

h1 {
  margin: 0;
  font-size: 1.2rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--text);
  line-height: 1.25;
}

.subtitle {
  margin: 2px 0 0;
  font-size: 0.8125rem;
  color: var(--muted);
}

.mode-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
  border: 1px solid var(--border);
  background: #f8fafc;
  color: var(--muted);
}

.mode-pill.strict {
  background: #eff6ff;
  border-color: #bfdbfe;
  color: #1d4ed8;
}

.mode-pill.warn {
  background: var(--warn-bg);
  border-color: var(--warn-border);
  color: var(--warn-text);
}

.mode-pill.err {
  background: var(--err-bg);
  border-color: var(--err-border);
  color: var(--err-text);
}

.mode-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: currentColor;
}

.lead {
  margin: 0 0 18px;
  color: var(--muted);
  font-size: 0.92rem;
}

.callout {
  margin: 0 0 16px;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: #f8fafc;
  font-size: 0.85rem;
}

.callout strong {
  display: block;
  margin-bottom: 3px;
  font-size: 0.875rem;
}

.callout p {
  margin: 0;
  color: var(--muted);
}

.callout.warn {
  background: var(--warn-bg);
  border-color: var(--warn-border);
  color: var(--warn-text);
}

.callout.warn p {
  color: #92400e;
}

.callout.err {
  background: var(--err-bg);
  border-color: var(--err-border);
  color: var(--err-text);
}

.callout.err p {
  color: #991b1b;
}

.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

button.primary-btn {
  width: 100%;
  min-height: 48px;
  padding: 10px 20px;
  border-radius: 12px;
  border: 1px solid var(--primary);
  background: var(--primary);
  color: var(--primary-text);
  font: inherit;
  font-size: 0.97rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  box-shadow: 0 6px 16px -8px rgba(11, 87, 208, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.2);
  transition: background-color 150ms ease, border-color 150ms ease, transform 100ms ease, box-shadow 150ms ease;
}

button.primary-btn:hover:not(:disabled) {
  background: var(--primary-hover);
  border-color: var(--primary-hover);
  box-shadow: 0 10px 22px -10px rgba(11, 87, 208, 0.8), inset 0 1px 0 rgba(255, 255, 255, 0.24);
}

button.primary-btn:active:not(:disabled) {
  background: var(--primary-active);
  transform: translateY(1px);
}

button.primary-btn:focus-visible {
  outline: 3px solid #2563eb;
  outline-offset: 2px;
}

button.primary-btn:disabled {
  background: #e2e8f0;
  border-color: #cbd5e1;
  color: #526074;
  cursor: not-allowed;
  box-shadow: none;
}

.widget-slot {
  margin-top: 14px;
}

.widget-slot:empty {
  display: none;
}

.notice {
  margin-top: 14px;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: #f8fafc;
  font-size: 0.875rem;
  color: var(--muted);
  overflow-wrap: anywhere;
}

.notice.ok {
  border-color: var(--ok-border);
  background: var(--ok-bg);
  color: var(--ok-text);
}

.notice.err {
  border-color: var(--err-border);
  background: var(--err-bg);
  color: var(--err-text);
}

.result-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.94rem;
  font-weight: 700;
  color: var(--ok-text);
}

.result-check {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: #dcfce7;
  color: var(--ok-accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.kv-details {
  margin-top: 8px;
}

.kv-details summary {
  cursor: pointer;
  font-size: 0.8rem;
  font-weight: 600;
  color: #166534;
  user-select: none;
}

.kv-details summary:focus-visible {
  outline: 2px solid #15803d;
  outline-offset: 2px;
  border-radius: 4px;
}

.kv-list {
  margin: 8px 0 0;
  padding-top: 8px;
  border-top: 1px solid rgba(21, 128, 61, 0.2);
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 4px 12px;
  font-size: 0.78rem;
}

.kv-list dt {
  color: #166534;
  font-weight: 600;
}

.kv-list dd {
  margin: 0;
  color: var(--ok-text);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  word-break: break-all;
}

.footnote {
  margin: 18px 0 0;
  padding-top: 14px;
  border-top: 1px solid #eef2f6;
  color: var(--muted);
  font-size: 0.8rem;
  line-height: 1.55;
}

@media (max-width: 400px) {
  body {
    padding: 16px 12px;
    align-items: flex-start;
  }
  .wrap {
    padding: 20px 16px 18px;
    border-radius: 14px;
  }
  .hero {
    flex-direction: column;
    gap: 10px;
  }
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
`;

export function buildWidgetDemoPage(params: {
  csrfToken: string;
  siteId: string;
  action: string;
  verifierOrigin: string;
  verificationMode: 'strict' | 'dev-flow-demo';
  providerConfigured: boolean;
}): string {
  const isStrictUnconfigured = params.verificationMode === 'strict' && !params.providerConfigured;
  const isFlowDemo = params.verificationMode === 'dev-flow-demo';

  let headerPill = '<span class="mode-pill strict"><span class="mode-dot" aria-hidden="true"></span>严格模式 · Turnstile</span>';
  let modeBanner = '';
  let footnoteHtml =
    '<p class="footnote">正式与默认模式要求每笔事务经服务端核实 Turnstile 结果（成功标志、验证组件主机名、动作与事务 cdata）后签发一次性凭证，并由业务后端原子核销。</p>';

  if (isStrictUnconfigured) {
    headerPill = '<span class="mode-pill err"><span class="mode-dot" aria-hidden="true"></span>严格模式 · 待配置</span>';
    modeBanner =
      '<div class="callout err" role="alert"><strong>验证尚未配置</strong><p>当前处于默认强制验证模式，尚未配置有效的 TURNSTILE_SITE_KEY 与 TURNSTILE_SECRET_KEY，已禁用验证入口。低风险放行与点击确认均不能替代真实人机验证。</p></div>';
  } else if (isFlowDemo) {
    headerPill = '';
    modeBanner =
      '<div class="callout warn" role="status"><strong>流程演示 · 不执行真实人机识别</strong><p>仅用于体验组件嵌入与凭证核销流程，生产环境禁止使用。</p></div>';
    footnoteHtml = '';
  }

  const startDisabled = isStrictUnconfigured ? ' disabled' : '';

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>嵌入式人机验证演示</title>
  <link rel="stylesheet" href="/assets/widget-demo.css" />
</head>
<body
  data-csrf="${escapeHtml(params.csrfToken)}"
  data-site-id="${escapeHtml(params.siteId)}"
  data-action="${escapeHtml(params.action)}"
  data-verifier-origin="${escapeHtml(params.verifierOrigin)}"
  data-verification-mode="${escapeHtml(params.verificationMode)}"
  data-provider-configured="${params.providerConfigured ? 'true' : 'false'}"
>
  <main class="wrap">
    <header class="hero">
      <div class="brand-row">
        <div class="logo" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="22" height="22" fill="none">
            <path d="M12 2.8 19.5 6v5.4c0 4.6-3.1 8.4-7.5 9.8-4.4-1.4-7.5-5.2-7.5-9.8V6L12 2.8Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round" />
            <path d="m8.7 12.1 2.2 2.2 4.5-4.7" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </div>
        <div>
          <h1>嵌入式人机验证演示</h1>
          <p class="subtitle">跨域隔离 · 一次性凭证核销</p>
        </div>
      </div>
      ${headerPill}
    </header>

    <p class="lead">点击下方按钮加载独立来源验证组件，通过后由服务端原子核销一次性凭证。</p>

    ${modeBanner}

    <div class="actions">
      <button id="start-btn" class="primary-btn" type="button"${startDisabled}>开始安全验证</button>
    </div>

    <div id="status-box" class="notice" role="status" aria-live="polite" hidden></div>
    <section id="widget-slot" class="widget-slot" aria-label="人机验证组件"></section>
    <div id="result-box" class="notice ok" role="status" aria-live="polite" hidden></div>
    <div id="error-box" class="notice err" role="alert" aria-live="assertive" hidden></div>

    ${footnoteHtml}
  </main>

  <script src="/assets/human-check.classic.js" defer></script>
  <script src="/assets/widget-demo.js" defer></script>
</body>
</html>`;
}

export const WIDGET_DEMO_JS = `(() => {
  'use strict';

  const body = document.body;
  const csrfToken = body.dataset.csrf || '';
  const siteId = body.dataset.siteId || '';
  const action = body.dataset.action || '';
  const verifierOrigin = body.dataset.verifierOrigin || '';

  const startBtn = document.getElementById('start-btn');
  const verificationMode = body.dataset.verificationMode || 'strict';
  const providerConfigured = body.dataset.providerConfigured === 'true';
  const widgetSlot = document.getElementById('widget-slot');
  const statusBox = document.getElementById('status-box');
  const resultBox = document.getElementById('result-box');
  const errorBox = document.getElementById('error-box');

  let widget = null;
  let operationId = '';
  let verifying = false;

  function setStatus(text) {
    statusBox.hidden = !text;
    statusBox.textContent = text || '';
  }

  function createCheckIcon() {
    const svgNS = 'http://www.w3.org/2000/svg';
    const wrap = document.createElement('span');
    wrap.className = 'result-check';
    wrap.setAttribute('aria-hidden', 'true');
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('viewBox', '0 0 20 20');
    svg.setAttribute('width', '14');
    svg.setAttribute('height', '14');
    svg.setAttribute('fill', 'none');
    const path = document.createElementNS(svgNS, 'path');
    path.setAttribute('d', 'M5 10.5l3.2 3.2L15 7');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '2.2');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(path);
    wrap.appendChild(svg);
    return wrap;
  }

  function setResult(title, opId, verifiedAt) {
    while (resultBox.firstChild) resultBox.removeChild(resultBox.firstChild);
    if (!title) {
      resultBox.hidden = true;
      return;
    }
    const head = document.createElement('div');
    head.className = 'result-head';
    head.appendChild(createCheckIcon());
    const strong = document.createElement('span');
    strong.textContent = title;
    head.appendChild(strong);
    resultBox.appendChild(head);

    if (opId || verifiedAt) {
      const details = document.createElement('details');
      details.className = 'kv-details';
      const summary = document.createElement('summary');
      summary.textContent = '查看核销详情';
      details.appendChild(summary);

      const dl = document.createElement('dl');
      dl.className = 'kv-list';
      if (opId) {
        const dt1 = document.createElement('dt');
        dt1.textContent = '操作标识';
        const dd1 = document.createElement('dd');
        dd1.textContent = opId;
        dl.appendChild(dt1);
        dl.appendChild(dd1);
      }
      if (verifiedAt) {
        const dt2 = document.createElement('dt');
        dt2.textContent = '核销时间';
        const dd2 = document.createElement('dd');
        dd2.textContent = verifiedAt;
        dl.appendChild(dt2);
        dl.appendChild(dd2);
      }
      details.appendChild(dl);
      resultBox.appendChild(details);
    }
    resultBox.hidden = false;
  }

  function setError(text) {
    errorBox.hidden = !text;
    errorBox.textContent = text || '';
  }

  window.addEventListener('error', (event) => {
    const detail = event && event.message ? event.message : '未知脚本错误';
    setStatus('');
    setError('页面初始化出错：' + detail);
  });

  window.addEventListener('unhandledrejection', (event) => {
    const reason = event && event.reason ? String(event.reason.message || event.reason) : '未知异步错误';
    setStatus('');
    setError('请求执行出错：' + reason);
  });

  function postJson(url, payload) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(payload),
    }).then((res) =>
      res
        .json()
        .catch(() => ({}))
        .then((data) => ({ ok: res.ok, status: res.status, data })),
    );
  }

  function redeemToken(verificationToken) {
    if (!operationId || verifying) return;
    verifying = true;
    setError('');
    setStatus('正在由后端核销一次性凭证…');
    postJson('/api/check/verify', { operationId, verificationToken })
      .then((res) => {
        if (!res.ok) {
          setStatus('');
          setResult('');
          setError(res.data.message || '凭证核销失败，请重新开始验证。');
          startBtn.textContent = '重新验证';
          return;
        }
        setStatus('');
        setResult('验证通过（服务端已核销）', res.data.operationId, res.data.verifiedAt);
        startBtn.textContent = '再测一次';
        startBtn.focus();
      })
      .catch((err) => {
        setStatus('');
        setError('网络异常，凭证尚未确认核销：' + (err && err.message ? err.message : '请重试'));
      })
      .then(() => {
        verifying = false;
      });
  }

  function mountSdk(txPayload) {
    const mountFn = window.__hcMountHumanCheck;
    if (typeof mountFn !== 'function') {
      throw new Error('同源验证 SDK 未正确加载（缺少 __hcMountHumanCheck），请刷新重试。');
    }
    if (!widget) {
      widget = mountFn(
        widgetSlot,
        Object.assign(
          {
            siteId,
            action,
            verifierOrigin,
            loadTimeoutMs: 5000,
            initialState: txPayload.state,
            onSuccess(result) {
              redeemToken(result.verificationToken);
            },
            onExpired() {
              setStatus('');
              setResult('');
              setError('验证已过期，请点击“重新验证”。');
              startBtn.textContent = '重新验证';
            },
            onError(err) {
              setStatus('');
              if (err.code === 'LOAD_TIMEOUT') {
                setError('验证组件 iframe 加载超时，请确认浏览器允许加载 ' + verifierOrigin + ' 后重试。');
              } else if (err.code === 'RATE_LIMITED') {
                setError('请求过于频繁，请稍后再试。');
              } else {
                setError('验证出现问题（' + err.code + '），请重试。');
              }
            },
            onRestartRequest() {
              startCheck(true);
            },
          },
          txPayload,
        ),
      );
    } else {
      widget.reset(txPayload);
    }
  }

  function startCheck(restart) {
    setError('');
    setResult('');
    setStatus('正在创建验证事务…');
    startBtn.disabled = true;

    postJson('/api/check/prepare', {
      operationId: restart ? undefined : operationId || undefined,
    })
      .then((res) => {
        if (!res.ok) {
          setStatus('');
          if (res.status === 429) {
            setError(res.data.message || '请求过于频繁，请稍后再试。');
          } else if (res.status === 503) {
            setError('验证尚未配置或验证服务暂不可用，无法发起验证。');
          } else {
            setError(res.data.message || '无法发起验证，请稍后重试（HTTP ' + res.status + '）。');
          }
          startBtn.textContent = '重新验证';
          return;
        }

        operationId = res.data.operationId;
        const txPayload = {
          transactionToken: res.data.transactionToken,
          state: res.data.state,
          expiresAt: res.data.expiresAt,
          allowedMethods: res.data.allowedMethods,
          cdata: res.data.cdata,
        };
        mountSdk(txPayload);
        setStatus('');
        startBtn.textContent = '重新验证';
      })
      .catch((err) => {
        setStatus('');
        setError('初始化或网络异常：' + (err && err.message ? err.message : '无法创建验证事务'));
      })
      .then(() => {
        startBtn.disabled = false;
      });
  }

  if (verificationMode === 'strict' && !providerConfigured) {
    startBtn.disabled = true;
    return;
  }

  if (typeof window.__hcMountHumanCheck !== 'function') {
    setError('验证 SDK 初始化失败，请强刷新页面重试。');
    return;
  }

  if (typeof fetch !== 'function') {
    setError('当前浏览器不支持 fetch，请升级浏览器后重试。');
    return;
  }

  startBtn.addEventListener('click', () => startCheck(true));
})();
`;
