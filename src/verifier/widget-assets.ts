import { escapeHtml } from '../shared/validation.ts';

export function buildWidgetHtml(params: {
  siteId: string;
  embedOrigin: string;
  instanceId: string;
  turnstileEnabled: boolean;
  turnstileSiteKey?: string;
  strictUnconfigured?: boolean;
}): string {
  const safeSiteId = escapeHtml(params.siteId);
  const safeOrigin = escapeHtml(params.embedOrigin);
  const safeInstance = escapeHtml(params.instanceId);
  const safeTurnstileKey = params.turnstileEnabled && params.turnstileSiteKey
    ? escapeHtml(params.turnstileSiteKey)
    : '';
  const strictUnconfigured = params.strictUnconfigured ? 'true' : 'false';
  const initialStatus = params.strictUnconfigured ? '验证尚未配置' : '正在连接验证服务…';
  const turnstileScript =
    params.turnstileEnabled && params.turnstileSiteKey
      ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" defer></script>'
      : '';

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>安全验证组件</title>
  <link rel="stylesheet" href="/widget/widget.css" />
</head>
<body
  data-site-id="${safeSiteId}"
  data-parent-origin="${safeOrigin}"
  data-instance-id="${safeInstance}"
  data-turnstile-site-key="${safeTurnstileKey}"
  data-strict-unconfigured="${strictUnconfigured}"
>
  <main class="hc-card" data-tone="neutral" aria-labelledby="hc-heading">
    <div class="hc-top">
      <div class="hc-heading-group">
        <span id="hc-badge" class="hc-badge" aria-hidden="true"></span>
        <div class="hc-title-wrap">
          <h1 id="hc-heading" class="hc-title">安全验证</h1>
          <span id="hc-pill" class="hc-pill">连接中</span>
        </div>
      </div>
      <div class="hc-brand" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="14" height="14" fill="none">
          <path d="M10 2.2 16 4.8v4.5c0 3.9-2.6 7-6 8.5-3.4-1.5-6-4.6-6-8.5V4.8l6-2.6Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" />
          <path d="m7.2 10.2 1.9 1.9 3.7-4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" />
        </svg>
        <span>Human Check</span>
      </div>
    </div>

    <div id="hc-status" class="hc-status" role="status" aria-live="polite">
      ${initialStatus}
    </div>
    <div id="hc-alert" class="hc-alert" role="alert" aria-live="assertive" hidden></div>

    <p id="hc-timer" class="hc-timer" hidden></p>

    <div id="hc-actions" class="hc-actions"></div>
    <div id="hc-provider-slot" class="hc-provider-slot" hidden></div>
  </main>

  ${turnstileScript}
  <script src="/widget/widget.js" defer></script>
</body>
</html>`;
}

export const WIDGET_CSS = `
:root {
  color-scheme: light;
  --hc-bg: #ffffff;
  --hc-border: #dbe2ec;
  --hc-text: #0f172a;
  --hc-muted: #526074;
  --hc-primary: #0b57d0;
  --hc-primary-hover: #0842a0;
  --hc-primary-text: #ffffff;
  --hc-secondary-bg: #f8fafc;
  --hc-secondary-border: #cbd5e1;
  --hc-ok-bg: #f0fdf4;
  --hc-ok-border: #86efac;
  --hc-ok-accent: #15803d;
  --hc-ok-text: #14532d;
  --hc-warn-bg: #fffdf5;
  --hc-warn-border: #fcd34d;
  --hc-warn-accent: #b45309;
  --hc-warn-text: #78350f;
  --hc-err-bg: #fef7f7;
  --hc-err-border: #fca5a5;
  --hc-err-accent: #b91c1c;
  --hc-err-text: #7f1d1d;
}

* {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 2px;
  background: transparent;
  color: var(--hc-text);
  font-family: system-ui, -apple-system, "PingFang SC", "HarmonyOS Sans SC", "MiSans", "Noto Sans SC", "Microsoft YaHei", sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.hc-card {
  position: relative;
  border: 1px solid var(--hc-border);
  border-radius: 12px;
  background: var(--hc-bg);
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  box-shadow: 0 2px 10px -4px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
  transition: background-color 180ms ease, border-color 180ms ease, box-shadow 180ms ease;
}

.hc-card[data-tone="ok"] {
  border-color: var(--hc-ok-border);
  background: var(--hc-ok-bg);
  color: var(--hc-ok-text);
}

.hc-card[data-tone="warn"] {
  border-color: var(--hc-warn-border);
  background: var(--hc-warn-bg);
}

.hc-card[data-tone="error"] {
  border-color: var(--hc-err-border);
  background: var(--hc-err-bg);
}

.hc-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.hc-heading-group {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.hc-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: 999px;
  background: #eff6ff;
  border: 1px solid #bfdbfe;
  color: var(--hc-primary);
  font-weight: 700;
  font-size: 14px;
  flex-shrink: 0;
}

.hc-card[data-tone="ok"] .hc-badge {
  background: #dcfce7;
  border-color: #86efac;
  color: var(--hc-ok-accent);
}

.hc-card[data-tone="warn"] .hc-badge {
  background: #fef3c7;
  border-color: #fcd34d;
  color: var(--hc-warn-accent);
}

.hc-card[data-tone="error"] .hc-badge {
  background: #fee2e2;
  border-color: #fca5a5;
  color: var(--hc-err-accent);
}

.hc-spinner {
  width: 14px;
  height: 14px;
  border-radius: 999px;
  border: 2px solid rgba(11, 87, 208, 0.22);
  border-top-color: var(--hc-primary);
  animation: hc-spin 700ms linear infinite;
}

@keyframes hc-spin {
  to { transform: rotate(360deg); }
}

.hc-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.hc-title {
  margin: 0;
  font-size: 0.95rem;
  font-weight: 650;
  letter-spacing: -0.01em;
  color: var(--hc-text);
}

.hc-card[data-tone="ok"] .hc-title {
  color: var(--hc-ok-text);
}

.hc-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  line-height: 1.6;
  background: #f1f5f9;
  color: var(--hc-muted);
}

.hc-card[data-tone="ok"] .hc-pill {
  background: #dcfce7;
  color: var(--hc-ok-text);
}

.hc-card[data-tone="warn"] .hc-pill {
  background: #fef3c7;
  color: var(--hc-warn-text);
}

.hc-card[data-tone="error"] .hc-pill {
  background: #fee2e2;
  color: var(--hc-err-text);
}

.hc-brand {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 11px;
  font-weight: 600;
  color: var(--hc-muted);
  letter-spacing: 0.01em;
  white-space: nowrap;
}

.hc-status {
  margin: 0;
  font-size: 0.9rem;
  color: var(--hc-muted);
  overflow-wrap: anywhere;
}

.hc-card[data-tone="ok"] .hc-status {
  color: var(--hc-ok-text);
}

.hc-alert {
  margin: 0;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid #fecaca;
  background: #fef2f2;
  color: var(--hc-err-text);
  font-size: 0.875rem;
  font-weight: 500;
  overflow-wrap: anywhere;
}

.hc-timer {
  margin: 0;
  font-size: 0.8125rem;
  font-variant-numeric: tabular-nums;
  color: var(--hc-muted);
}

.hc-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding-top: 2px;
}

.hc-actions:empty {
  display: none;
}

.hc-btn {
  appearance: none;
  min-height: 44px;
  min-width: 44px;
  padding: 9px 16px;
  border-radius: 10px;
  border: 1px solid var(--hc-primary);
  background: var(--hc-primary);
  color: var(--hc-primary-text);
  font: inherit;
  font-weight: 600;
  font-size: 0.9rem;
  cursor: pointer;
  box-shadow: 0 1px 2px rgba(11, 87, 208, 0.25);
  transition: background-color 140ms ease, border-color 140ms ease, transform 100ms ease, box-shadow 140ms ease;
}

.hc-btn:hover:not(:disabled) {
  background: var(--hc-primary-hover);
  border-color: var(--hc-primary-hover);
  box-shadow: 0 3px 8px -2px rgba(11, 87, 208, 0.36);
}

.hc-btn:active:not(:disabled) {
  transform: translateY(1px);
}

.hc-btn-secondary {
  background: var(--hc-secondary-bg);
  color: var(--hc-text);
  border-color: var(--hc-secondary-border);
  box-shadow: none;
}

.hc-btn-secondary:hover:not(:disabled) {
  background: #e2e8f0;
  border-color: #94a3b8;
  box-shadow: none;
}

.hc-btn:focus-visible {
  outline: 3px solid #2563eb;
  outline-offset: 2px;
}

.hc-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
  box-shadow: none;
}

.hc-provider-slot {
  max-width: 100%;
  overflow-x: auto;
  padding-top: 2px;
}

@media (max-width: 360px) {
  .hc-card {
    padding: 12px;
  }
  .hc-brand {
    display: none;
  }
  .hc-btn {
    flex: 1 1 auto;
  }
}

@media (prefers-reduced-motion: reduce) {
  * {
    animation: none !important;
    transition: none !important;
  }
}

@media (forced-colors: active) {
  .hc-card, .hc-btn, .hc-pill, .hc-alert {
    forced-color-adjust: auto;
  }
}
`;

export const WIDGET_JS = `(() => {
  'use strict';

  const body = document.body;
  const parentOrigin = body.dataset.parentOrigin || '';
  const instanceId = body.dataset.instanceId || '';
  const turnstileSiteKey = body.dataset.turnstileSiteKey || '';
  const strictUnconfigured = body.dataset.strictUnconfigured === 'true';

  const cardEl = document.querySelector('.hc-card');
  const badgeEl = document.getElementById('hc-badge');
  const pillEl = document.getElementById('hc-pill');
  const statusEl = document.getElementById('hc-status');
  const alertEl = document.getElementById('hc-alert');
  const timerEl = document.getElementById('hc-timer');
  const actionsEl = document.getElementById('hc-actions');
  const providerSlotEl = document.getElementById('hc-provider-slot');

  let txToken = null;
  let state = strictUnconfigured ? 'unconfigured' : 'idle';
  let expiresAtMs = 0;
  let allowedMethods = [];
  let actionName = '';
  let challengeCdata = '';
  let pollTimer = null;
  let countdownTimer = null;
  let turnstileRetryTimer = null;
  let turnstileWaitCount = 0;
  let busy = false;
  let lastAnnouncedStatus = '';
  let turnstileWidgetId = null;

  function post(type, extra) {
    if (!parentOrigin || !window.parent) return;
    window.parent.postMessage(Object.assign({ type: type, instanceId: instanceId }, extra || {}), parentOrigin);
  }

  function reportHeight() {
    const rectH = cardEl ? cardEl.getBoundingClientRect().height : 100;
    const h = Math.ceil(Math.max(rectH + 4, document.documentElement.scrollHeight || 0, 84));
    post('hc:resize', { height: h });
  }

  function setBadgeIcon(kind) {
    while (badgeEl.firstChild) badgeEl.removeChild(badgeEl.firstChild);
    if (kind === 'spinner') {
      const spin = document.createElement('span');
      spin.className = 'hc-spinner';
      badgeEl.appendChild(spin);
      return;
    }
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('viewBox', '0 0 20 20');
    svg.setAttribute('width', '16');
    svg.setAttribute('height', '16');
    svg.setAttribute('fill', 'none');

    const path = document.createElementNS(svgNS, 'path');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '2.1');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');

    if (kind === 'check') {
      path.setAttribute('d', 'M5 10.5l3.2 3.2L15 7');
    } else if (kind === 'warn') {
      path.setAttribute('d', 'M10 6v4.8M10 14h.01');
    } else if (kind === 'error') {
      path.setAttribute('d', 'M6.5 6.5l7 7M13.5 6.5l-7 7');
    } else if (kind === 'mail') {
      path.setAttribute('d', 'M3.5 6.5h13v8h-13v-8Zm0 0 6.5 4.5 6.5-4.5');
      path.setAttribute('stroke-width', '1.7');
    } else {
      path.setAttribute('d', 'M10 2.5 16 5v4.4c0 3.7-2.5 6.6-6 8.1-3.5-1.5-6-4.4-6-8.1V5l6-2.5Z');
      path.setAttribute('stroke-width', '1.7');
    }
    svg.appendChild(path);
    badgeEl.appendChild(svg);
  }

  function setTone(tone, iconKind, pillText) {
    cardEl.dataset.tone = tone;
    setBadgeIcon(iconKind);
    if (pillEl) pillEl.textContent = pillText;
  }

  function announceStatus(text) {
    if (text === lastAnnouncedStatus) return;
    lastAnnouncedStatus = text;
    statusEl.textContent = text;
  }

  function showAlert(text) {
    if (!text) {
      alertEl.hidden = true;
      alertEl.textContent = '';
      return;
    }
    alertEl.hidden = false;
    alertEl.textContent = text;
  }

  function clearTimers() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (countdownTimer !== null) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    if (turnstileRetryTimer !== null) {
      clearTimeout(turnstileRetryTimer);
      turnstileRetryTimer = null;
    }
  }

  function clearActions() {
    while (actionsEl.firstChild) {
      actionsEl.removeChild(actionsEl.firstChild);
    }
  }

  function addButton(label, handler, secondary) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = secondary ? 'hc-btn hc-btn-secondary' : 'hc-btn';
    btn.textContent = label;
    btn.disabled = busy;
    btn.addEventListener('click', handler);
    actionsEl.appendChild(btn);
    return btn;
  }

  function updateCountdown() {
    if (!expiresAtMs || state === 'issued' || state === 'expired') {
      timerEl.hidden = true;
      return;
    }
    const remainingSec = Math.max(0, Math.ceil((expiresAtMs - Date.now()) / 1000));
    if (remainingSec === 0) {
      clearTimers();
      state = 'expired';
      showAlert('本次验证已过期，已保留页面内容，请重新开始验证。');
      render();
      post('hc:expired', { reason: 'ttl' });
      return;
    }
    if (remainingSec <= 60) {
      timerEl.hidden = false;
      timerEl.textContent = '将在 ' + remainingSec + ' 秒后过期，可随时重新开始。';
    } else if (state === 'pending_email') {
      const mins = Math.ceil(remainingSec / 60);
      timerEl.hidden = false;
      timerEl.textContent = '确认链接剩余约 ' + mins + ' 分钟有效。';
    } else {
      timerEl.hidden = true;
    }
    reportHeight();
  }

  function startCountdown() {
    if (countdownTimer !== null) clearInterval(countdownTimer);
    updateCountdown();
    countdownTimer = setInterval(updateCountdown, 1000);
  }

  function schedulePoll() {
    if (pollTimer !== null) clearTimeout(pollTimer);
    if (state !== 'pending_email') return;
    pollTimer = setTimeout(pollStatus, 2500);
  }

  async function apiPost(path, payload) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function handleApiError(res, context) {
    const code = (res.data && res.data.code) || 'TEMPORARILY_UNAVAILABLE';
    if (code === 'EXPIRED') {
      clearTimers();
      state = 'expired';
      showAlert('验证已过期，表单内容已保留，请重新开始验证。');
      render();
      post('hc:expired', { reason: 'api_expired' });
      return;
    }
    if (code === 'RESTART_REQUIRED') {
      clearTimers();
      state = 'expired';
      showAlert('需要重新发起验证，已保留表单内容。');
      render();
      post('hc:error', { code, context });
      return;
    }
    if (code === 'RATE_LIMITED') {
      showAlert('请求过于频繁，请稍后再试。');
    } else if (code === 'VERIFICATION_REJECTED') {
      showAlert(
        allowedMethods.includes('email')
          ? '验证未通过，请重试或使用邮件确认。'
          : '验证未通过，请稍后重试。',
      );
    } else {
      showAlert('验证服务暂时不可用，请稍后重试或重新发起验证。');
    }
    post('hc:error', { code, context });
    reportHeight();
  }

  async function callComplete(intent, providerToken) {
    if (!txToken || busy) return;
    busy = true;
    showAlert('');
    render();
    try {
      const payload = { transactionToken: txToken, intent };
      if (providerToken) payload.providerToken = providerToken;
      const res = await apiPost('/v1/transactions/complete', payload);
      if (!res.ok) {
        busy = false;
        handleApiError(res, 'complete');
        render();
        return;
      }
      state = res.data.state;
      if (res.data.expiresAt) expiresAtMs = Date.parse(res.data.expiresAt);
      if (Array.isArray(res.data.allowedMethods)) allowedMethods = res.data.allowedMethods;
      busy = false;
      if (state === 'issued' && res.data.verificationToken) {
        clearTimers();
        render();
        post('hc:issued', {
          verificationToken: res.data.verificationToken,
          expiresAt: res.data.expiresAt,
        });
        return;
      }
      startCountdown();
      render();
      post('hc:state', { state, expiresAt: res.data.expiresAt, allowedMethods });
    } catch {
      busy = false;
      showAlert('网络异常，请检查连接后重试。');
      post('hc:error', { code: 'TEMPORARILY_UNAVAILABLE', context: 'network' });
      render();
    }
  }

  async function pollStatus() {
    if (!txToken || state !== 'pending_email') return;
    try {
      const res = await apiPost('/v1/transactions/status', { transactionToken: txToken });
      if (!res.ok) {
        if (res.data && res.data.code === 'RATE_LIMITED') {
          pollTimer = setTimeout(pollStatus, 5000);
          return;
        }
        handleApiError(res, 'status');
        return;
      }
      const nextState = res.data.state;
      expiresAtMs = Date.parse(res.data.expiresAt);
      allowedMethods = Array.isArray(res.data.allowedMethods) ? res.data.allowedMethods : [];
      if (nextState === 'ready') {
        state = 'ready';
        clearTimers();
        await callComplete('claim');
        return;
      }
      if (nextState === 'issued') {
        clearTimers();
        state = 'expired';
        showAlert('该验证事务已签发，请重新发起以获取新凭证。');
        render();
        post('hc:expired', { reason: 'already_issued' });
        return;
      }
      state = nextState;
      schedulePoll();
    } catch {
      pollTimer = setTimeout(pollStatus, 4000);
    }
  }

  function renderTurnstile() {
    if (!allowedMethods.includes('provider') || !turnstileSiteKey) {
      providerSlotEl.hidden = true;
      return;
    }
    providerSlotEl.hidden = false;
    if (turnstileWidgetId !== null) {
      return;
    }
    if (!window.turnstile) {
      if (turnstileWaitCount >= 20) {
        showAlert('托管验证脚本未能加载，请检查网络或浏览器拦截设置后重试。');
        reportHeight();
        return;
      }
      turnstileWaitCount += 1;
      turnstileRetryTimer = setTimeout(() => {
        turnstileRetryTimer = null;
        renderTurnstile();
      }, 250);
      return;
    }
    turnstileWidgetId = window.turnstile.render(providerSlotEl, {
      sitekey: turnstileSiteKey,
      action: actionName || undefined,
      cData: challengeCdata || undefined,
      callback(token) {
        callComplete('provider', token);
      },
      'expired-callback'() {
        showAlert('托管验证结果已过期，请重新完成验证。');
        reportHeight();
      },
      'error-callback'() {
        showAlert(
          allowedMethods.includes('email')
            ? '托管验证暂时不可用，请改用邮件确认。'
            : '托管验证暂时不可用，请稍后重试。',
        );
        reportHeight();
      },
    });
  }

  function render() {
    clearActions();
    providerSlotEl.hidden = true;

    if (state === 'unconfigured') {
      setTone('error', 'warn', '未配置');
      announceStatus('验证尚未配置，请联系管理员配置有效的 Turnstile 密钥。');
    } else if (state === 'ready') {
      setTone('neutral', busy ? 'spinner' : 'shield', busy ? '签发中' : '就绪');
      announceStatus(busy ? '正在生成一次性安全凭证…' : '基础检查已就绪，正在获取安全凭证。');
      addButton('完成验证', () => callComplete('claim'), false);
    } else if (state === 'confirmation_required') {
      setTone('warn', busy ? 'spinner' : 'warn', busy ? '核验中' : '待确认');
      announceStatus('请点击下方按钮确认继续。确认仅表达继续意愿，不能单独证明非 AI，服务端会结合风控重新评估。');
      addButton('确认继续', () => callComplete('continue'), false);
      addButton('重新开始', () => post('hc:restart-request', {}), true);
    } else if (state === 'step_up_required') {
      setTone('warn', 'shield', '需验证');
      const hasEmail = allowedMethods.includes('email');
      const hasProvider = allowedMethods.includes('provider');
      if (hasEmail && hasProvider) {
        announceStatus('当前请求需要完成附加验证。请选择邮件确认或托管验证。');
      } else if (hasProvider) {
        announceStatus('请完成下方托管人机验证以继续。');
      } else if (hasEmail) {
        announceStatus('当前请求需要完成邮件确认。');
      } else {
        announceStatus('当前验证方式暂不可用，请稍后重新开始。');
      }
      if (hasEmail) {
        addButton('发送验证邮件', () => post('hc:request-email', {}), false);
      }
      renderTurnstile();
      addButton('重新开始', () => post('hc:restart-request', {}), true);
    } else if (state === 'pending_email') {
      setTone('neutral', 'mail', '待确认邮件');
      announceStatus('验证邮件已发送，请在邮件中打开确认页并点击确认按钮，本页会自动检测结果。');
      addButton('立即检查状态', () => pollStatus(), false);
      if (allowedMethods.includes('email')) {
        addButton('重新发送邮件', () => post('hc:request-email', {}), true);
      }
      renderTurnstile();
      addButton('重新开始', () => post('hc:restart-request', {}), true);
    } else if (state === 'issued') {
      setTone('ok', 'check', '已通过');
      announceStatus('安全验证已通过，一次性凭证已签发。');
      addButton('重新验证', () => post('hc:restart-request', {}), true);
    } else if (state === 'expired') {
      setTone('error', 'error', '已过期');
      announceStatus('验证需要重新开始，已填写的内容会保留。');
      addButton('重新开始验证', () => post('hc:restart-request', {}), false);
    } else {
      setTone('neutral', 'spinner', '连接中');
      announceStatus('正在连接验证服务…');
    }

    reportHeight();
  }

  window.addEventListener('message', (event) => {
    if (event.origin !== parentOrigin || event.source !== window.parent) return;
    const msg = event.data;
    if (!msg || typeof msg !== 'object' || msg.instanceId !== instanceId) return;

    if (msg.type === 'hc:init') {
      if (typeof msg.transactionToken !== 'string' || typeof msg.state !== 'string') return;
      clearTimers();
      turnstileWidgetId = null;
      turnstileWaitCount = 0;
      while (providerSlotEl.firstChild) providerSlotEl.removeChild(providerSlotEl.firstChild);
      txToken = msg.transactionToken;
      state = msg.state;
      expiresAtMs = msg.expiresAt ? Date.parse(msg.expiresAt) : 0;
      allowedMethods = Array.isArray(msg.allowedMethods) ? msg.allowedMethods : [];
      if (typeof msg.action === 'string') actionName = msg.action;
      if (typeof msg.cdata === 'string') challengeCdata = msg.cdata;
      busy = false;
      showAlert('');
      lastAnnouncedStatus = '';
      startCountdown();
      render();
      if (state === 'ready') {
        callComplete('claim');
      } else if (state === 'pending_email') {
        schedulePoll();
      }
    } else if (msg.type === 'hc:update') {
      if (typeof msg.state !== 'string') return;
      state = msg.state;
      if (msg.expiresAt) expiresAtMs = Date.parse(msg.expiresAt);
      if (Array.isArray(msg.allowedMethods)) allowedMethods = msg.allowedMethods;
      showAlert('');
      startCountdown();
      render();
      if (state === 'pending_email') {
        schedulePoll();
      }
    } else if (msg.type === 'hc:focus') {
      const firstBtn = actionsEl.querySelector('button');
      if (firstBtn) firstBtn.focus();
    }
  });

  if (typeof ResizeObserver === 'function') {
    const ro = new ResizeObserver(() => reportHeight());
    ro.observe(cardEl);
  }

  render();
  post('hc:ready', {});
})();
`;
