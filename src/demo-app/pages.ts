import { escapeHtml } from '../shared/validation.ts';
import type { MailboxItem } from './store.ts';

export const DEMO_CSS = `
:root {
  color-scheme: light;
  --bg: #f8fafc;
  --card: #ffffff;
  --text: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
  --primary: #0b57d0;
  --primary-text: #ffffff;
  --ok-bg: #ecfdf5;
  --ok-border: #15803d;
  --err-bg: #fef2f2;
  --err-border: #b91c1c;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  padding: 20px 16px;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.5;
}

.wrap {
  max-width: 560px;
  margin: 0 auto;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px;
}

h1 {
  margin: 0 0 8px;
  font-size: 1.4rem;
}

.lead {
  margin: 0 0 18px;
  color: var(--muted);
  font-size: 0.95rem;
}

.field {
  margin-bottom: 14px;
}

label {
  display: block;
  font-weight: 600;
  margin-bottom: 6px;
}

input[type="text"],
input[type="email"] {
  width: 100%;
  min-height: 44px;
  padding: 8px 12px;
  border: 2px solid var(--border);
  border-radius: 8px;
  font: inherit;
  color: var(--text);
  background: #ffffff;
}

input:focus-visible,
button:focus-visible,
a:focus-visible {
  outline: 3px solid #1d4ed8;
  outline-offset: 2px;
}

.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 14px;
}

button, .btn-link {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  padding: 8px 16px;
  border-radius: 8px;
  border: 2px solid var(--primary);
  background: var(--primary);
  color: var(--primary-text);
  font: inherit;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
}

button.secondary, .btn-link.secondary {
  background: #f1f5f9;
  color: var(--text);
  border-color: var(--muted);
}

button:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.notice {
  margin-top: 14px;
  padding: 12px;
  border-radius: 8px;
  border: 2px solid var(--border);
  background: #f8fafc;
}

.notice.ok {
  border-color: var(--ok-border);
  background: var(--ok-bg);
}

.notice.err {
  border-color: var(--err-border);
  background: var(--err-bg);
}

.widget-slot {
  margin-top: 14px;
}

.meta-links {
  margin-top: 18px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 0.9rem;
}

.mail-item {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px;
  margin-top: 12px;
  overflow-wrap: anywhere;
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
`;

export function buildRegistrationPage(params: {
  csrfToken: string;
  siteId: string;
  action: string;
  verifierOrigin: string;
  enableDevMailbox: boolean;
}): string {
  const mailboxLink = params.enableDevMailbox ? '<a href="/dev/mailbox">查看开发邮件收件箱</a>' : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>受保护邮箱注册示例</title>
  <link rel="stylesheet" href="/assets/demo.css" />
</head>
<body
  data-csrf="${escapeHtml(params.csrfToken)}"
  data-site-id="${escapeHtml(params.siteId)}"
  data-action="${escapeHtml(params.action)}"
  data-verifier-origin="${escapeHtml(params.verifierOrigin)}"
>
  <main class="wrap">
    <h1>邮箱注册示例</h1>
    <p class="lead">输入信息后启动独立来源人机验证组件，通过后由后端原子核销凭证并幂等写入注册记录。</p>

    <form id="signup-form" novalidate>
      <div class="field">
        <label for="display-name">昵称</label>
        <input id="display-name" name="displayName" type="text" maxlength="80" autocomplete="name" required />
      </div>
      <div class="field">
        <label for="email">邮箱地址</label>
        <input id="email" name="email" type="email" maxlength="254" autocomplete="email" required />
      </div>

      <div class="actions">
        <button id="prepare-btn" type="button">开始安全验证</button>
        <button id="submit-btn" type="submit" disabled>提交注册</button>
      </div>
    </form>

    <section id="widget-slot" class="widget-slot" aria-label="人机验证区域"></section>

    <div id="status-box" class="notice" role="status" aria-live="polite" hidden></div>
    <div id="error-box" class="notice err" role="alert" aria-live="assertive" hidden></div>

    <nav class="meta-links" aria-label="辅助链接">
      <a id="recover-link" href="/recover">同站恢复页面</a>
      ${mailboxLink}
    </nav>
  </main>

  <script type="module" src="/assets/signup.js"></script>
</body>
</html>`;
}

export const SIGNUP_JS = `import { mountHumanCheck } from '${'__VERIFIER_ORIGIN__'}/sdk/human-check.js';

const body = document.body;
const csrfToken = body.dataset.csrf || '';
const siteId = body.dataset.siteId || '';
const action = body.dataset.action || '';
const verifierOrigin = body.dataset.verifierOrigin || '';

const form = document.getElementById('signup-form');
const nameInput = document.getElementById('display-name');
const emailInput = document.getElementById('email');
const prepareBtn = document.getElementById('prepare-btn');
const submitBtn = document.getElementById('submit-btn');
const widgetSlot = document.getElementById('widget-slot');
const statusBox = document.getElementById('status-box');
const errorBox = document.getElementById('error-box');
const recoverLink = document.getElementById('recover-link');

let widget = null;
let operationId = sessionStorage.getItem('hc_demo_op_id') || '';
let verifiedEmail = '';
let currentTxToken = '';
let verificationToken = '';

const savedEmail = sessionStorage.getItem('hc_demo_email');
const savedName = sessionStorage.getItem('hc_demo_name');
if (savedEmail) emailInput.value = savedEmail;
if (savedName) nameInput.value = savedName;

function updateRecoverLink() {
  recoverLink.href = operationId
    ? '/recover?operationId=' + encodeURIComponent(operationId)
    : '/recover';
}
updateRecoverLink();

function saveDraft() {
  sessionStorage.setItem('hc_demo_email', emailInput.value);
  sessionStorage.setItem('hc_demo_name', nameInput.value);
  if (operationId) sessionStorage.setItem('hc_demo_op_id', operationId);
  updateRecoverLink();
}

function setStatus(text, tone) {
  statusBox.hidden = !text;
  statusBox.textContent = text || '';
  statusBox.className = tone === 'ok' ? 'notice ok' : 'notice';
}

function setError(text) {
  errorBox.hidden = !text;
  errorBox.textContent = text || '';
}

async function postJson(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

function clearVerificationState() {
  verificationToken = '';
  submitBtn.disabled = true;
}

emailInput.addEventListener('input', () => {
  saveDraft();
  if (verifiedEmail && emailInput.value.trim().toLowerCase() !== verifiedEmail) {
    clearVerificationState();
    operationId = '';
    sessionStorage.removeItem('hc_demo_op_id');
    updateRecoverLink();
    setStatus('邮箱已变更，请重新启动验证。');
  }
});

nameInput.addEventListener('input', saveDraft);

async function sendEmailStepUp() {
  if (!operationId || !currentTxToken) return;
  setError('');
  setStatus('正在向开发邮件收件箱发送确认邮件…');
  const res = await postJson('/api/email-challenge/start', {
    operationId,
    transactionToken: currentTxToken,
  });
  if (!res.ok) {
    setError(res.data.message || '发送验证邮件失败，请稍后重试。');
    return;
  }
  setStatus('验证邮件已发送，请打开“开发邮件收件箱”点击确认链接，本页会自动继续。');
  if (widget) {
    widget.updateState({
      state: 'pending_email',
      expiresAt: res.data.expiresAt,
      allowedMethods: ['email'],
    });
  }
}

async function startVerification(restart) {
  setError('');
  clearVerificationState();
  saveDraft();
  const displayName = nameInput.value.trim();
  const email = emailInput.value.trim();
  if (!displayName || !email) {
    setError('请先填写昵称和邮箱地址。');
    return;
  }

  prepareBtn.disabled = true;
  setStatus('正在创建验证事务…');
  try {
    const res = await postJson('/api/registration/prepare', {
      email,
      displayName,
      operationId: operationId || undefined,
      restart: Boolean(restart),
    });
    if (!res.ok) {
      setError(res.data.message || '无法发起验证，请稍后重试。');
      setStatus('');
      return;
    }
    if (res.data.status === 'completed') {
      setStatus(res.data.message, 'ok');
      return;
    }

    operationId = res.data.operationId;
    verifiedEmail = email.toLowerCase();
    currentTxToken = res.data.transactionToken;
    saveDraft();

    const fallbackUrl = '/recover?operationId=' + encodeURIComponent(operationId);
    const txPayload = {
      transactionToken: res.data.transactionToken,
      state: res.data.state,
      expiresAt: res.data.expiresAt,
      allowedMethods: res.data.allowedMethods,
    };

    if (!widget) {
      widget = mountHumanCheck(widgetSlot, {
        siteId,
        action,
        verifierOrigin,
        fallbackUrl,
        loadTimeoutMs: 5000,
        ...txPayload,
        initialState: txPayload.state,
        onSuccess(result) {
          verificationToken = result.verificationToken;
          submitBtn.disabled = false;
          setStatus('验证已通过，请点击“提交注册”。', 'ok');
          submitBtn.focus();
        },
        onExpired() {
          clearVerificationState();
          setError('验证已过期，已保留表单内容，请点击“重新开始验证”。');
        },
        onError(err) {
          if (err.code === 'LOAD_TIMEOUT') {
            setError('验证组件加载超时，可通过下方同站恢复页面继续操作。');
          } else {
            setError('验证出现问题（' + err.code + '），请重试或使用同站恢复页面。');
          }
        },
        onRequestEmail() {
          sendEmailStepUp();
        },
        onRestartRequest() {
          startVerification(true);
        },
      });
    } else {
      widget.reset(txPayload);
    }
    setStatus('请在下方组件中完成安全验证。');
  } finally {
    prepareBtn.disabled = false;
  }
}

prepareBtn.addEventListener('click', () => startVerification(false));

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  setError('');
  if (!operationId || !verificationToken) {
    setError('请先完成人机验证再提交注册。');
    return;
  }
  submitBtn.disabled = true;
  setStatus('正在提交并由服务端核销凭证…');
  const res = await postJson('/api/registration/submit', {
    operationId,
    email: emailInput.value.trim(),
    displayName: nameInput.value.trim(),
    verificationToken,
  });
  if (!res.ok) {
    if (res.status === 410) {
      clearVerificationState();
      setError('凭证已过期，已保留表单内容，请重新开始验证。');
    } else if (res.status === 503 || res.status === 429) {
      submitBtn.disabled = false;
      setError(res.data.message || '服务暂时不可用，可使用同一操作重试提交。');
    } else {
      setError(res.data.message || '提交失败，请重新验证后重试。');
    }
    setStatus('');
    return;
  }
  setStatus(res.data.message, 'ok');
  sessionStorage.removeItem('hc_demo_op_id');
  verificationToken = '';
});
`;

export function buildRecoverPage(params: {
  csrfToken: string;
  operationId: string;
  statusMessage?: string;
  errorMessage?: string;
  email?: string;
  displayName?: string;
  opStatus?: string;
}): string {
  const statusBlock = params.statusMessage
    ? `<div class="notice ok" role="status">${escapeHtml(params.statusMessage)}</div>`
    : '';
  const errorBlock = params.errorMessage
    ? `<div class="notice err" role="alert">${escapeHtml(params.errorMessage)}</div>`
    : '';

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>同站注册恢复页面</title>
  <link rel="stylesheet" href="/assets/demo.css" />
</head>
<body>
  <main class="wrap">
    <h1>同站恢复页面</h1>
    <p class="lead">当跨域组件加载失败、超时或响应丢失时，可在此使用同一操作标识查询状态并继续受后端核验的注册流程。</p>

    ${statusBlock}
    ${errorBlock}

    <form method="get" action="/recover">
      <div class="field">
        <label for="op-id">操作标识（operationId）</label>
        <input id="op-id" name="operationId" type="text" value="${escapeHtml(params.operationId)}" required />
      </div>
      <div class="actions">
        <button type="submit" class="secondary">查询操作状态</button>
      </div>
    </form>

    ${
      params.opStatus
        ? `<section class="notice" aria-label="操作详情">
            <p><strong>当前状态：</strong>${escapeHtml(params.opStatus)}</p>
            <p><strong>邮箱：</strong>${escapeHtml(params.email ?? '')}</p>
            <p><strong>昵称：</strong>${escapeHtml(params.displayName ?? '')}</p>
          </section>`
        : ''
    }

    <nav class="meta-links">
      <a href="/">返回注册页面</a>
    </nav>
  </main>
</body>
</html>`;
}

export function buildEmailConfirmPage(params: {
  token: string;
  valid: boolean;
  emailMasked?: string;
  reason?: string;
  completed?: boolean;
  message?: string;
}): string {
  let content = '';
  if (params.completed) {
    content = `<div class="notice ok" role="status">${escapeHtml(params.message ?? '邮箱确认已完成。')}</div>
      <p><a class="btn-link" href="/">返回注册页面</a></p>`;
  } else if (!params.valid) {
    content = `<div class="notice err" role="alert">${escapeHtml(params.reason ?? '链接无效或已过期。')}</div>
      <p><a class="btn-link secondary" href="/">返回注册页面重试</a></p>`;
  } else {
    content = `<p>您即将确认邮箱 <strong>${escapeHtml(params.emailMasked ?? '')}</strong> 的本次验证请求。访问本页面本身不会消耗链接，请主动点击下方按钮完成确认。</p>
      <form method="post" action="/confirm-email">
        <input type="hidden" name="token" value="${escapeHtml(params.token)}" />
        <div class="actions">
          <button type="submit">确认是我本人操作</button>
        </div>
      </form>`;
  }

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>邮箱验证确认</title>
  <link rel="stylesheet" href="/assets/demo.css" />
</head>
<body>
  <main class="wrap">
    <h1>邮箱验证确认</h1>
    ${content}
  </main>
</body>
</html>`;
}

export function buildMailboxPage(items: MailboxItem[]): string {
  const rows =
    items.length === 0
      ? '<p class="lead">暂无邮件。</p>'
      : items
          .map(
            (m) => `<article class="mail-item">
              <p><strong>收件人：</strong>${escapeHtml(m.recipient_email)}</p>
              <p><strong>主题：</strong>${escapeHtml(m.subject)}</p>
              <p>${escapeHtml(m.text_body)}</p>
              <p><a class="btn-link" href="${escapeHtml(m.confirm_url)}">打开确认页面</a></p>
            </article>`,
          )
          .join('\n');

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>开发邮件收件箱（仅本地演示）</title>
  <link rel="stylesheet" href="/assets/demo.css" />
</head>
<body>
  <main class="wrap">
    <h1>开发邮件收件箱</h1>
    <p class="lead">仅限本地开发环境调试使用，生产环境禁止开启。</p>
    ${rows}
    <nav class="meta-links">
      <a href="/">返回注册页面</a>
    </nav>
  </main>
</body>
</html>`;
}
