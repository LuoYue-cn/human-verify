/* Standalone browser SDK for Human Check cross-origin iframe widget.
 * Compatible with native ES module import and global script usage.
 */

function getGlobalScope() {
  return typeof globalThis !== 'undefined' ? globalThis : window;
}

function randomInstanceId() {
  var g = getGlobalScope();
  if (g.crypto && typeof g.crypto.randomUUID === 'function') {
    return 'hc_' + g.crypto.randomUUID().replace(/-/g, '');
  }
  var bytes = new Uint8Array(16);
  g.crypto.getRandomValues(bytes);
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return 'hc_' + out;
}

function clampHeight(raw) {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return 120;
  return Math.max(64, Math.min(640, Math.ceil(raw)));
}

function isExactOrigin(raw) {
  try {
    const u = new URL(raw);
    return (u.protocol === 'http:' || u.protocol === 'https:') && u.origin === raw;
  } catch {
    return false;
  }
}

export function mountHumanCheck(container, options) {
  if (!container) {
    throw new Error('mountHumanCheck requires a container element.');
  }
  if (!options || !isExactOrigin(options.verifierOrigin)) {
    throw new Error('mountHumanCheck requires an exact verifierOrigin.');
  }
  if (!options.siteId || !options.action) {
    throw new Error('mountHumanCheck requires siteId and action.');
  }

  const g = getGlobalScope();
  const win = options.window || g.window;
  const doc = options.document || g.document;
  const verifierOrigin = options.verifierOrigin;
  const parentOrigin = options.parentOrigin || win.location.origin;
  const loadTimeoutMs = typeof options.loadTimeoutMs === 'number' ? options.loadTimeoutMs : 5000;
  const instanceId = randomInstanceId();

  let destroyed = false;
  let ready = false;
  let currentState = options.initialState || 'loading';
  let txInfo = options.transactionToken
    ? {
        transactionToken: options.transactionToken,
        state: options.initialState || 'ready',
        expiresAt: options.expiresAt || '',
        allowedMethods: Array.isArray(options.allowedMethods) ? options.allowedMethods : [],
        cdata: typeof options.cdata === 'string' ? options.cdata : '',
      }
    : null;
  let loadTimer = null;

  const iframe = doc.createElement('iframe');
  const params = new URLSearchParams({
    siteId: options.siteId,
    origin: parentOrigin,
    instanceId,
  });
  iframe.src = `${verifierOrigin}/widget?${params.toString()}`;
  iframe.title = options.title || '安全人机验证组件';
  iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
  iframe.setAttribute('referrerpolicy', 'no-referrer');
  iframe.setAttribute('allow', '');
  iframe.style.width = '100%';
  iframe.style.height = '96px';
  iframe.style.border = '0';
  iframe.style.display = 'block';

  const fallbackEl = doc.createElement('div');
  fallbackEl.className = 'hc-sdk-fallback';
  fallbackEl.hidden = true;
  fallbackEl.setAttribute('role', 'alert');

  function clearLoadTimer() {
    if (loadTimer !== null) {
      win.clearTimeout(loadTimer);
      loadTimer = null;
    }
  }

  function renderFallback() {
    while (fallbackEl.firstChild) {
      fallbackEl.removeChild(fallbackEl.firstChild);
    }
    const text = doc.createElement('p');
    text.textContent = '验证组件加载超时，已保留您填写的表单内容。';
    fallbackEl.appendChild(text);

    if (options.fallbackUrl) {
      const link = doc.createElement('a');
      link.href = options.fallbackUrl;
      link.textContent = '前往同站恢复页面继续验证';
      fallbackEl.appendChild(link);
    }
    const retryBtn = doc.createElement('button');
    retryBtn.type = 'button';
    retryBtn.textContent = '重试加载组件';
    retryBtn.addEventListener('click', () => {
      if (destroyed) return;
      fallbackEl.hidden = true;
      iframe.hidden = false;
      iframe.style.display = 'block';
      startLoadTimer();
      iframe.src = `${verifierOrigin}/widget?${params.toString()}`;
    });
    fallbackEl.appendChild(retryBtn);
    fallbackEl.hidden = false;
    iframe.hidden = true;
    // Inline display:block overrides browser [hidden] { display:none }, so hide explicitly too.
    iframe.style.display = 'none';
  }

  function startLoadTimer() {
    clearLoadTimer();
    loadTimer = win.setTimeout(() => {
      if (destroyed || ready) return;
      currentState = 'load_timeout';
      renderFallback();
      if (typeof options.onError === 'function') {
        options.onError({ code: 'LOAD_TIMEOUT', fallbackUrl: options.fallbackUrl });
      }
    }, loadTimeoutMs);
  }

  function sendToIframe(payload) {
    if (!iframe.contentWindow) return;
    iframe.contentWindow.postMessage(Object.assign({}, payload, { instanceId: instanceId }), verifierOrigin);
  }

  function onMessage(event) {
    if (destroyed) return;
    if (event.origin !== verifierOrigin) return;
    if (!iframe.contentWindow || event.source !== iframe.contentWindow) return;
    const msg = event.data;
    if (!msg || typeof msg !== 'object' || msg.instanceId !== instanceId || typeof msg.type !== 'string') {
      return;
    }

    if (msg.type === 'hc:ready') {
      ready = true;
      clearLoadTimer();
      fallbackEl.hidden = true;
      iframe.hidden = false;
      iframe.style.display = 'block';
      if (txInfo) {
        sendToIframe({
          type: 'hc:init',
          action: options.action,
          transactionToken: txInfo.transactionToken,
          state: txInfo.state,
          expiresAt: txInfo.expiresAt,
          allowedMethods: txInfo.allowedMethods,
          cdata: txInfo.cdata || undefined,
        });
      }
      return;
    }

    if (msg.type === 'hc:resize') {
      iframe.style.height = `${clampHeight(msg.height)}px`;
      return;
    }

    if (msg.type === 'hc:state') {
      currentState = typeof msg.state === 'string' ? msg.state : currentState;
      if (typeof options.onStateChange === 'function') {
        options.onStateChange({
          state: currentState,
          expiresAt: msg.expiresAt,
          allowedMethods: msg.allowedMethods,
        });
      }
      return;
    }

    if (msg.type === 'hc:issued') {
      currentState = 'issued';
      if (typeof options.onSuccess === 'function') {
        options.onSuccess({
          verificationToken: msg.verificationToken,
          expiresAt: msg.expiresAt,
        });
      }
      return;
    }

    if (msg.type === 'hc:expired') {
      currentState = 'expired';
      if (typeof options.onExpired === 'function') {
        options.onExpired({ reason: msg.reason || 'expired' });
      }
      return;
    }

    if (msg.type === 'hc:error') {
      if (typeof options.onError === 'function') {
        options.onError({ code: msg.code || 'TEMPORARILY_UNAVAILABLE', context: msg.context });
      }
      return;
    }

    if (msg.type === 'hc:request-email') {
      if (typeof options.onRequestEmail === 'function') {
        options.onRequestEmail();
      }
      return;
    }

    if (msg.type === 'hc:restart-request') {
      if (typeof options.onRestartRequest === 'function') {
        options.onRestartRequest();
      }
    }
  }

  win.addEventListener('message', onMessage);
  container.appendChild(iframe);
  container.appendChild(fallbackEl);
  startLoadTimer();

  return {
    getInstanceId() {
      return instanceId;
    },
    getState() {
      return currentState;
    },
    updateTransaction(nextTx) {
      if (destroyed) return;
      txInfo = {
        transactionToken: nextTx.transactionToken,
        state: nextTx.state,
        expiresAt: nextTx.expiresAt,
        allowedMethods: Array.isArray(nextTx.allowedMethods) ? nextTx.allowedMethods : [],
        cdata: typeof nextTx.cdata === 'string' ? nextTx.cdata : '',
      };
      currentState = nextTx.state;
      if (ready) {
        sendToIframe({
          type: 'hc:init',
          action: options.action,
          transactionToken: txInfo.transactionToken,
          state: txInfo.state,
          expiresAt: txInfo.expiresAt,
          allowedMethods: txInfo.allowedMethods,
          cdata: txInfo.cdata || undefined,
        });
      }
    },
    updateState(next) {
      if (destroyed || !ready) return;
      currentState = next.state;
      sendToIframe({
        type: 'hc:update',
        state: next.state,
        expiresAt: next.expiresAt,
        allowedMethods: next.allowedMethods,
      });
    },
    focus() {
      if (destroyed || !ready) return;
      sendToIframe({ type: 'hc:focus' });
    },
    reset(nextTx) {
      if (destroyed) return;
      if (nextTx) {
        this.updateTransaction(nextTx);
        if (!ready) {
          fallbackEl.hidden = true;
          iframe.hidden = false;
          iframe.style.display = 'block';
          startLoadTimer();
          iframe.src = `${verifierOrigin}/widget?${params.toString()}`;
        }
        return;
      }
      ready = false;
      currentState = 'loading';
      txInfo = null;
      fallbackEl.hidden = true;
      iframe.hidden = false;
      iframe.style.display = 'block';
      startLoadTimer();
      iframe.src = `${verifierOrigin}/widget?${params.toString()}`;
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      clearLoadTimer();
      win.removeEventListener('message', onMessage);
      if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
      if (fallbackEl.parentNode) fallbackEl.parentNode.removeChild(fallbackEl);
    },
  };
}
