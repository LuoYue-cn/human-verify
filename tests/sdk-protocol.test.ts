import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mountHumanCheck } from '../src/sdk/human-check.js';

function createMockDom() {
  class MockElement {
    tagName: string;
    attributes = new Map<string, string>();
    style: Record<string, string> = {};
    children: MockElement[] = [];
    parentNode: MockElement | null = null;
    listeners = new Map<string, Array<(ev: unknown) => void>>();
    textContent = '';
    className = '';
    hidden = false;
    title = '';
    href = '';
    type = '';
    src = '';
    contentWindow = {
      posted: [] as Array<{ payload: unknown; targetOrigin: string }>,
      postMessage(payload: unknown, targetOrigin: string) {
        this.posted.push({ payload, targetOrigin });
      },
    };

    constructor(tagName: string) {
      this.tagName = tagName;
    }

    get firstChild() {
      return this.children[0] ?? null;
    }

    setAttribute(name: string, val: string) {
      this.attributes.set(name, val);
    }

    appendChild(child: MockElement) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }

    removeChild(child: MockElement) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }

    addEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = this.listeners.get(name) ?? [];
      arr.push(fn);
      this.listeners.set(name, arr);
    }
  }

  const winListeners = new Map<string, Array<(ev: unknown) => void>>();
  let timerId = 1;
  const timers = new Map<number, () => void>();

  const mockWindow = {
    location: { origin: 'http://localhost:4100' },
    addEventListener(type: string, fn: (ev: unknown) => void) {
      const arr = winListeners.get(type) ?? [];
      arr.push(fn);
      winListeners.set(type, arr);
    },
    removeEventListener(type: string, fn: (ev: unknown) => void) {
      const arr = winListeners.get(type) ?? [];
      winListeners.set(type, arr.filter((f) => f !== fn));
    },
    setTimeout(fn: () => void, _ms: number) {
      const id = timerId++;
      timers.set(id, fn);
      return id;
    },
    clearTimeout(id: number) {
      timers.delete(id);
    },
    dispatchMessage(event: unknown) {
      for (const fn of [...(winListeners.get('message') ?? [])]) {
        fn(event);
      }
    },
    fireAllTimers() {
      for (const [id, fn] of [...timers.entries()]) {
        timers.delete(id);
        fn();
      }
    },
    listenerCount(type: string) {
      return (winListeners.get(type) ?? []).length;
    },
    activeTimerCount() {
      return timers.size;
    },
  };

  const mockDocument = {
    createElement: (tag: string) => new MockElement(tag),
  };

  const container = new MockElement('div');
  return { container, mockWindow, mockDocument };
}

describe('Browser SDK postMessage & lifecycle contract', () => {
  it('validates exact origin, source window, and instanceId before forwarding credentials', () => {
    const dom = createMockDom();
    const events: string[] = [];
    const instance = mountHumanCheck(dom.container as unknown as HTMLElement, {
      siteId: 'demo-signup',
      action: 'signup_email',
      verifierOrigin: 'http://127.0.0.1:4200',
      transactionToken: 't'.repeat(43),
      initialState: 'ready',
      expiresAt: '2026-12-25T08:05:00.000Z',
      allowedMethods: ['claim'],
      window: dom.mockWindow as unknown as Window,
      document: dom.mockDocument as unknown as Document,
      onSuccess(res) {
        events.push(`success:${res.verificationToken}`);
      },
      onError(err) {
        events.push(`error:${err.code}`);
      },
    });

    const iframe = dom.container.children[0];
    // URL must never carry transactionToken.
    assert.equal(iframe.src.includes('t'.repeat(43)), false);

    // Wrong origin ignored
    dom.mockWindow.dispatchMessage({
      origin: 'http://evil.example',
      source: iframe.contentWindow,
      data: { type: 'hc:ready', instanceId: instance.getInstanceId() },
    });
    assert.equal(iframe.contentWindow.posted.length, 0);

    // Wrong instanceId ignored
    dom.mockWindow.dispatchMessage({
      origin: 'http://127.0.0.1:4200',
      source: iframe.contentWindow,
      data: { type: 'hc:ready', instanceId: 'wrong-instance' },
    });
    assert.equal(iframe.contentWindow.posted.length, 0);

    // Valid ready handshake sends hc:init with exact target origin & action
    dom.mockWindow.dispatchMessage({
      origin: 'http://127.0.0.1:4200',
      source: iframe.contentWindow,
      data: { type: 'hc:ready', instanceId: instance.getInstanceId() },
    });
    assert.equal(iframe.contentWindow.posted.length, 1);
    assert.equal(iframe.contentWindow.posted[0].targetOrigin, 'http://127.0.0.1:4200');
    assert.equal((iframe.contentWindow.posted[0].payload as { action: string }).action, 'signup_email');
    assert.equal(dom.mockWindow.activeTimerCount(), 0);

    // Issued event forwarded & resize clamped
    dom.mockWindow.dispatchMessage({
      origin: 'http://127.0.0.1:4200',
      source: iframe.contentWindow,
      data: { type: 'hc:resize', instanceId: instance.getInstanceId(), height: 9999 },
    });
    assert.equal(iframe.style.height, '640px');

    dom.mockWindow.dispatchMessage({
      origin: 'http://127.0.0.1:4200',
      source: iframe.contentWindow,
      data: { type: 'hc:issued', instanceId: instance.getInstanceId(), verificationToken: 'v'.repeat(43) },
    });
    assert.deepEqual(events, [`success:${'v'.repeat(43)}`]);

    // destroy cleans up listeners and DOM
    instance.destroy();
    assert.equal(dom.mockWindow.listenerCount('message'), 0);
    assert.equal(dom.container.children.length, 0);
  });

  it('shows same-origin fallback and emits LOAD_TIMEOUT when iframe does not respond', () => {
    const dom = createMockDom();
    let seenError: { code: string; fallbackUrl?: string } | undefined;
    const instance = mountHumanCheck(dom.container as unknown as HTMLElement, {
      siteId: 'demo-signup',
      action: 'signup_email',
      verifierOrigin: 'http://127.0.0.1:4200',
      fallbackUrl: '/recover?operationId=op_1234567890abcdef',
      loadTimeoutMs: 500,
      window: dom.mockWindow as unknown as Window,
      document: dom.mockDocument as unknown as Document,
      onError(err) {
        seenError = err;
      },
    });

    dom.mockWindow.fireAllTimers();
    assert.equal(seenError?.code, 'LOAD_TIMEOUT');
    assert.equal(seenError?.fallbackUrl, '/recover?operationId=op_1234567890abcdef');
    const fallbackEl = dom.container.children[1];
    assert.equal(fallbackEl.hidden, false);
    const iframe = dom.container.children[0];
    assert.equal(iframe.hidden, true);
    assert.equal(iframe.style.display, 'none');

    // Calling reset(nextTx) after timeout must hide fallback, restore iframe visibility, restart load timer, and send hc:init on ready.
    const prevSrc = iframe.src;
    instance.reset({
      transactionToken: 'r'.repeat(43),
      state: 'confirmation_required',
      expiresAt: '2026-12-25T08:05:00.000Z',
      allowedMethods: ['continue'],
    });
    assert.equal(fallbackEl.hidden, true);
    assert.equal(iframe.hidden, false);
    assert.equal(iframe.style.display, 'block');
    assert.equal(iframe.src, prevSrc);
    assert.equal(dom.mockWindow.activeTimerCount(), 1);
    dom.mockWindow.dispatchMessage({
      origin: 'http://127.0.0.1:4200',
      source: iframe.contentWindow,
      data: { type: 'hc:ready', instanceId: instance.getInstanceId() },
    });
    assert.equal(iframe.contentWindow.posted.length, 1);
    assert.equal((iframe.contentWindow.posted[0].payload as { transactionToken: string }).transactionToken, 'r'.repeat(43));

    instance.destroy();
    assert.equal(dom.mockWindow.activeTimerCount(), 0);
  });
});
