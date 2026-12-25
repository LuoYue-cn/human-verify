import type { DemoSqliteStore } from './store.ts';

export interface OutboundEmail {
  challengeId: string;
  recipientEmail: string;
  subject: string;
  textBody: string;
  confirmUrl: string;
}

export interface Mailer {
  enqueue(msg: OutboundEmail): void;
  flush(): Promise<void>;
}

/**
 * Background local development mailbox writer.
 * Queues sends asynchronously so request handlers return promptly.
 */
export class DevMailboxMailer implements Mailer {
  private readonly store: DemoSqliteStore;
  private readonly pending: Promise<void>[] = [];
  private readonly enabled: boolean;

  constructor(store: DemoSqliteStore, enabled: boolean) {
    this.store = store;
    this.enabled = enabled;
  }

  enqueue(msg: OutboundEmail): void {
    if (!this.enabled) {
      throw new Error('DevMailboxMailer is disabled; refusing to silently drop email.');
    }
    const task = new Promise<void>((resolve) => {
      setImmediate(() => {
        try {
          this.store.saveMailboxMessage(
            msg.recipientEmail,
            msg.subject,
            msg.textBody,
            msg.confirmUrl,
            Date.now(),
          );
          this.store.markEmailSent(msg.challengeId, Date.now());
        } finally {
          resolve();
        }
      });
    });
    this.pending.push(task);
    task.finally(() => {
      const idx = this.pending.indexOf(task);
      if (idx >= 0) this.pending.splice(idx, 1);
    });
  }

  async flush(): Promise<void> {
    while (this.pending.length > 0) {
      await Promise.all([...this.pending]);
    }
  }
}
