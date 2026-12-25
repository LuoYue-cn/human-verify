export interface HumanCheckTransaction {
  transactionToken: string;
  state: 'ready' | 'confirmation_required' | 'step_up_required' | 'pending_email' | 'issued' | 'expired';
  expiresAt: string;
  allowedMethods: string[];
  cdata?: string;
}

export interface HumanCheckOptions {
  siteId: string;
  action: string;
  verifierOrigin: string;
  parentOrigin?: string;
  title?: string;
  transactionToken?: string;
  initialState?: HumanCheckTransaction['state'];
  expiresAt?: string;
  allowedMethods?: string[];
  cdata?: string;
  loadTimeoutMs?: number;
  fallbackUrl?: string;
  onSuccess?: (result: { verificationToken: string; expiresAt: string }) => void;
  onExpired?: (info: { reason: string }) => void;
  onError?: (err: { code: string; context?: string; fallbackUrl?: string }) => void;
  onStateChange?: (info: { state: string; expiresAt?: string; allowedMethods?: string[] }) => void;
  onRequestEmail?: () => void;
  onRestartRequest?: () => void;
}

export interface HumanCheckInstance {
  getInstanceId(): string;
  getState(): string;
  updateTransaction(nextTx: HumanCheckTransaction): void;
  updateState(next: { state: string; expiresAt?: string; allowedMethods?: string[] }): void;
  focus(): void;
  reset(nextTx?: HumanCheckTransaction): void;
  destroy(): void;
}

export function mountHumanCheck(container: HTMLElement, options: HumanCheckOptions): HumanCheckInstance;
