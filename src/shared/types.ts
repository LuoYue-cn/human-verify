export type AppEnv = 'development' | 'staging' | 'production' | 'test';

export type TransactionState =
  | 'ready'
  | 'confirmation_required'
  | 'step_up_required'
  | 'pending_email'
  | 'issued'
  | 'expired';

export type AllowedMethod = 'claim' | 'continue' | 'email' | 'provider';

export type CompleteIntent = 'continue' | 'provider' | 'claim';

export type RiskLevel = 'low' | 'medium' | 'high';

export type ApiScope = 'tx:create' | 'tx:attest' | 'tx:verify';

export type PolicyProfile =
  | 'balanced'
  | 'demo-low'
  | 'demo-confirm'
  | 'demo-stepup';

export type VerificationMode = 'strict' | 'dev-flow-demo';

export type PublicErrorCode =
  | 'INVALID_REQUEST'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'STATE_CONFLICT'
  | 'OPERATION_CONFLICT'
  | 'RESTART_REQUIRED'
  | 'EXPIRED'
  | 'VERIFICATION_REJECTED'
  | 'RATE_LIMITED'
  | 'TEMPORARILY_UNAVAILABLE';

export interface ApiKeyEntry {
  keyId: string;
  siteId: string;
  secretDigest: string;
  scopes: ApiScope[];
  active: boolean;
}

export interface SiteConfig {
  siteId: string;
  allowedOrigins: string[];
  allowedActions: string[];
  enabled: boolean;
  verificationMode: VerificationMode;
  allowEmailStepUp: boolean;
  turnstileEnabled: boolean;
  turnstileSiteKey?: string;
  turnstileSecretKey?: string;
  turnstileVerifyUrl?: string;
  turnstileTimeoutMs?: number;
  policyProfile: PolicyProfile;
  policyVersion: string;
}

export interface CreateTransactionInput {
  siteId: string;
  action: string;
  sessionRef: string;
  operationId: string;
  targetRef: string;
  embedOrigin: string;
}

export interface CreateTransactionOutput {
  transactionToken: string;
  state: TransactionState;
  expiresAt: string;
  allowedMethods: AllowedMethod[];
  cdata?: string;
}

export interface StatusOutput {
  state: TransactionState;
  expiresAt: string;
  allowedMethods: AllowedMethod[];
  cdata?: string;
}

export interface CompleteOutput {
  state: TransactionState;
  expiresAt?: string;
  allowedMethods?: AllowedMethod[];
  verificationToken?: string;
}

export interface VerifyInput {
  verificationToken: string;
  siteId: string;
  action: string;
  sessionRef: string;
  operationId: string;
  targetRef: string;
}

export interface VerifyOutput {
  verified: true;
  verifiedAt: string;
}

export interface RequestMeta {
  requestId: string;
  origin?: string;
  secFetchSite?: string;
  networkGroup?: string;
}
