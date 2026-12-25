import { rateLimited } from '../shared/errors.ts';
import type { AllowedMethod, SiteConfig } from '../shared/types.ts';
import type { PolicyContext, PolicyEvaluation, RateLimiter, StateStore } from './types.ts';

export interface PolicyThresholds {
  hardLimits: {
    sitePerMin: number;
    actionPerMin: number;
    sessionPerMin: number;
    targetPerMin: number;
    networkPerMin: number;
    activeTxPerSite: number;
    activeTxPerSession: number;
    activeTxPerTarget: number;
  };
  riskSignals: {
    sessionConfirmAt: number;
    targetConfirmAt: number;
    sessionStepUpAt: number;
    targetStepUpAt: number;
    failureStepUpAt: number;
    networkConfirmAt: number;
    networkStepUpAt: number;
  };
  budgets: {
    statusPollPerTxPerMin: number;
    completePerTxPerMin: number;
    providerPerSitePerMin: number;
    providerPerSessionPerMin: number;
  };
}

export function getPolicyThresholds(site: SiteConfig): PolicyThresholds {
  if (site.policyProfile === 'demo-stepup') {
    return {
      hardLimits: {
        sitePerMin: 200,
        actionPerMin: 120,
        sessionPerMin: 30,
        targetPerMin: 15,
        networkPerMin: 60,
        activeTxPerSite: 100,
        activeTxPerSession: 10,
        activeTxPerTarget: 8,
      },
      riskSignals: {
        sessionConfirmAt: 0,
        targetConfirmAt: 0,
        sessionStepUpAt: 1,
        targetStepUpAt: 1,
        failureStepUpAt: 1,
        networkConfirmAt: 5,
        networkStepUpAt: 15,
      },
      budgets: {
        statusPollPerTxPerMin: 60,
        completePerTxPerMin: 12,
        providerPerSitePerMin: 60,
        providerPerSessionPerMin: 10,
      },
    };
  }
  if (site.policyProfile === 'demo-confirm') {
    return {
      hardLimits: {
        sitePerMin: 200,
        actionPerMin: 120,
        sessionPerMin: 30,
        targetPerMin: 15,
        networkPerMin: 60,
        activeTxPerSite: 100,
        activeTxPerSession: 10,
        activeTxPerTarget: 8,
      },
      riskSignals: {
        sessionConfirmAt: 1,
        targetConfirmAt: 1,
        sessionStepUpAt: 10,
        targetStepUpAt: 8,
        failureStepUpAt: 3,
        networkConfirmAt: 10,
        networkStepUpAt: 30,
      },
      budgets: {
        statusPollPerTxPerMin: 60,
        completePerTxPerMin: 12,
        providerPerSitePerMin: 60,
        providerPerSessionPerMin: 10,
      },
    };
  }
  if (site.policyProfile === 'demo-low') {
    return {
      hardLimits: {
        sitePerMin: 300,
        actionPerMin: 200,
        sessionPerMin: 40,
        targetPerMin: 20,
        networkPerMin: 80,
        activeTxPerSite: 120,
        activeTxPerSession: 15,
        activeTxPerTarget: 10,
      },
      riskSignals: {
        sessionConfirmAt: 50,
        targetConfirmAt: 50,
        sessionStepUpAt: 100,
        targetStepUpAt: 100,
        failureStepUpAt: 10,
        networkConfirmAt: 100,
        networkStepUpAt: 200,
      },
      budgets: {
        statusPollPerTxPerMin: 60,
        completePerTxPerMin: 15,
        providerPerSitePerMin: 60,
        providerPerSessionPerMin: 15,
      },
    };
  }
  // Balanced production-oriented baseline
  return {
    hardLimits: {
      sitePerMin: 240,
      actionPerMin: 120,
      sessionPerMin: 20,
      targetPerMin: 10,
      networkPerMin: 60,
      activeTxPerSite: 200,
      activeTxPerSession: 8,
      activeTxPerTarget: 5,
    },
    riskSignals: {
      sessionConfirmAt: 3,
      targetConfirmAt: 2,
      sessionStepUpAt: 6,
      targetStepUpAt: 4,
      failureStepUpAt: 2,
      networkConfirmAt: 15,
      networkStepUpAt: 35,
    },
    budgets: {
      statusPollPerTxPerMin: 45,
      completePerTxPerMin: 10,
      providerPerSitePerMin: 60,
      providerPerSessionPerMin: 8,
    },
  };
}

export function stepUpMethods(site: SiteConfig): AllowedMethod[] {
  const methods: AllowedMethod[] = [];
  if (site.verificationMode !== 'strict' && site.allowEmailStepUp) {
    methods.push('email');
  }
  if (site.turnstileEnabled) {
    methods.push('provider');
  }
  return methods;
}

const ONE_MIN_MS = 60_000;
const TEN_MIN_MS = 10 * 60_000;

export async function consumeCreateHardLimits(
  ctx: PolicyContext,
  store: StateStore,
  limiter: RateLimiter,
  nowMs: number,
): Promise<{
  sessionCount: number;
  targetCount: number;
  networkCount: number;
  failureCount: number;
}> {
  const t = getPolicyThresholds(ctx.site);
  const siteCheck = await limiter.check(
    `{${ctx.site.siteId}}:create:site`,
    t.hardLimits.sitePerMin,
    ONE_MIN_MS,
  );
  if (!siteCheck.allowed) throw rateLimited(siteCheck.retryAfterSec, 'hard_limit_site');

  const actionCheck = await limiter.check(
    `{${ctx.site.siteId}}:create:action:${ctx.action}`,
    t.hardLimits.actionPerMin,
    ONE_MIN_MS,
  );
  if (!actionCheck.allowed) throw rateLimited(actionCheck.retryAfterSec, 'hard_limit_action');

  const sessionCheck = await limiter.check(
    `{${ctx.site.siteId}}:create:session:${ctx.sessionRef}`,
    t.hardLimits.sessionPerMin,
    ONE_MIN_MS,
  );
  if (!sessionCheck.allowed) throw rateLimited(sessionCheck.retryAfterSec, 'hard_limit_session');

  const targetCheck = await limiter.check(
    `{${ctx.site.siteId}}:create:target:${ctx.targetRef}`,
    t.hardLimits.targetPerMin,
    ONE_MIN_MS,
  );
  if (!targetCheck.allowed) throw rateLimited(targetCheck.retryAfterSec, 'hard_limit_target');

  let networkCount = 0;
  if (ctx.networkGroup) {
    const netCheck = await limiter.check(
      `{${ctx.site.siteId}}:create:net:${ctx.networkGroup}`,
      t.hardLimits.networkPerMin,
      ONE_MIN_MS,
    );
    if (!netCheck.allowed) throw rateLimited(netCheck.retryAfterSec, 'hard_limit_network');
    networkCount = netCheck.count;
  }

  const activeSite = await store.countActiveTransactions(ctx.site.siteId, 'site', ctx.site.siteId, nowMs);
  if (activeSite >= t.hardLimits.activeTxPerSite) {
    throw rateLimited(5, 'pending_budget_site');
  }
  const activeSession = await store.countActiveTransactions(ctx.site.siteId, 'session', ctx.sessionRef, nowMs);
  if (activeSession >= t.hardLimits.activeTxPerSession) {
    throw rateLimited(5, 'pending_budget_session');
  }
  const activeTarget = await store.countActiveTransactions(ctx.site.siteId, 'target', ctx.targetRef, nowMs);
  if (activeTarget >= t.hardLimits.activeTxPerTarget) {
    throw rateLimited(10, 'pending_budget_target');
  }

  const failPeek = await limiter.peek(
    `{${ctx.site.siteId}}:fail:session:${ctx.sessionRef}`,
    t.riskSignals.failureStepUpAt,
    TEN_MIN_MS,
  );

  return {
    sessionCount: sessionCheck.count,
    targetCount: targetCheck.count,
    networkCount,
    failureCount: failPeek.count,
  };
}

export async function checkPostActionHardLimits(
  ctx: PolicyContext,
  limiter: RateLimiter,
): Promise<void> {
  const t = getPolicyThresholds(ctx.site);
  const checks = [
    { key: `{${ctx.site.siteId}}:create:site`, limit: t.hardLimits.sitePerMin, reason: 'hard_limit_site' },
    { key: `{${ctx.site.siteId}}:create:action:${ctx.action}`, limit: t.hardLimits.actionPerMin, reason: 'hard_limit_action' },
    { key: `{${ctx.site.siteId}}:create:session:${ctx.sessionRef}`, limit: t.hardLimits.sessionPerMin, reason: 'hard_limit_session' },
    { key: `{${ctx.site.siteId}}:create:target:${ctx.targetRef}`, limit: t.hardLimits.targetPerMin, reason: 'hard_limit_target' },
  ];
  for (const c of checks) {
    const res = await limiter.peek(c.key, c.limit + 1, ONE_MIN_MS);
    if (!res.allowed) {
      throw rateLimited(res.retryAfterSec, c.reason);
    }
  }
  if (ctx.networkGroup) {
    const netRes = await limiter.peek(
      `{${ctx.site.siteId}}:create:net:${ctx.networkGroup}`,
      t.hardLimits.networkPerMin + 1,
      ONE_MIN_MS,
    );
    if (!netRes.allowed) {
      throw rateLimited(netRes.retryAfterSec, 'hard_limit_network');
    }
  }
}

export async function recordFailureSignal(
  siteId: string,
  sessionRef: string,
  targetRef: string,
  limiter: RateLimiter,
): Promise<void> {
  await limiter.check(`{${siteId}}:fail:session:${sessionRef}`, 1000, TEN_MIN_MS, 1);
  await limiter.check(`{${siteId}}:fail:target:${targetRef}`, 1000, TEN_MIN_MS, 1);
}

export function evaluatePolicy(
  site: SiteConfig,
  signals: { sessionCount: number; targetCount: number; networkCount: number; failureCount: number },
): PolicyEvaluation {
  if (site.verificationMode === 'strict') {
    return {
      riskLevel: 'high',
      state: 'step_up_required',
      allowedMethods: site.turnstileEnabled ? ['provider'] : [],
      policyVersion: site.policyVersion,
      reason: 'strict_provider_required',
    };
  }

  const t = getPolicyThresholds(site);
  const s = t.riskSignals;

  if (
    site.policyProfile === 'demo-stepup' ||
    signals.sessionCount >= s.sessionStepUpAt ||
    signals.targetCount >= s.targetStepUpAt ||
    signals.failureCount >= s.failureStepUpAt ||
    signals.networkCount >= s.networkStepUpAt
  ) {
    const methods = stepUpMethods(site);
    if (methods.length > 0) {
      return {
        riskLevel: 'high',
        state: 'step_up_required',
        allowedMethods: methods,
        policyVersion: site.policyVersion,
        reason: 'high_velocity_or_failures',
      };
    }
    // In explicit dev-flow-demo without email/Turnstile configured, continue with confirmation
    // instead of blocking interactive testing with high_risk_rate_limited; hard quotas still apply.
    return {
      riskLevel: 'medium',
      state: 'confirmation_required',
      allowedMethods: ['continue'],
      policyVersion: site.policyVersion,
      reason: 'dev_flow_confirmation_fallback',
    };
  }

  if (
    site.policyProfile === 'demo-confirm' ||
    signals.sessionCount >= s.sessionConfirmAt ||
    signals.targetCount >= s.targetConfirmAt ||
    signals.networkCount >= s.networkConfirmAt
  ) {
    return {
      riskLevel: 'medium',
      state: 'confirmation_required',
      allowedMethods: ['continue'],
      policyVersion: site.policyVersion,
      reason: 'elevated_velocity',
    };
  }

  return {
    riskLevel: 'low',
    state: 'ready',
    allowedMethods: ['claim'],
    policyVersion: site.policyVersion,
    reason: 'baseline_allow',
  };
}

export async function readCurrentSignals(
  ctx: PolicyContext,
  limiter: RateLimiter,
): Promise<{ sessionCount: number; targetCount: number; networkCount: number; failureCount: number }> {
  const sessionPeek = await limiter.peek(`{${ctx.site.siteId}}:create:session:${ctx.sessionRef}`, 1000, ONE_MIN_MS);
  const targetPeek = await limiter.peek(`{${ctx.site.siteId}}:create:target:${ctx.targetRef}`, 1000, ONE_MIN_MS);
  const failPeek = await limiter.peek(`{${ctx.site.siteId}}:fail:session:${ctx.sessionRef}`, 1000, TEN_MIN_MS);
  const netPeek = ctx.networkGroup
    ? await limiter.peek(`{${ctx.site.siteId}}:create:net:${ctx.networkGroup}`, 1000, ONE_MIN_MS)
    : { count: 0 };

  return {
    sessionCount: sessionPeek.count,
    targetCount: targetPeek.count,
    networkCount: netPeek.count,
    failureCount: failPeek.count,
  };
}
