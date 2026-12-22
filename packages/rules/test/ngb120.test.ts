import { describe, expect, it } from 'vitest';
import { one } from './helpers.js';

describe('NGB120 session replay without masking', () => {
  it('reports Sentry Replay masking switched off and sendDefaultPii', async () => {
    const res = await one('NGB120', `import * as Sentry from '@sentry/angular';
import { replayIntegration } from '@sentry/browser';
Sentry.init({ dsn: 'x', sendDefaultPii: true, integrations: [Sentry.replayIntegration({ maskAllText: false, maskAllInputs: false })] });
export const text = replayIntegration({ maskAllText: false });`);
    expect(res.map((f) => `${f.severity}/${f.confidence}`).sort()).toEqual(['low/high', 'low/medium', 'medium/high']);
  });

  it('reports Datadog and PostHog', async () => {
    const res = await one('NGB120', `import { datadogRum, DefaultPrivacyLevel } from '@datadog/browser-rum';
import posthog from 'posthog-js';
datadogRum.init({ applicationId: 'a', defaultPrivacyLevel: 'allow' });
datadogRum.init({ applicationId: 'a', defaultPrivacyLevel: DefaultPrivacyLevel.ALLOW });
posthog.init('k', { session_recording: { maskAllInputs: false } });
posthog.init('k', { session_recording: { maskAllInputs: false, maskInputOptions: { password: false } } });`);
    expect(res).toHaveLength(4);
    expect(res.every((f) => f.severity === 'medium' && f.confidence === 'high')).toBe(true);
  });

  it('safe: defaults, selective masking', async () => {
    expect(await one('NGB120', `import * as Sentry from '@sentry/angular';
import { datadogRum } from '@datadog/browser-rum';
import posthog from 'posthog-js';
Sentry.init({ dsn: 'x', sendDefaultPii: false, integrations: [Sentry.replayIntegration(), Sentry.replayIntegration({ maskAllText: false, mask: ['.private'] })] });
datadogRum.init({ applicationId: 'a', defaultPrivacyLevel: 'mask-user-input' });
posthog.init('k', { session_recording: { maskAllInputs: false, maskInputOptions: { password: true, email: true } } });`)).toEqual([]);
  });

  it('false-positive regression: same options on other APIs', async () => {
    expect(await one('NGB120', `import { record } from './recorder';
record({ maskAllInputs: false, maskAllText: false, defaultPrivacyLevel: 'allow', sendDefaultPii: true });
const Sentry = { init: (o: unknown) => o };
Sentry.init({ sendDefaultPii: true });`)).toEqual([]);
  });
});
