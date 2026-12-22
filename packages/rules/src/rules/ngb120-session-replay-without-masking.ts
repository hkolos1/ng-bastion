import type * as ts from 'typescript';
import { defineRule, type Confidence, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName } from '../shared/common.js';
import { objectProp } from '../shared/http.js';
import { configObjects, configProperties, configValues, isFalse, isTrue, objectsOf } from '../shared/library-config.js';

const SENTRY = /^@sentry(-internal)?\//;

export const ngb120 = defineRule({
  meta: {
    id: 'NGB120',
    name: 'Session replay or telemetry without masking',
    category: 'sensitive-data',
    defaultSeverity: 'medium',
    cwe: ['CWE-359', 'CWE-201'],
    docs: {
      description:
        'Reports monitoring SDKs whose privacy defaults were switched off: Sentry Session Replay with `maskAllInputs: false` or `maskAllText: false`, Sentry `sendDefaultPii: true`, Datadog RUM with `defaultPrivacyLevel: \'allow\'`, and PostHog session recording with `maskAllInputs: false` or password masking disabled. NGB067 reports sensitive values passed to analytics explicitly; this rule covers automatic collection.',
      rationale:
        'Session replay records what the user sees and types and sends it to a third party. The SDKs mask by default precisely because the page contains names, addresses, messages, card forms and one-time codes. With masking off, that content is stored outside your access controls and retention rules for every recorded visit, including on pages added long after the setting was changed.',
      patterns: [
        '`replayIntegration({ maskAllInputs: false })` / `new Replay(…)` (`@sentry/*`) → medium severity; only `maskAllText: false` → low',
        '`Sentry.init({ sendDefaultPii: true })` → low severity, medium confidence (SDK versions up to 10; removed in 11)',
        "`datadogRum.init({ defaultPrivacyLevel: 'allow' })` / `DefaultPrivacyLevel.ALLOW` (`@datadog/browser-rum`) → medium",
        '`posthog.init(key, { session_recording: { maskAllInputs: false } })` or `maskInputOptions: { password: false }` (`posthog-js`) → medium',
      ],
      limitations: [
        'SDKs configured in a vendor dashboard (Hotjar, Microsoft Clarity, FullStory) and SDKs that record without masking by default are not assessed.',
        'Sentry 11 `dataCollection` settings are not evaluated.',
        'Per-element masking attributes and custom masking functions are only considered when a selector-based Sentry `mask` list or a PostHog `maskInputFn` is configured next to the setting.',
      ],
      falsePositives: [
        'Public, content-only sites without forms or personal data can record unmasked text without exposing anything.',
      ],
      remediation:
        'Keep the masking defaults and unmask single elements that are known to be harmless (Sentry `unmask`, Datadog `data-dd-privacy="allow"`). Leave `sendDefaultPii` off and set the user explicitly with an opaque ID.',
      example: {
        unsafe: `Sentry.init({ dsn, integrations: [Sentry.replayIntegration({ maskAllText: false, maskAllInputs: false })] });`,
        safe: `Sentry.init({ dsn, integrations: [Sentry.replayIntegration({ unmask: ['.public-content'] })] });`,
      },
      references: [
        { title: 'Sentry — Session Replay privacy', url: 'https://docs.sentry.io/platforms/javascript/guides/angular/session-replay/privacy/' },
        { title: 'Datadog — Session Replay privacy options', url: 'https://docs.datadoghq.com/session_replay/privacy_options/' },
        { title: 'PostHog — Session replay privacy controls', url: 'https://posthog.com/docs/session-replay/privacy' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const report = (node: ts.Node, sdk: string, setting: string, effect: string, severity: Severity, confidence: Confidence = 'high') => findings.push({
      node,
      message: `${sdk} is configured with ${setting}: ${effect}.`,
      severity,
      confidence,
      evidenceKind: 'pattern',
      evidence: [`sdk: ${sdk}`, setting],
    });

    for (const o of configObjects(ctx, SENTRY, ['replayIntegration', 'Replay'])) {
      const off = (key: string) => {
        const v = objectProp(ctx, o, key);
        return v && isFalse(ctx, v) ? v.parent : undefined;
      };
      const inputs = off('maskAllInputs');
      const text = off('maskAllText');
      // `mask: ['.sensitive', …]` replaces the global setting by an explicit list.
      const listed = !!objectProp(ctx, o, 'mask');
      if (inputs) report(inputs, 'Sentry Session Replay', text ? 'maskAllInputs: false and maskAllText: false' : 'maskAllInputs: false', 'everything users type is recorded and sent to Sentry', 'medium', listed ? 'medium' : 'high');
      else if (text && !listed) report(text, 'Sentry Session Replay', 'maskAllText: false', 'all text on the page is recorded and sent to Sentry', 'low');
    }
    for (const p of configValues(ctx, SENTRY, ['init'], 'sendDefaultPii')) {
      if (isTrue(ctx, p.value)) report(p.node, 'Sentry', 'sendDefaultPii: true', 'IP addresses, cookies and other potentially sensitive data are attached to events', 'low', 'medium');
    }
    for (const p of configValues(ctx, /^@datadog\/browser-rum(-slim)?$/, ['datadogRum.init', 'RumInitConfiguration'], 'defaultPrivacyLevel')) {
      if (ctx.symbols.constantString(p.value) === 'allow' || memberName(ctx, p.value) === 'ALLOW') report(p.node, 'Datadog RUM', "defaultPrivacyLevel: 'allow'", 'session replays contain all text and input values', 'medium');
    }
    for (const root of configObjects(ctx, /^posthog-js/, ['init', 'posthog.init', 'PostHogConfig'])) {
      for (const p of configProperties(ctx, root)) {
        if (p.key !== 'session_recording') continue;
        for (const rec of objectsOf(ctx, p.value)) {
          const all = objectProp(ctx, rec, 'maskAllInputs');
          const password = objectsOf(ctx, objectProp(ctx, rec, 'maskInputOptions')).map((m) => objectProp(ctx, m, 'password')).find((v) => v && isFalse(ctx, v));
          if (password) report(password.parent, 'PostHog session recording', 'maskInputOptions.password: false', 'passwords are recorded', 'medium');
          else if (all && isFalse(ctx, all) && !objectProp(ctx, rec, 'maskInputFn') && !objectProp(ctx, rec, 'maskInputOptions')) report(all.parent, 'PostHog session recording', 'maskAllInputs: false', 'form input is recorded and sent to PostHog', 'medium');
        }
      }
    }
    return findings;
  },
});
