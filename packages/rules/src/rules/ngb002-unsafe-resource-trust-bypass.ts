import { defineRule, lowerConfidence, type RuleFinding, type SinkContext } from '@ngbastion/plugin-api';
import { ANGULAR_SANITIZER_MODULES, constantPrefix, hasFixedOrigin, is, reportSink } from '../shared/common.js';
import type { UrlValidation } from '../shared/url-guards.js';

const METHODS: Record<string, { context: SinkContext; label: string }> = {
  bypassSecurityTrustUrl: { context: 'url', label: 'URL' },
  bypassSecurityTrustResourceUrl: { context: 'resource-url', label: 'resource URL' },
  bypassSecurityTrustScript: { context: 'script', label: 'script' },
};

export const ngb002 = defineRule({
  meta: {
    id: 'NGB002',
    name: 'Unsafe resource trust bypass',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79', 'CWE-829'],
    docs: {
      description:
        'Reports `bypassSecurityTrustUrl()`, `bypassSecurityTrustResourceUrl()` and `bypassSecurityTrustScript()` calls whose argument is traced to an untrusted source. Constant URLs are not reported. When the value is a fixed `https://host/` prefix with only a dynamic path/query, confidence is lowered because the destination origin cannot change.',
      rationale:
        'Resource URLs decide what is loaded into `<iframe src>`, `<script src>` or `<object data>`. Marking an attacker-influenced URL as trusted lets the attacker choose the loaded document or script (`javascript:` URLs, attacker-hosted frames). Trusting a script value executes it directly.',
      patterns: [
        '`DomSanitizer.bypassSecurityTrustUrl / bypassSecurityTrustResourceUrl / bypassSecurityTrustScript(value)`',
        'Same source and propagation model as NGB001',
        'Fixed-origin detection: template literal or concatenation starting with a constant `https://host/` prefix',
        'Validation dominating the call, on the same value (inline, `switch`, ternary, project validators and assertion helpers): membership in a constant list or Set suppresses every method; resource URLs also accept a same-origin / origin check or a host allowlist combined with a protocol check; `bypassSecurityTrustUrl()` accepts a protocol check; a fixed-origin URL accepts an anchored identifier pattern (`/^[\\w-]{11}$/.test(id)`)',
        'Recognized sanitizers: `sanitizer.sanitize(SecurityContext.URL|RESOURCE_URL, …)`, `encodeURIComponent()` (URL contexts), `trustedSanitizers`',
      ],
      limitations: [
        'For resource URLs a host allowlist without a protocol check only lowers confidence to medium: `javascript://allowed.example/%0a…` has an allowed host name. Substring and unanchored checks also lower it to medium, validators that are not fully understood to low.',
        '`bypassSecurityTrustStyle()` is not covered (style injection has a much smaller impact in modern browsers).',
      ],
      falsePositives: [
        'Embeds from a trusted provider whose ID comes from the URL (`https://www.youtube.com/embed/${id}`) are reported with reduced confidence; validate the ID format to be explicit.',
      ],
      remediation:
        'Avoid trust bypass for dynamic URLs. Build resource URLs from a constant origin plus a validated identifier (`/^[\\w-]{11}$/` for video IDs) or map keys to a constant allowlist. Never trust dynamic script values.',
      example: {
        unsafe: `this.frameUrl = this.sanitizer.bypassSecurityTrustResourceUrl(this.route.snapshot.queryParams['src']);`,
        safe: `const id = this.route.snapshot.queryParamMap.get('v') ?? '';
if (/^[\\w-]{11}$/.test(id)) {
  this.frameUrl = this.sanitizer.bypassSecurityTrustResourceUrl(\`https://www.youtube-nocookie.com/embed/\${id}\`);
}`,
      },
      references: [{ title: 'Angular security guide', url: 'https://angular.dev/best-practices/security' }],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const info = ctx.symbols.callee(call);
      // Own keys only: `obj.hasOwnProperty(k)` / `x.toString(16)` must not match Object.prototype members.
      const spec = info && Object.hasOwn(METHODS, info.name) ? METHODS[info.name] : undefined;
      if (!info || !spec || info.declaration || !call.arguments[0]) continue;
      const certain = is(info.receiver, ANGULAR_SANITIZER_MODULES, 'DomSanitizer');
      if (!certain && info.receiver) continue;
      const fixed = spec.context !== 'script' && hasFixedOrigin(constantPrefix(ctx, call.arguments[0]));
      let schemeUnchecked = false;
      // Only the scheme can turn a link into script; a loaded document or script also needs a trusted host.
      const credit = (v: UrlValidation) => {
        if (spec.context === 'script') return undefined;
        if (fixed) return v.segment ? 'safe' : undefined;
        if (v.scheme === 'strong' && (spec.context === 'url' || v.host === 'strong')) return 'safe';
        if (spec.context === 'url') return v.scheme === 'custom' ? 'low' : undefined;
        if (v.host === 'custom') return 'low';
        schemeUnchecked = v.host === 'strong';
        return v.host ? 'medium' : undefined;
      };
      const results = reportSink({
        ctx,
        sink: call,
        value: call.arguments[0],
        context: spec.context,
        sinkDescription: `${info.name}() disables Angular ${spec.label} sanitization`,
        sinkCertain: certain,
        message: (f) => fixed
          ? `Untrusted data (${f.source.description}) is inserted into the path/query of a fixed-origin ${spec.label} marked as trusted with ${info.name}().`
          : `Untrusted data (${f.source.description}) is marked as a trusted ${spec.label} with ${info.name}().`,
        ...(fixed ? {} : { unresolvedMessage: `${info.name}() is applied to a dynamic value whose origin could not be determined; verify the destination is always trusted.` }),
        severity: (f) => (spec.context === 'script' && f ? 'critical' : undefined),
        credit,
        extraEvidence: fixed ? ['the URL starts with a constant https origin; only path/query are dynamic'] : [],
      });
      for (const r of results) {
        if (fixed) r.confidence = lowerConfidence(r.confidence);
        if (schemeUnchecked) r.evidence?.push('the host is allowlisted but the scheme is not: javascript://allowed.example/%0a… passes a hostname check');
      }
      findings.push(...results);
    }
    return findings;
  },
});
