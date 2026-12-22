import { defineRule, severityRank, type RuleFinding } from '@ngbastion/plugin-api';
import { dockerfiles, type DockerVariable } from '../shared/dockerfile.js';
import { classifySecret, isPlaceholder } from '../shared/secrets.js';
import { expressions, get, lineLength, workflows } from '../shared/workflows.js';

const SECRET_NAME = /(^|_)(password|passwd|pword|secret|token|credentials?|api_?key|access_key|private_key)(_|$)/i;
/** Public by design, or a reference to / property of a secret rather than the secret. */
const NOT_SECRET = /(^|_)(public|publishable)(_|$)|_(id|url|uri|file|path|dir|name|ttl|expiry|expires|expiration|header|issuer|audience|endpoint|type|length|age|enabled)$/i;

const isSecretName = (n: string) => {
  const snake = n.replace(/([a-z\d])([A-Z])/g, '$1_$2');
  return SECRET_NAME.test(snake) && !NOT_SECRET.test(snake);
};

type Issue = Pick<RuleFinding, 'message' | 'confidence' | 'evidenceKind'> & { severity: NonNullable<RuleFinding['severity']>; v: DockerVariable };

function issueOf(v: DockerVariable, rel: string): Issue | undefined {
  const where = `${rel}: ${v.instruction} ${v.name}`;
  const known = v.value === undefined ? undefined : classifySecret(v.value);
  if (known) return { v, severity: 'high', confidence: known.confidence, evidenceKind: 'pattern', message: `${where} contains a ${known.kind}; it is stored in the repository and in the image.` };
  if (!isSecretName(v.name)) return undefined;
  if (v.value === undefined) {
    // Build arguments of earlier stages are not in the final image, only in the build cache and provenance.
    return { v, severity: v.finalStage ? 'medium' : 'low', confidence: 'medium', evidenceKind: 'heuristic', message: `${where} passes a secret as a build argument; its value is kept in ${v.finalStage ? 'the image history' : 'the build cache and provenance data'}. Use a BuildKit secret mount.` };
  }
  if (/^\$(\w+|\{[^}]+\})$/.test(v.value)) {
    if (v.instruction !== 'ENV') return undefined;
    return { v, severity: v.finalStage ? 'high' : 'low', confidence: 'medium', evidenceKind: 'heuristic', message: `${where} copies a build argument into the environment; ${v.finalStage ? 'the value is stored in the image and visible to every process and anyone who pulls it' : 'the value is kept in the build cache'}.` };
  }
  if (v.value.length < 6 || v.value.includes('$') || /^(true|false|\d+|\/.*|https?:.*)$/i.test(v.value) || isPlaceholder(v.value)) return undefined;
  return { v, severity: 'high', confidence: 'medium', evidenceKind: 'heuristic', message: `${where} has a literal value; the secret is stored in the repository and in the image.` };
}

export const ngb128 = defineRule({
  meta: {
    id: 'NGB128',
    name: 'Secret in Docker build arguments or environment',
    category: 'supply-chain',
    defaultSeverity: 'high',
    cwe: ['CWE-522', 'CWE-538'],
    docs: {
      description:
        'Reports secrets that end up in container images: `ARG` and `ENV` instructions in a Dockerfile whose name denotes a secret or whose value has the format of a known credential, and GitHub Actions steps that pass `${{ secrets.… }}` as Docker build arguments.',
      rationale:
        'Build arguments and environment variables are not private. `docker history` and `docker inspect` show them to everyone who can pull the image, and provenance attestations and the build cache can contain them too. Typical for Angular projects is an `NPM_TOKEN` build argument for a private registry, which then leaks with every published image.',
      patterns: [
        '`ENV DB_PASSWORD=literal`, `ENV API_TOKEN literal`, `ARG NPM_TOKEN=literal` (high), and values in a known credential format under any name',
        '`ENV NPM_TOKEN=$NPM_TOKEN`: a build argument copied into the image (high in the last stage, low in earlier stages)',
        '`ARG NPM_TOKEN` without a default (medium in the last stage, low in earlier stages)',
        'Names (heuristic): `PASSWORD`, `SECRET`, `TOKEN`, `CREDENTIAL(S)`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY` as a word; names with `PUBLIC` / `PUBLISHABLE` and names ending in `_ID`, `_URL`, `_FILE`, `_PATH`, … are ignored',
        '`build-args` of `docker/build-push-action` and `docker build --build-arg` in a `run` step that contain `${{ secrets.… }}` (high confidence)',
        'Files: `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile`. Each variable is reported once per file, at its most serious use',
      ],
      limitations: [
        'Compose files, other CI systems, and secrets written to a layer by `RUN` or `COPY` (for example a copied `.npmrc`) are not analyzed.',
        'Variables with neutral names are found only when the value has a known credential format.',
      ],
      falsePositives: [
        'Build arguments with a secret-like name that hold public values, such as a design-token version.',
        'Default passwords in images used only for local development.',
      ],
      remediation:
        'Use a BuildKit secret mount for build-time secrets (`RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci`, `secrets:` input of `docker/build-push-action`), and inject runtime secrets when the container starts. Revoke secrets that are part of a published image.',
      example: {
        unsafe: `ARG NPM_TOKEN
RUN npm ci`,
        safe: `RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci`,
      },
      references: [
        { title: 'Docker — SecretsUsedInArgOrEnv build check', url: 'https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/' },
        { title: 'Docker — Build secrets', url: 'https://docs.docker.com/build/building/secrets/' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const d of dockerfiles(ctx)) {
      const worst = new Map<string, Issue>();
      for (const v of d.variables) {
        const issue = issueOf(v, d.rel);
        const seen = worst.get(v.name);
        if (issue && (!seen || severityRank(issue.severity) > severityRank(seen.severity))) worst.set(v.name, issue);
      }
      for (const { v, ...issue } of worst.values()) {
        findings.push({ ...issue, location: v.location, evidence: [`${v.instruction} ${v.name} in ${v.finalStage ? 'the final' : 'an earlier'} build stage`], redactSnippet: v.value !== undefined });
      }
    }
    for (const w of workflows(ctx)) {
      for (const step of w.jobs.flatMap((j) => j.steps)) {
        const args = /^docker\/build-push-action@/.test(step.uses ?? '') ? get(step.with, 'build-args') : undefined;
        const nodes = [args, ...(step.run && /--build-arg\b/.test(step.run.value) ? [step.run] : [])];
        for (const n of nodes) {
          if (n?.kind !== 'scalar') continue;
          for (const e of expressions(w, n)) {
            const line = w.text.slice(w.text.lastIndexOf('\n', e.index) + 1, e.index);
            if (!/\bsecrets\s*[.[]/.test(e.expr) || (n === step.run && !/--build-arg[=\s]+["']?\w+=["']?$/.test(line))) continue;
            findings.push({
              location: w.loc(e.index, Math.min(e.expr.length + 6, lineLength(w, e.index))),
              message: `${w.rel}: \${{ ${e.expr} }} is passed as a Docker build argument and stays readable in the image metadata or build cache. Use a build secret.`,
              confidence: 'high',
              severity: 'high',
              evidenceKind: 'pattern',
              evidence: [`build argument from ${e.expr}`],
            });
          }
        }
      }
    }
    return findings;
  },
});
