// Each detector: { id, name, severity, regex, validate?(match) -> false | extra fields }
// Patterns follow the documented formats of each provider. They are kept strict
// to avoid noise: a scanner that cries wolf gets uninstalled.

function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(part, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

const PLACEHOLDER = /(your|xxx|example|placeholder|changeme|<|\[|\*\*\*|\$\{|password@)/i;

export const DETECTORS = [
  { id: 'stripe-live-secret', name: 'Stripe live secret key', severity: 'high', regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/g },
  { id: 'stripe-live-restricted', name: 'Stripe live restricted key', severity: 'high', regex: /\brk_live_[0-9a-zA-Z]{24,}\b/g },
  { id: 'stripe-test-secret', name: 'Stripe test secret key', severity: 'medium', regex: /\bsk_test_[0-9a-zA-Z]{24,}\b/g },
  { id: 'stripe-webhook-secret', name: 'Stripe webhook signing secret', severity: 'high', regex: /\bwhsec_[0-9a-zA-Z]{24,}\b/g },
  {
    id: 'supabase-service-role',
    name: 'Supabase service_role key',
    severity: 'high',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    validate: (m) => decodeJwtPayload(m)?.role === 'service_role',
  },
  { id: 'supabase-secret', name: 'Supabase secret key', severity: 'high', regex: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  {
    id: 'openai',
    name: 'OpenAI API key',
    severity: 'high',
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
  },
  { id: 'anthropic', name: 'Anthropic API key', severity: 'high', regex: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g },
  { id: 'aws-access-key', name: 'AWS access key ID', severity: 'high', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', name: 'GitHub token', severity: 'high', regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g },
  { id: 'slack-token', name: 'Slack token', severity: 'high', regex: /\bxox[baprs]-[0-9A-Za-z-]{20,}/g },
  { id: 'sendgrid', name: 'SendGrid API key', severity: 'high', regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { id: 'resend', name: 'Resend API key', severity: 'high', regex: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24,}\b/g },
  {
    id: 'google-api-key',
    name: 'Google API key',
    severity: 'medium',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    note: 'Firebase web keys are public by design; restrict this key by HTTP referrer and API in Google Cloud.',
  },
  {
    id: 'private-key',
    name: 'Private key',
    severity: 'high',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    id: 'database-url',
    name: 'Database URL with password',
    severity: 'high',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^\s:@/'"`]+:[^\s@/'"`]+@[^\s/'"`]+/g,
    mask: (m) => m.replace(/(:\/\/[^:]+:)[^@]+@/, '$1****@'),
    validate: (m) => {
      const [, password, host] = /:\/\/[^:]+:([^@]+)@([^\s/:'"`]+)/.exec(m) ?? [];
      if (!password || PLACEHOLDER.test(password)) return false;
      if (/^(localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|redis|mongo|host\.docker\.internal)$/i.test(host)) return false;
      return true;
    },
  },
];

// Variables that bundlers (Next.js, Vite, Expo, CRA, Astro/SvelteKit) inline into browser code.
export const PUBLIC_PREFIX = '(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)';
export const SECRET_WORDS = '(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|STRIPE_SK|SK_LIVE|OPENAI_API_KEY|ANTHROPIC_API_KEY|API_SECRET)';
// Only counts real uses: `X=` in an env file, or process.env.X / import.meta.env.X / env.X in code.
const VAR = String.raw`${PUBLIC_PREFIX}[A-Z0-9_]*${SECRET_WORDS}[A-Z0-9_]*`;
export const PUBLIC_SECRET_VAR = new RegExp(
  String.raw`^[ \t]*(?:export[ \t]+)?(${VAR})[ \t]*=|(?:process\.env|import\.meta\.env|\benv)\.(${VAR})\b`,
  'gm',
);

/** Keeps the first characters so the key can be identified, hides the rest. */
export function mask(secret) {
  const s = secret.replace(/\s+/g, ' ');
  if (s.startsWith('-----BEGIN')) return s;
  const visible = Math.min(12, Math.max(4, Math.floor(s.length / 4)));
  return `${s.slice(0, visible)}${'*'.repeat(Math.min(12, s.length - visible))}`;
}
