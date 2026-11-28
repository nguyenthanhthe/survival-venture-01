import type { Severity } from '@suite/reporters';
import { stripProtectedPlaceholders } from '../redaction/placeholders.js';
import { DETECTOR_PRIORITY, type RawCandidate } from '../types.js';
import { isAlreadyMaskedOrBenign, shannonEntropy } from './validators.js';

export interface SecretRuleMetadata {
  id: string;
  provider: string;
  type: string;
  title: string;
  severity: Severity;
  standards: readonly string[];
  remediation: string;
}

export interface SecretRuleDefinition extends SecretRuleMetadata {
  pattern: RegExp;
  captureGroup?: number;
  /** Optional contextual field name + standalone value pattern for structured segments (JSON/HAR/CSV/ENV/SQL) */
  contextKeyPattern?: RegExp;
  valuePattern?: RegExp;
  specificity?: number;
  validate?: (value: string) => boolean;
}

const STD_SECRET_CRED: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.5.17',
]);

const STD_CRYPTO_KEY: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-SC-12',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.8.24',
]);

const notMasked = (val: string): boolean => !isAlreadyMaskedOrBenign(val);
const notMaskedAndEntropy = (val: string): boolean => !isAlreadyMaskedOrBenign(val) && shannonEntropy(val) >= 3.0;
const hasDigit = (val: string): boolean => /\d/.test(val);
const hasHexMix = (val: string): boolean => /\d/.test(val) && /[a-f]/i.test(val);
const openaiValidate = (val: string): boolean => {
  if (/^sk-(?:proj|svcacct|admin)-/.test(val) || val.includes('T3BlbkFJ')) return true;
  if (!/\d/.test(val)) return false;
  if (/^[a-z]+(?:[-_][a-z]+)+$/.test(val)) return false;
  return true;
};
const resendValidate = (val: string): boolean => {
  if (!/\d/.test(val) || !/[A-Z]/.test(val)) return false;
  if (/^re_[a-z]+(?:_[a-z]+)+$/.test(val)) return false;
  return true;
};

function makeRule(spec: {
  id: string;
  provider: string;
  type: string;
  title?: string;
  severity: Severity;
  pattern: RegExp;
  captureGroup?: number;
  contextKeyPattern?: RegExp;
  valuePattern?: RegExp;
  specificity?: number;
  standards?: readonly string[];
  validate?: (val: string) => boolean;
}): SecretRuleDefinition {
  const humanType = spec.type
    .toLowerCase()
    .split('_')
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
  const rule: SecretRuleDefinition = {
    id: spec.id,
    provider: spec.provider,
    type: spec.type,
    title: spec.title ?? `${spec.provider} ${humanType}`,
    severity: spec.severity,
    standards: spec.standards ?? STD_SECRET_CRED,
    remediation: `Revoke and rotate the exposed ${spec.provider} ${spec.type.toLowerCase().replace(/_/g, ' ')} immediately, remove it from logs/configs, and load credentials from a secret manager.`,
    pattern: spec.pattern,
    specificity: spec.specificity ?? 5,
  };
  if (spec.captureGroup !== undefined) rule.captureGroup = spec.captureGroup;
  if (spec.contextKeyPattern !== undefined) rule.contextKeyPattern = spec.contextKeyPattern;
  if (spec.valuePattern !== undefined) rule.valuePattern = spec.valuePattern;
  if (spec.validate !== undefined) rule.validate = spec.validate;
  return rule;
}

/**
 * Complete 90-rule provider secret catalog spanning 83 distinct providers/vendors.
 * Every regex is strictly linear-time and ReDoS-safe.
 */
export const SECRET_RULE_DEFINITIONS: readonly SecretRuleDefinition[] = Object.freeze([
  // --- Cloud & Infrastructure ---
  makeRule({
    id: 'RT-SEC-AWS-ACCESS-KEY',
    provider: 'AWS',
    type: 'AWS_ACCESS_KEY',
    title: 'AWS Access Key ID',
    severity: 'critical',
    pattern: /(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  }),
  makeRule({
    id: 'RT-SEC-AWS-SECRET-KEY',
    provider: 'AWS',
    type: 'AWS_SECRET_KEY',
    title: 'AWS Secret Access Key',
    severity: 'critical',
    pattern:
      /(?:\baws_secret_access_key\b|\baws[_-]?secret[_-]?(?:access[_-]?)?key\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:aws_secret_access_key|aws[_-]?secret[_-]?(?:access[_-]?)?key)$/i,
    valuePattern: /^([A-Za-z0-9/+=]{40})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-AWS-SESSION-TOKEN',
    provider: 'AWS',
    type: 'AWS_SESSION_TOKEN',
    title: 'AWS Temporary Session Token',
    severity: 'critical',
    pattern:
      /(?:\baws_session_token\b|\bx-amz-security-token\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?((?:IQoJb3JpZ2luX2Vj|FwoGZXIvYXdz)[A-Za-z0-9/+=]{80,2048})(?![A-Za-z0-9/+=])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:aws_session_token|x-amz-security-token)$/i,
    valuePattern: /^((?:IQoJb3JpZ2luX2Vj|FwoGZXIvYXdz)[A-Za-z0-9/+=]{80,2048})$/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-GCP-API-KEY',
    provider: 'Google Cloud',
    type: 'GOOGLE_API_KEY',
    title: 'Google Cloud / Firebase API Key',
    severity: 'high',
    pattern: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-GCP-OAUTH-TOKEN',
    provider: 'Google Cloud',
    type: 'GOOGLE_OAUTH_TOKEN',
    title: 'Google OAuth2 Access Token',
    severity: 'critical',
    pattern: /\bya29\.[0-9A-Za-z_-]{20,256}(?![0-9A-Za-z_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-AZURE-STORAGE-KEY',
    provider: 'Microsoft Azure',
    type: 'AZURE_STORAGE_KEY',
    title: 'Azure Storage Account Key',
    severity: 'critical',
    pattern:
      /(?:\bAccountKey\b|\bAZURE_STORAGE_KEY\b)[ \t]{0,4}=[ \t]{0,4}["']?([A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])/g,
    captureGroup: 1,
    contextKeyPattern: /^(?:AccountKey|AZURE_STORAGE_KEY)$/i,
    valuePattern: /^([A-Za-z0-9+/]{86}==)$/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-AZURE-SAS-TOKEN',
    provider: 'Microsoft Azure',
    type: 'AZURE_SAS_TOKEN',
    title: 'Azure Shared Access Signature (SAS) Token',
    severity: 'critical',
    pattern:
      /\bsv=\d{4}-\d{2}-\d{2}&s[a-z]=[^&\s"'<>]{1,32}(?:&[a-z]{1,4}=[^&\s"'<>]{1,64}){1,8}&sig=[A-Za-z0-9%+/=]{20,128}(?![A-Za-z0-9%+/=])/g,
  }),
  makeRule({
    id: 'RT-SEC-DIGITALOCEAN-TOKEN',
    provider: 'DigitalOcean',
    type: 'DIGITALOCEAN_TOKEN',
    severity: 'critical',
    pattern: /\b(?:dop|doo|dor)_v1_[0-9a-f]{64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-CLOUDFLARE-ORIGIN-CA',
    provider: 'Cloudflare',
    type: 'CLOUDFLARE_ORIGIN_CA_KEY',
    severity: 'critical',
    pattern: /\bv1\.0-[0-9a-f]{24}-[0-9a-f]{146}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-ALIBABA-ACCESS-KEY',
    provider: 'Alibaba Cloud',
    type: 'ALIBABA_ACCESS_KEY',
    severity: 'high',
    pattern: /\bLTAI[A-Za-z0-9]{12,20}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-SCALEWAY-KEY',
    provider: 'Scaleway',
    type: 'SCALEWAY_ACCESS_KEY',
    severity: 'high',
    pattern: /\bSCW[A-Z0-9]{17}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-FLYIO-TOKEN',
    provider: 'Fly.io',
    type: 'FLYIO_TOKEN',
    severity: 'critical',
    pattern: /\b(?:fo1|fm1[ar]|fm2)_[A-Za-z0-9_-]{32,256}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-RENDER-API-KEY',
    provider: 'Render',
    type: 'RENDER_API_KEY',
    severity: 'high',
    pattern: /\brnd_[A-Za-z0-9]{24,64}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-VERCEL-TOKEN',
    provider: 'Vercel',
    type: 'VERCEL_TOKEN',
    severity: 'critical',
    pattern: /\bvc[pia]_[A-Za-z0-9]{24,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-NETLIFY-TOKEN',
    provider: 'Netlify',
    type: 'NETLIFY_TOKEN',
    severity: 'critical',
    pattern: /\bnfp_[A-Za-z0-9]{36,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-HEROKU-API-KEY',
    provider: 'Heroku',
    type: 'HEROKU_API_KEY',
    severity: 'critical',
    pattern: /\bHRKU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  }),
  makeRule({
    id: 'RT-SEC-VAULT-TOKEN',
    provider: 'HashiCorp Vault',
    type: 'HASHICORP_VAULT_TOKEN',
    severity: 'critical',
    pattern: /\bhv[sbr]\.[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-TERRAFORM-TOKEN',
    provider: 'Terraform Cloud',
    type: 'TERRAFORM_CLOUD_TOKEN',
    severity: 'critical',
    pattern: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,70}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-PULUMI-TOKEN',
    provider: 'Pulumi',
    type: 'PULUMI_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\bpul-[0-9a-f]{40}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-DOPPLER-TOKEN',
    provider: 'Doppler',
    type: 'DOPPLER_TOKEN',
    severity: 'critical',
    pattern: /\bdp\.(?:pt|st|sa|scim|audit|ct)\.[A-Za-z0-9]{40,44}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-ONEPASSWORD-KEY',
    provider: '1Password',
    type: 'ONEPASSWORD_SERVICE_TOKEN',
    severity: 'critical',
    pattern: /(?<![A-Za-z0-9])ops_eyJ[A-Za-z0-9+/=_-]{64,2048}(?![A-Za-z0-9+/=_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-TAILSCALE-KEY',
    provider: 'Tailscale',
    type: 'TAILSCALE_API_KEY',
    severity: 'critical',
    pattern: /\btskey-(?:auth|api|client)-[A-Za-z0-9]{10,24}-[A-Za-z0-9]{20,64}\b/g,
  }),

  // --- Source Control, Package Registries & CI/CD ---
  makeRule({
    id: 'RT-SEC-GITHUB-CLASSIC',
    provider: 'GitHub',
    type: 'GITHUB_TOKEN',
    title: 'GitHub Classic Personal Access / OAuth Token',
    severity: 'critical',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-GITHUB-PAT',
    provider: 'GitHub',
    type: 'GITHUB_FINE_GRAINED_PAT',
    title: 'GitHub Fine-Grained Personal Access Token',
    severity: 'critical',
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-GITLAB-TOKEN',
    provider: 'GitLab',
    type: 'GITLAB_TOKEN',
    severity: 'critical',
    pattern: /\b(?:glpat|gldt|glrt|gloas|glimt|glcbt)-[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-BITBUCKET-TOKEN',
    provider: 'Bitbucket',
    type: 'BITBUCKET_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\bATBB[A-Za-z0-9]{28,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-ATLASSIAN-TOKEN',
    provider: 'Atlassian',
    type: 'ATLASSIAN_API_TOKEN',
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])ATATT3xFfGF0[A-Za-z0-9_=+-]{60,256}(?![A-Za-z0-9_=+-])/g,
  }),
  makeRule({
    id: 'RT-SEC-NPM-TOKEN',
    provider: 'npm',
    type: 'NPM_TOKEN',
    severity: 'critical',
    pattern: /\bnpm_[A-Za-z0-9]{30,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-PYPI-TOKEN',
    provider: 'PyPI',
    type: 'PYPI_TOKEN',
    severity: 'critical',
    pattern: /\bpypi-[A-Za-z0-9_-]{30,256}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-RUBYGEMS-KEY',
    provider: 'RubyGems',
    type: 'RUBYGEMS_API_KEY',
    severity: 'high',
    pattern: /\brubygems_[0-9a-f]{48}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-CRATESIO-TOKEN',
    provider: 'Crates.io',
    type: 'CRATESIO_TOKEN',
    severity: 'high',
    pattern: /\bcio[A-Za-z0-9]{32}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-NUGET-KEY',
    provider: 'NuGet',
    type: 'NUGET_API_KEY',
    severity: 'high',
    pattern: /\boy2[a-z0-9]{43}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-DOCKERHUB-PAT',
    provider: 'Docker Hub',
    type: 'DOCKERHUB_PAT',
    severity: 'critical',
    pattern: /\bdckr_pat_[A-Za-z0-9_-]{27,64}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-CLOJARS-TOKEN',
    provider: 'Clojars',
    type: 'CLOJARS_DEPLOY_TOKEN',
    severity: 'high',
    pattern: /\bCLOJARS_[0-9a-f]{60}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-CIRCLECI-TOKEN',
    provider: 'CircleCI',
    type: 'CIRCLECI_TOKEN',
    severity: 'critical',
    pattern: /\bCCIPAT_[A-Za-z0-9]{22}_[0-9a-f]{40}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-BUILDKITE-TOKEN',
    provider: 'Buildkite',
    type: 'BUILDKITE_TOKEN',
    severity: 'critical',
    pattern: /\bbk(?:ua|pt|ag)_[0-9a-f]{40}\b/g,
    validate: hasHexMix,
  }),

  // --- AI & LLM Providers ---
  makeRule({
    id: 'RT-SEC-OPENAI-KEY',
    provider: 'OpenAI',
    type: 'OPENAI_API_KEY',
    severity: 'critical',
    pattern: /\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])/g,
    validate: openaiValidate,
  }),
  makeRule({
    id: 'RT-SEC-ANTHROPIC-KEY',
    provider: 'Anthropic',
    type: 'ANTHROPIC_API_KEY',
    severity: 'critical',
    pattern: /\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])/g,
    specificity: 10,
  }),
  makeRule({
    id: 'RT-SEC-HUGGINGFACE-TOKEN',
    provider: 'Hugging Face',
    type: 'HUGGINGFACE_TOKEN',
    severity: 'high',
    pattern: /\bhf_[A-Za-z0-9]{25,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-REPLICATE-TOKEN',
    provider: 'Replicate',
    type: 'REPLICATE_API_TOKEN',
    severity: 'high',
    pattern: /\br8_[A-Za-z0-9]{37}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-GROQ-KEY',
    provider: 'Groq',
    type: 'GROQ_API_KEY',
    severity: 'high',
    pattern: /\bgsk_[A-Za-z0-9]{48,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-PERPLEXITY-KEY',
    provider: 'Perplexity',
    type: 'PERPLEXITY_API_KEY',
    severity: 'high',
    pattern: /\bpplx-[A-Za-z0-9]{44,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-XAI-KEY',
    provider: 'xAI',
    type: 'XAI_API_KEY',
    severity: 'high',
    pattern: /\bxai-[A-Za-z0-9]{48,128}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-OPENROUTER-KEY',
    provider: 'OpenRouter',
    type: 'OPENROUTER_API_KEY',
    severity: 'high',
    pattern: /\bsk-or-v1-[0-9a-f]{64}\b/g,
    specificity: 10,
  }),
  makeRule({
    id: 'RT-SEC-FIREWORKS-KEY',
    provider: 'Fireworks AI',
    type: 'FIREWORKS_API_KEY',
    severity: 'high',
    pattern: /\bfw_[A-Za-z0-9]{24,64}\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-COHERE-KEY',
    provider: 'Cohere',
    type: 'COHERE_API_KEY',
    severity: 'high',
    pattern:
      /(?:\bcohere[_-]?api[_-]?key\b|\bCO_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9]{40})(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:cohere[_-]?api[_-]?key|CO_API_KEY)$/i,
    valuePattern: /^([A-Za-z0-9]{40})$/g,
    validate: notMasked,
  }),

  // --- Payments & Fintech ---
  makeRule({
    id: 'RT-SEC-STRIPE-SECRET',
    provider: 'Stripe',
    type: 'STRIPE_API_KEY',
    title: 'Stripe Secret / Restricted API Key',
    severity: 'critical',
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-STRIPE-WEBHOOK',
    provider: 'Stripe',
    type: 'STRIPE_WEBHOOK_SECRET',
    title: 'Stripe Webhook Signing Secret',
    severity: 'high',
    pattern: /\bwhsec_[A-Za-z0-9]{20,128}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-SQUARE-TOKEN',
    provider: 'Square',
    type: 'SQUARE_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,64}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-SHOPIFY-TOKEN',
    provider: 'Shopify',
    type: 'SHOPIFY_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32,64}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-PAYPAL-TOKEN',
    provider: 'PayPal',
    type: 'PAYPAL_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\baccess_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f]{32}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-PLAID-TOKEN',
    provider: 'Plaid',
    type: 'PLAID_ACCESS_TOKEN',
    severity: 'critical',
    pattern:
      /\baccess-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-PADDLE-KEY',
    provider: 'Paddle',
    type: 'PADDLE_API_KEY',
    severity: 'critical',
    pattern: /\bpdl_(?:live|sdbx)_apikey_[A-Za-z0-9_-]{32,128}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-POLAR-TOKEN',
    provider: 'Polar',
    type: 'POLAR_ACCESS_TOKEN',
    severity: 'critical',
    pattern: /\bpolar_oat_[A-Za-z0-9_-]{32,128}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-FLUTTERWAVE-KEY',
    provider: 'Flutterwave',
    type: 'FLUTTERWAVE_SECRET_KEY',
    severity: 'critical',
    pattern: /\bFLWSECK(?:_TEST)?-[0-9a-f]{32}-X\b/g,
  }),

  // --- Messaging, Chat & Email ---
  makeRule({
    id: 'RT-SEC-SLACK-TOKEN',
    provider: 'Slack',
    type: 'SLACK_TOKEN',
    severity: 'high',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,256}(?![0-9A-Za-z-])/g,
  }),
  makeRule({
    id: 'RT-SEC-SLACK-WEBHOOK',
    provider: 'Slack',
    type: 'SLACK_WEBHOOK_URL',
    severity: 'high',
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,32}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-DISCORD-WEBHOOK',
    provider: 'Discord',
    type: 'DISCORD_WEBHOOK_URL',
    severity: 'high',
    pattern:
      /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,72}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-TELEGRAM-BOT-TOKEN',
    provider: 'Telegram',
    type: 'TELEGRAM_BOT_TOKEN',
    severity: 'high',
    pattern: /\b\d{8,11}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-TWILIO-KEY',
    provider: 'Twilio',
    type: 'TWILIO_API_KEY',
    severity: 'high',
    pattern: /\bSK[0-9a-f]{32}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-SENDGRID-KEY',
    provider: 'SendGrid',
    type: 'SENDGRID_API_KEY',
    severity: 'high',
    pattern: /\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-MAILGUN-KEY',
    provider: 'Mailgun',
    type: 'MAILGUN_API_KEY',
    severity: 'high',
    pattern: /\bkey-[0-9a-f]{32}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-MAILCHIMP-KEY',
    provider: 'Mailchimp',
    type: 'MAILCHIMP_API_KEY',
    severity: 'high',
    pattern: /\b[0-9a-f]{32}-us\d{1,2}\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-RESEND-KEY',
    provider: 'Resend',
    type: 'RESEND_API_KEY',
    severity: 'high',
    pattern: /\bre_[A-Za-z0-9_]{24,64}\b/g,
    validate: resendValidate,
  }),
  makeRule({
    id: 'RT-SEC-POSTMARK-TOKEN',
    provider: 'Postmark',
    type: 'POSTMARK_SERVER_TOKEN',
    severity: 'high',
    pattern:
      /(?:\bX-Postmark-Server-Token\b|\bPOSTMARK_(?:SERVER|ACCOUNT)_TOKEN\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:X-Postmark-Server-Token|POSTMARK_(?:SERVER|ACCOUNT)_TOKEN)$/i,
    valuePattern: /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/gi,
    validate: notMasked,
  }),

  // --- Databases, Observability & SaaS ---
  makeRule({
    id: 'RT-SEC-SUPABASE-KEY',
    provider: 'Supabase',
    type: 'SUPABASE_SECRET_KEY',
    severity: 'critical',
    pattern: /\b(?:sbp_[0-9a-f]{40}(?![0-9a-f])|sb_secret_[A-Za-z0-9_-]{24,64}(?![A-Za-z0-9_-]))/g,
  }),
  makeRule({
    id: 'RT-SEC-PLANETSCALE-TOKEN',
    provider: 'PlanetScale',
    type: 'PLANETSCALE_TOKEN',
    severity: 'critical',
    pattern: /\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{32,64}(?![A-Za-z0-9_.-])/g,
  }),
  makeRule({
    id: 'RT-SEC-NEON-KEY',
    provider: 'Neon',
    type: 'NEON_API_KEY',
    severity: 'critical',
    pattern: /\bnapi_[A-Za-z0-9]{48,80}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-DATADOG-KEY',
    provider: 'Datadog',
    type: 'DATADOG_API_KEY',
    severity: 'high',
    pattern:
      /(?:\bDD_API_KEY\b|\bDD_APP_KEY\b|\bDATADOG_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{32,40})(?![0-9a-f])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:DD_API_KEY|DD_APP_KEY|DATADOG_API_KEY)$/i,
    valuePattern: /^([0-9a-f]{32,40})$/gi,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-SENTRY-TOKEN',
    provider: 'Sentry',
    type: 'SENTRY_AUTH_TOKEN',
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])sntry[su]_[A-Za-z0-9+/=_-]{48,256}(?![A-Za-z0-9+/=_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-NEWRELIC-KEY',
    provider: 'New Relic',
    type: 'NEWRELIC_API_KEY',
    severity: 'high',
    pattern: /\bNRAK-[A-Z0-9]{27}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-GRAFANA-TOKEN',
    provider: 'Grafana',
    type: 'GRAFANA_API_TOKEN',
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])(?:glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}(?![A-Za-z0-9])|glc_eyJ[A-Za-z0-9+/=_-]{32,256}(?![A-Za-z0-9+/=_-]))/g,
  }),
  makeRule({
    id: 'RT-SEC-POSTHOG-KEY',
    provider: 'PostHog',
    type: 'POSTHOG_API_KEY',
    severity: 'high',
    pattern: /\bph[cx]_[A-Za-z0-9]{32,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-LINEAR-KEY',
    provider: 'Linear',
    type: 'LINEAR_API_KEY',
    severity: 'high',
    pattern: /\blin_api_[A-Za-z0-9]{32,64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-NOTION-TOKEN',
    provider: 'Notion',
    type: 'NOTION_API_TOKEN',
    severity: 'high',
    pattern: /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,64})\b/g,
    validate: hasDigit,
  }),
  makeRule({
    id: 'RT-SEC-AIRTABLE-PAT',
    provider: 'Airtable',
    type: 'AIRTABLE_PAT',
    severity: 'high',
    pattern: /\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-FIGMA-PAT',
    provider: 'Figma',
    type: 'FIGMA_PAT',
    severity: 'high',
    pattern: /\bfigd_[A-Za-z0-9_-]{40,64}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-HUBSPOT-PAT',
    provider: 'HubSpot',
    type: 'HUBSPOT_PAT',
    severity: 'high',
    pattern: /\bpat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-MAPBOX-SECRET',
    provider: 'Mapbox',
    type: 'MAPBOX_SECRET_TOKEN',
    severity: 'high',
    pattern: /\bsk\.eyJ[A-Za-z0-9_-]{32,256}\.[A-Za-z0-9_-]{16,128}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-DROPBOX-TOKEN',
    provider: 'Dropbox',
    type: 'DROPBOX_ACCESS_TOKEN',
    severity: 'high',
    pattern: /\bsl\.[A-Za-z0-9_-]{80,256}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-ALGOLIA-KEY',
    provider: 'Algolia',
    type: 'ALGOLIA_ADMIN_KEY',
    severity: 'high',
    pattern:
      /(?:\bALGOLIA_ADMIN_KEY\b|\bALGOLIA_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{32})(?![0-9a-f])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:ALGOLIA_ADMIN_KEY|ALGOLIA_API_KEY)$/i,
    valuePattern: /^([0-9a-f]{32})$/gi,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-POSTMAN-KEY',
    provider: 'Postman',
    type: 'POSTMAN_API_KEY',
    severity: 'high',
    pattern: /\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-DATABRICKS-TOKEN',
    provider: 'Databricks',
    type: 'DATABRICKS_PAT',
    severity: 'critical',
    pattern: /\bdapi[0-9a-f]{32}(?:-\d)?\b/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-LAUNCHDARKLY-KEY',
    provider: 'LaunchDarkly',
    type: 'LAUNCHDARKLY_SDK_KEY',
    severity: 'high',
    pattern: /\bsdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-CONTENTFUL-TOKEN',
    provider: 'Contentful',
    type: 'CONTENTFUL_CMA_TOKEN',
    severity: 'high',
    pattern: /\bCFPAT-[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-TYPEFORM-TOKEN',
    provider: 'Typeform',
    type: 'TYPEFORM_PAT',
    severity: 'high',
    pattern: /\btfp_[A-Za-z0-9]{44}_[A-Za-z0-9]{14}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-ASANA-PAT',
    provider: 'Asana',
    type: 'ASANA_PAT',
    severity: 'high',
    pattern: /\b[12]\/\d{13,16}:[0-9a-f]{32}\b/g,
  }),
  makeRule({
    id: 'RT-SEC-CLOUDINARY-URL',
    provider: 'Cloudinary',
    type: 'CLOUDINARY_URL',
    severity: 'critical',
    pattern: /\bcloudinary:\/\/\d{10,20}:[A-Za-z0-9_-]{20,40}@[a-z0-9_-]{2,64}(?![a-z0-9_-])/g,
  }),
  makeRule({
    id: 'RT-SEC-SNYK-TOKEN',
    provider: 'Snyk',
    type: 'SNYK_TOKEN',
    severity: 'high',
    pattern:
      /(?:\bSNYK_TOKEN\b|\bSNYK_API_TOKEN\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:SNYK_TOKEN|SNYK_API_TOKEN)$/i,
    valuePattern: /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/gi,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-AGE-SECRET-KEY',
    provider: 'age',
    type: 'AGE_SECRET_KEY',
    title: 'age Encryption Secret Key',
    severity: 'critical',
    standards: STD_CRYPTO_KEY,
    pattern: /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/g,
  }),

  // --- 2026 AI Agents, Vector/ML, Serverless & Payment Providers (v1.1.0) ---
  makeRule({
    id: 'RT-SEC-TAVILY-KEY',
    provider: 'Tavily',
    type: 'TAVILY_API_KEY',
    title: 'Tavily AI Search API Key',
    severity: 'high',
    pattern: /\btvly-(?:dev-|prod-)?[A-Za-z0-9_-]{24,64}(?![A-Za-z0-9_-])/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-LANGSMITH-KEY',
    provider: 'LangSmith',
    type: 'LANGSMITH_API_KEY',
    title: 'LangSmith / LangChain API Key',
    severity: 'high',
    pattern: /\blsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}(?![0-9a-f])/gi,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-PINECONE-KEY',
    provider: 'Pinecone',
    type: 'PINECONE_API_KEY',
    title: 'Pinecone Vector DB API Key',
    severity: 'high',
    pattern: /\bpcsk_[A-Za-z0-9_-]{40,80}(?![A-Za-z0-9_-])/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-TOGETHER-KEY',
    provider: 'Together AI',
    type: 'TOGETHER_API_KEY',
    title: 'Together AI API Key',
    severity: 'high',
    pattern: /\btgp_v1_[A-Za-z0-9_-]{32,80}(?![A-Za-z0-9_-])/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-ELEVENLABS-KEY',
    provider: 'ElevenLabs',
    type: 'ELEVENLABS_API_KEY',
    title: 'ElevenLabs Voice AI API Key',
    severity: 'high',
    pattern: /\bsk_[0-9a-f]{48}(?![0-9a-f])/g,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-CREEM-KEY',
    provider: 'Creem',
    type: 'CREEM_API_KEY',
    title: 'Creem MoR API Key',
    severity: 'critical',
    pattern: /\bcreem_(?:test_)?[A-Za-z0-9]{24,64}(?![A-Za-z0-9])/g,
    validate: notMasked,
  }),
  makeRule({
    id: 'RT-SEC-CLOUDFLARE-API-TOKEN',
    provider: 'Cloudflare',
    type: 'CLOUDFLARE_API_TOKEN',
    title: 'Cloudflare Scoped API Token',
    severity: 'critical',
    pattern:
      /(?:\bCLOUDFLARE_API_TOKEN\b|\bCF_API_TOKEN\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9_-]{40})(?![A-Za-z0-9_-])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN)$/i,
    valuePattern: /^([A-Za-z0-9_-]{40})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-DEEPSEEK-KEY',
    provider: 'DeepSeek',
    type: 'DEEPSEEK_API_KEY',
    title: 'DeepSeek API Key',
    severity: 'high',
    pattern:
      /(?:\bDEEPSEEK_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?(sk-[0-9a-f]{32})(?![0-9a-f])/gi,
    captureGroup: 1,
    contextKeyPattern: /^DEEPSEEK_API_KEY$/i,
    valuePattern: /^(sk-[0-9a-f]{32})$/gi,
    specificity: 8,
    validate: hasHexMix,
  }),
  makeRule({
    id: 'RT-SEC-MISTRAL-KEY',
    provider: 'Mistral AI',
    type: 'MISTRAL_API_KEY',
    title: 'Mistral AI API Key',
    severity: 'high',
    pattern:
      /(?:\bMISTRAL_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9]{32})(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    contextKeyPattern: /^MISTRAL_API_KEY$/i,
    valuePattern: /^([A-Za-z0-9]{32})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-WANDB-KEY',
    provider: 'Weights & Biases',
    type: 'WANDB_API_KEY',
    title: 'Weights & Biases API Key',
    severity: 'high',
    pattern:
      /(?:\bWANDB_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{40})(?![0-9a-f])/gi,
    captureGroup: 1,
    contextKeyPattern: /^WANDB_API_KEY$/i,
    valuePattern: /^([0-9a-f]{40})$/gi,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-UPSTASH-TOKEN',
    provider: 'Upstash',
    type: 'UPSTASH_REDIS_TOKEN',
    title: 'Upstash Redis REST Token',
    severity: 'high',
    pattern:
      /(?:\bUPSTASH_REDIS_REST_TOKEN\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9=_-]{32,128})(?![A-Za-z0-9=_-])/gi,
    captureGroup: 1,
    contextKeyPattern: /^UPSTASH_REDIS_REST_TOKEN$/i,
    valuePattern: /^([A-Za-z0-9=_-]{32,128})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-GUMROAD-TOKEN',
    provider: 'Gumroad',
    type: 'GUMROAD_ACCESS_TOKEN',
    title: 'Gumroad API Access Token',
    severity: 'critical',
    pattern:
      /(?:\bGUMROAD_ACCESS_TOKEN\b|\bGUMROAD_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9_-]{24,128})(?![A-Za-z0-9_-])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:GUMROAD_ACCESS_TOKEN|GUMROAD_API_KEY)$/i,
    valuePattern: /^([A-Za-z0-9_-]{24,128})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-FIRECRAWL-KEY',
    provider: 'Firecrawl',
    type: 'FIRECRAWL_API_KEY',
    title: 'Firecrawl API Key',
    severity: 'high',
    pattern: /\bfc-[0-9a-f]{32}\b/gi,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-BRAVE-SEARCH-KEY',
    provider: 'Brave Search',
    type: 'BRAVE_SEARCH_API_KEY',
    title: 'Brave Search API Key',
    severity: 'high',
    pattern: /\bBSA[A-Za-z0-9_-]{24,48}\b/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-E2B-KEY',
    provider: 'E2B',
    type: 'E2B_API_KEY',
    title: 'E2B Sandbox API Key',
    severity: 'critical',
    pattern: /\be2b_[0-9a-f]{36,48}\b/gi,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-BROWSERBASE-KEY',
    provider: 'Browserbase',
    type: 'BROWSERBASE_API_KEY',
    title: 'Browserbase API Key',
    severity: 'high',
    pattern: /\bbb_live_[A-Za-z0-9_-]{24,64}\b/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-XAI-KEY',
    provider: 'xAI',
    type: 'XAI_API_KEY',
    title: 'xAI Grok API Key',
    severity: 'critical',
    pattern: /\bxai-[A-Za-z0-9_-]{40,96}\b/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-POLAR-TOKEN',
    provider: 'Polar',
    type: 'POLAR_ACCESS_TOKEN',
    title: 'Polar Organization Access Token',
    severity: 'critical',
    pattern: /\bpolar_oat_[A-Za-z0-9_-]{32,96}\b/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-EXA-KEY',
    provider: 'Exa',
    type: 'EXA_API_KEY',
    title: 'Exa Search API Key',
    severity: 'high',
    pattern:
      /(?:\bEXA_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{24,64})(?![A-Za-z0-9_-])/gi,
    captureGroup: 1,
    contextKeyPattern: /^EXA_API_KEY$/i,
    valuePattern: /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{24,64})$/gi,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-COHERE-KEY',
    provider: 'Cohere',
    type: 'COHERE_API_KEY',
    title: 'Cohere API Key',
    severity: 'high',
    pattern:
      /(?:\bCOHERE_API_KEY\b|\bCO_API_KEY\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9]{36,48})(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:COHERE_API_KEY|CO_API_KEY)$/i,
    valuePattern: /^([A-Za-z0-9]{36,48})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-MODAL-SECRET',
    provider: 'Modal',
    type: 'MODAL_TOKEN_SECRET',
    title: 'Modal Serverless Token Secret',
    severity: 'critical',
    pattern:
      /(?:\bMODAL_TOKEN_SECRET\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?(as-[A-Za-z0-9]{20,36})(?![A-Za-z0-9])/gi,
    captureGroup: 1,
    contextKeyPattern: /^MODAL_TOKEN_SECRET$/i,
    valuePattern: /^(as-[A-Za-z0-9]{20,36})$/g,
    validate: notMaskedAndEntropy,
  }),
  makeRule({
    id: 'RT-SEC-TURSO-TOKEN',
    provider: 'Turso',
    type: 'TURSO_AUTH_TOKEN',
    title: 'Turso Database Auth Token',
    severity: 'critical',
    pattern:
      /(?:\bTURSO_AUTH_TOKEN\b|\bLIBSQL_AUTH_TOKEN\b)["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9._-]{32,256})(?![A-Za-z0-9._-])/gi,
    captureGroup: 1,
    contextKeyPattern: /^(?:TURSO_AUTH_TOKEN|LIBSQL_AUTH_TOKEN)$/i,
    valuePattern: /^([A-Za-z0-9._-]{32,256})$/g,
    validate: notMaskedAndEntropy,
  }),
]);

export const SECRET_DETECTOR_RULES: readonly SecretRuleMetadata[] = Object.freeze(
  SECRET_RULE_DEFINITIONS.map((r) =>
    Object.freeze({
      id: r.id,
      provider: r.provider,
      type: r.type,
      title: r.title,
      severity: r.severity,
      standards: r.standards,
      remediation: r.remediation,
    }),
  ),
);

export const SECRET_PROVIDER_COUNT: number = new Set(
  SECRET_RULE_DEFINITIONS.map((r) => r.provider),
).size;

/**
 * Runs all 102 provider secret rules against `text` (and supports contextual field-value
 * matching when `fieldName` is supplied by JSON/HAR/CSV/ENV/SQL parsers).
 */
export function scanProviderSecrets(
  text: string,
  fieldName?: string,
  knownTypes?: ReadonlySet<string>,
): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (text.length < 12) return out;
  const cleanFieldName =
    fieldName !== undefined ? stripProtectedPlaceholders(fieldName, knownTypes) : undefined;

  for (let i = 0; i < SECRET_RULE_DEFINITIONS.length; i += 1) {
    const rule = SECRET_RULE_DEFINITIONS[i];
    if (!rule) continue;

    // 1. Standard inline scan (reuse precompiled module-level regex via lastIndex = 0)
    const re = rule.pattern;
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      const grpIdx = rule.captureGroup ?? 0;
      const val = grpIdx > 0 ? m[grpIdx] : m[0];
      if (!val) continue;

      if (rule.validate && !rule.validate(val)) continue;

      let start = m.index;
      if (grpIdx > 0) {
        const subOffset = m[0].lastIndexOf(val);
        if (subOffset >= 0) {
          start = m.index + subOffset;
        }
      }

      out.push({
        ruleId: rule.id,
        type: rule.type,
        provider: rule.provider,
        category: 'secret',
        title: rule.title,
        message: `Detected ${rule.title} (${rule.provider}).`,
        severity: rule.severity,
        standards: rule.standards,
        remediation: rule.remediation,
        start,
        end: start + val.length,
        rawValue: val,
        priorityTier: DETECTOR_PRIORITY.EXPLICIT_SECRET,
        specificity: rule.specificity ?? 5,
        confidence: 0.96,
      });
    }

    // 2. Structured segment contextual match (e.g., JSON/ENV/CSV where fieldName is "AWS_SECRET_ACCESS_KEY")
    if (
      cleanFieldName &&
      rule.contextKeyPattern &&
      rule.valuePattern &&
      rule.contextKeyPattern.test(cleanFieldName)
    ) {
      const vre = rule.valuePattern;
      vre.lastIndex = 0;
      let vm: RegExpExecArray | null;
      while ((vm = vre.exec(text)) !== null) {
        if (vm[0].length === 0) {
          vre.lastIndex += 1;
          continue;
        }
        const val = vm[1] ?? vm[0];
        if (!val) continue;
        if (rule.validate && !rule.validate(val)) continue;
        const start = vm.index + vm[0].indexOf(val);
        out.push({
          ruleId: rule.id,
          type: rule.type,
          provider: rule.provider,
          category: 'secret',
          title: rule.title,
          message: `Detected ${rule.title} (${rule.provider}).`,
          severity: rule.severity,
          standards: rule.standards,
          remediation: rule.remediation,
          start,
          end: start + val.length,
          rawValue: val,
          priorityTier: DETECTOR_PRIORITY.EXPLICIT_SECRET,
          specificity: rule.specificity ?? 5,
          confidence: 0.96,
          contextKey: fieldName,
        });
      }
    }
  }

  return out;
}
