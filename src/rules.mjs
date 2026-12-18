export const RULES = [
  {
    id: 'aws-access-key',
    description: 'AWS access key identifiers',
    regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  },
  {
    id: 'github-token',
    description: 'GitHub classic and fine-grained tokens',
    regex: /(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})/g,
  },
  {
    id: 'sk-api-key',
    description: 'API keys with an sk prefix',
    regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}/g,
  },
  {
    id: 'slack-token',
    description: 'Slack tokens',
    regex: /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  },
  {
    id: 'private-key',
    description: 'Private key headers',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    id: 'generic-secret',
    description: 'High-entropy password, secret, and token assignments',
    regex: /(?:password|passwd|secret|api_key|apikey|token)["'`]?\s*[=:]\s*["'`]?([^\s'"`,;]{12,})/gi,
    group: 1,
  },
];

// Values that are code or placeholders, not literal secrets: env lookups, function calls,
// template/shell variables and dotted references such as config.db.password.
export function looksLikeReference(value) {
  return /^[$%<{]|[()[\]{}<>]/.test(value)
    || /^(?:process\.env|os\.environ|import\.meta\.env|env)\b/i.test(value)
    || /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(value);
}

export function shannonEntropy(str) {
  if (!str.length) return 0;
  const counts = new Map();
  for (const char of str) counts.set(char, (counts.get(char) ?? 0) + 1);
  const length = [...str].length;
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}
