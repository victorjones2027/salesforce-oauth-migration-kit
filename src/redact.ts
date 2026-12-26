export interface RedactionResult {
  text: string;
  redacted: boolean;
}

const PLACEHOLDER_EXACT = new Set([
  '',
  '...',
  '<redacted>',
  '[redacted]',
  'redacted',
  'null',
  'none',
  'nil',
  'undefined',
  'true',
  'false',
  'changeme',
  'change-me',
  'change_me',
  'example',
  'placeholder',
  'secret',
  'password',
  'token',
  'your_password',
  'your-password',
  'your_security_token',
  'your-security-token',
  'your_client_secret',
  'your-client-secret',
  'your_consumer_secret',
  'your-consumer-secret',
  'your_consumer_key',
  'your-consumer-key',
  'your_token',
  'your-token',
  'your_session_id',
  'my_password',
  'my_token',
  'xxx',
  'xxxx',
  '*****',
  '********',
]);

const ENV_LOOKUP_PATTERN =
  /^(?:\$\{?[A-Z_][A-Z0-9_]*\}?|%[A-Z_][A-Z0-9_]*%|process\.env\.[A-Za-z0-9_]+|os\.environ(?:\.get)?\(|os\.getenv\(|os\.Getenv\(|getenv\(|\$_ENV\[|\$_SERVER\[|env\(|ENV\[|Deno\.env\.get\(|config\(|settings\.)/i;

function isSafePlaceholder(raw: string): boolean {
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, '').trim();
  if (trimmed.length === 0) return true;
  if (trimmed.startsWith('[REDACTED')) return true;
  if (/^<[^>]+>$/.test(trimmed)) return true;
  if (/^YOUR_[A-Z0-9_]+$/i.test(trimmed)) return true;
  if (/^REPLACE_WITH_[A-Z0-9_]+$/i.test(trimmed)) return true;
  if (/^EXAMPLE_[A-Z0-9_]+$/i.test(trimmed)) return true;
  if (/^\*+$/.test(trimmed)) return true;
  if (PLACEHOLDER_EXACT.has(trimmed.toLowerCase())) return true;
  if (ENV_LOOKUP_PATTERN.test(trimmed)) return true;
  if (/^\$[a-z_][a-z0-9_]*$/i.test(trimmed)) return true;
  return false;
}

const SENSITIVE_KEY =
  '(?:password|passwd|pwd|security[_-]?token|sf[_-]?security[_-]?token|salesforce[_-]?security[_-]?token|sfdc[_-]?security[_-]?token|sf[_-]?password|salesforce[_-]?password|sfdc[_-]?password|client[_-]?secret|sf[_-]?client[_-]?secret|salesforce[_-]?client[_-]?secret|consumer[_-]?secret|access[_-]?token|refresh[_-]?token|session[_-]?id|sessionId|assertion|private[_-]?key)';

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const PEM_HEADER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const SF_SESSION_TOKEN_RE = /\b00D[a-zA-Z0-9]{12,15}![a-zA-Z0-9_.-]{16,}\b/g;

const SF_CLIENT_ID_RE = /\b3MVG9[a-zA-Z0-9._]{30,}\b/g;

const BEARER_HEADER_RE = /(Authorization\s*[:=]\s*['"]?Bearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi;

const XML_SECRET_TAG_RE = new RegExp(
  `(<(?:[a-zA-Z0-9_-]+:)?(?:password|sessionId|securityToken|security_token|clientSecret|client_secret)>)(?!\\s*<)([^<]+)(<\\/(?:[a-zA-Z0-9_-]+:)?(?:password|sessionId|securityToken|security_token|clientSecret|client_secret)>)`,
  'gi',
);

const QUOTED_KV_RE = new RegExp(
  `((?:['"]?)${SENSITIVE_KEY}(?:['"]?)\\s*(?:=>|:|=)\\s*)(["'])([^"'\\r\\n]+)(\\2)`,
  'gi',
);

const GO_VALUES_KV_RE = new RegExp(
  `("${SENSITIVE_KEY}"\\s*:\\s*\\{\\s*")([^"\\r\\n]+)("\\s*\\})`,
  'gi',
);

const UNQUOTED_ASSIGN_RE = new RegExp(
  `(\\b${SENSITIVE_KEY}\\s*=\\s*)([^&"'\\s,;)}#]+)`,
  'gi',
);

const LOGIN_CALL_LITERAL_RE =
  /((?:\.|->)\s*login\s*\(\s*[^,\r\n]+,\s*)(["'])([^"'\r\n]{4,})(\2)/g;

const SIMPLE_SF_KWARG_RE =
  /(\b(?:password|security_token|client_secret|session_id)\s*=\s*)(["'])([^"'\r\n]+)(\2)/gi;

export function redactSecrets(input: string): RedactionResult {
  let text = input;
  let redacted = false;

  const mark = (replacement: string): string => {
    redacted = true;
    return replacement;
  };

  text = text.replace(PEM_BLOCK_RE, () => mark('[REDACTED_PRIVATE_KEY]'));
  text = text.replace(PEM_HEADER_RE, () => mark('[REDACTED_PRIVATE_KEY]'));
  text = text.replace(JWT_RE, () => mark('[REDACTED_JWT]'));
  text = text.replace(SF_SESSION_TOKEN_RE, () => mark('[REDACTED_SF_TOKEN]'));
  text = text.replace(SF_CLIENT_ID_RE, () => mark('[REDACTED_SF_CLIENT_ID]'));

  text = text.replace(BEARER_HEADER_RE, (_full, prefix: string, value: string) => {
    if (isSafePlaceholder(value)) return _full;
    return `${prefix}${mark('[REDACTED_TOKEN]')}`;
  });

  text = text.replace(XML_SECRET_TAG_RE, (full, open: string, val: string, close: string) => {
    if (isSafePlaceholder(val)) return full;
    return `${open}${mark('[REDACTED]')}${close}`;
  });

  text = text.replace(GO_VALUES_KV_RE, (full, prefix: string, val: string, suffix: string) => {
    if (isSafePlaceholder(val)) return full;
    return `${prefix}${mark('[REDACTED]')}${suffix}`;
  });

  text = text.replace(QUOTED_KV_RE, (full, prefix: string, quote: string, val: string, endQuote: string) => {
    if (isSafePlaceholder(val)) return full;
    return `${prefix}${quote}${mark('[REDACTED]')}${endQuote}`;
  });

  text = text.replace(SIMPLE_SF_KWARG_RE, (full, prefix: string, quote: string, val: string, endQuote: string) => {
    if (isSafePlaceholder(val)) return full;
    return `${prefix}${quote}${mark('[REDACTED]')}${endQuote}`;
  });

  text = text.replace(UNQUOTED_ASSIGN_RE, (full, prefix: string, val: string) => {
    if (isSafePlaceholder(val)) return full;
    // Do not redact simple variable references like `password = req.body.password`
    // unless it looks like an actual credential literal in an .env / query string.
    if (/^[a-zA-Z_][a-zA-Z0-9_.]*$/.test(val) && val.includes('.')) return full;
    if (/^[a-z_][a-z0-9_]*$/.test(val) && !prefix.includes('=&') && val.length < 10) return full;
    // Also skip obvious code identifier assignments (`password = pwd`, `security_token = token`)
    if (/^(?:password|passwd|pwd|token|secret|security_token|securityToken|client_secret|clientSecret|sessionId|session_id|assertion|pw|pass|tok)$/i.test(val)) {
      return full;
    }
    return `${prefix}${mark('[REDACTED]')}`;
  });

  text = text.replace(LOGIN_CALL_LITERAL_RE, (full, prefix: string, quote: string, val: string, endQuote: string) => {
    if (isSafePlaceholder(val)) return full;
    return `${prefix}${quote}${mark('[REDACTED]')}${endQuote}`;
  });

  return { text, redacted };
}

export function sanitizeSnippet(line: string, maxLength = 220): RedactionResult {
  const trimmed = line.trim();
  const res = redactSecrets(trimmed);
  const text =
    res.text.length > maxLength ? `${res.text.slice(0, maxLength - 3)}...` : res.text;
  return { text, redacted: res.redacted };
}
