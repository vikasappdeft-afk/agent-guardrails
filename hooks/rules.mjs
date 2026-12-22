// The rule set, kept as data so it is easy to read, review and test.
// Each command rule is [pattern, decision, reason]. The first match wins, so order matters:
// narrower rules (force-push) sit above broader ones (any push).

export const DENY = 'deny';
export const ASK = 'ask';

// Files whose contents must never reach the model or a commit.
const SECRET_NAMES = [
  String.raw`\.env(?:\.(?!example\b|sample\b|template\b)[\w.-]+)?`,
  String.raw`[\w.-]*\.(?:pem|key|p12|pfx|jks|keystore|ppk)`,
  String.raw`id_(?:rsa|dsa|ecdsa|ed25519)`,
  String.raw`\.(?:npmrc|pypirc|netrc|pgpass|git-credentials)`,
  String.raw`\.aws/(?:credentials|config)`,
  String.raw`\.kube/config`,
  String.raw`[\w.-]*(?:service[-_]?account|credentials)[\w.-]*\.json`,
];
export const SECRET_FILE = new RegExp(String.raw`(?:^|[\s/"'=:(])(?:` + SECRET_NAMES.join('|') + String.raw`)(?=$|[\s"';|&)<>])`, 'i');

// Commands that touch a secret file only by name (exists? permissions? ignored?) are fine.
export const NAME_ONLY = /^\s*(?:ls|stat|test|\[|chmod|chown|touch|git\s+(?:check-ignore|status|rm\s+--cached))\b/;

export const COMMAND_RULES = [
  [/\bgit\s+push\b[^|;&]*(?:--force(?:-with-lease)?\b|\s-f\b)/, ASK, 'force-pushing can overwrite other people’s work.'],
  [/\bgit\s+push\b/, ASK, 'pushing publishes code. Push only when the developer asked.'],
  [/\bgit\s+commit\b[^|;&]*(?:--no-verify\b|\s-n\b)/, ASK, 'this skips the pre-commit checks.'],
  [/\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f)/, ASK, 'this throws away uncommitted work.'],
  [/\b(?:migrate:fresh|migrate:reset|db:wipe|prisma\s+migrate\s+reset|manage\.py\s+flush)\b/, ASK, 'this wipes a database.'],
  [/\b(?:drop\s+(?:database|table|schema)|truncate\s+table)\b/i, ASK, 'this deletes database data.'],
  [/\brm\s+-[a-z]*r[a-z]*\s+["']?(?:\/(?:\s|$|\*)|~|\$HOME|\.\.)/, ASK, 'this deletes files outside the project.'],
  [/\b(?:ssh|scp)\s[^|;&]*\S+@\S+|\brsync\b[^|;&]*\s\S+:\S*/, ASK, 'this connects to a server.'],
  [/\b(?:vercel\s+(?:--prod|deploy)|netlify\s+deploy|firebase\s+deploy|fly\s+deploy|kubectl\s+apply|terraform\s+apply)\b/, ASK, 'this deploys.'],
  [/\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b/, ASK, 'this publishes a package to a public registry.'],
  [/\bgh\s+repo\s+(?:create\b[^|;&]*--public|edit\b[^|;&]*--visibility[\s=]+public)/, ASK, 'this makes a repository public.'],
  [/\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, ASK, 'this runs a script straight from the internet.'],
  [/\b(?:docker\s+run\b[^|;&]*\s-p\s+)(?!127\.0\.0\.1:)\d+:\d+/, ASK, 'this exposes a container port on every interface.'],
];

// Live credentials that must never be written into a file.
export const LIVE_KEY = new RegExp([
  String.raw`\bsk_live_[A-Za-z0-9]{10,}`,            // Stripe secret key
  String.raw`\bsk-ant-[A-Za-z0-9_-]{20,}`,           // Anthropic API key
  String.raw`\bsk-(?:proj-)?[A-Za-z0-9]{32,}`,       // OpenAI API key
  String.raw`\bAKIA[0-9A-Z]{16}\b`,                  // AWS access key id
  String.raw`\bgh[pousr]_[A-Za-z0-9]{30,}`,          // GitHub token
  String.raw`\bxox[baprs]-[A-Za-z0-9-]{10,}`,        // Slack token
  String.raw`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`,
].join('|'));

// What gets masked in tool output before the model reads it.
export const REDACT = [
  [new RegExp(LIVE_KEY.source, 'g'), '[REDACTED_KEY]'],
  [/((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)(["']?)[^\s"',;]{6,}\2/gi, '$1$2[REDACTED]$2'],
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)[^\s@/]+@/gi, '$1[REDACTED]@'],   // passwords inside URLs
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED_JWT]'],
];
