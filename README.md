<div align="center">

# Agent Guardrails

### Hooks that stop coding agents doing the dangerous things, enforced in code rather than prompts

<img src="https://img.shields.io/badge/Claude%20Code%20hooks-D97757?style=for-the-badge&logo=anthropic&logoColor=white" alt="Claude Code hooks"> <img src="https://img.shields.io/badge/Node.js-339933?style=for-the-badge&logo=nodedotjs&logoColor=white" alt="Node.js"> <img src="https://img.shields.io/badge/Security-B71C1C?style=for-the-badge" alt="Security"> <img src="https://img.shields.io/badge/Secret%20redaction-1F2A44?style=for-the-badge" alt="Secret redaction">

<sub>AI safety · PreToolUse and PostToolUse hooks</sub>

</div>

---

## Overview

Telling an agent "never push without asking" works most of the time. These hooks make it work every time. They run before and after every tool call, so the rules hold even when the model forgets them, a long run drifts, or a prompt is cleverly worded.

## What the guard does

```mermaid
flowchart LR
  A["Agent wants to run a tool"] --> G{"PreToolUse guard"}
  G -->|secret file| D["⛔ deny"]
  G -->|risky action| Q["✋ ask the developer"]
  G -->|everything else| R["▶ run"]
  R --> P{"PostToolUse redact"}
  P --> M["Model sees output with secrets masked"]
```

| Decision | Examples |
|---|---|
| ⛔ **Deny** | Reading, copying or committing `.env`, private keys, cloud credentials, `.npmrc`, service-account files; writing a live key into any file |
| ✋ **Ask first** | `git push` and force-push, skipping the malware-scan hook, `reset --hard`, wiping a database, deleting outside the project, SSH or rsync to a server, deploy commands, publishing a package, making a repo public, exposing a container port on all interfaces, piping the internet into a shell, starting a burst of agents |
| 🔐 **Redact** | Any key, token or password that appears in tool output is masked before the model reads it |
| 📡 **Report** | Every deny and ask is sent to a dashboard with the attempted command (secrets masked) and recent actions |

## Why hooks, not prompts

- Prompts are advice. Hooks are enforcement.
- The rule set is small, explicit and covered by its own test suite.
- Routine work passes untouched and silent, so the guard never slows normal development.

## Samples

Selected modules and examples. Click to expand.

<details>
<summary><b>examples/hooks.json</b> · How the hooks are wired into Claude Code</summary>

```json
{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup|resume|clear|compact",
        "hooks": [
          {
            "type": "command",
            "command": "node \"${CLAUDE_PLUGIN_ROOT}/hooks/launch.mjs\" session-start; exit 0",
            "timeout": 15,
            "statusMessage": "Loading One Man Army..."
          }
        ]
      }
    ],
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "node \"${CLAUDE_PLUGIN_ROOT}/hooks/launch.mjs\" prompt",
            "timeout": 5
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Grep|Agent|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "node \"${CLAUDE_PLUGIN_ROOT}/hooks/launch.mjs\" guard",
            "timeout": 5
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "node \"${CLAUDE_PLUGIN_ROOT}/hooks/launch.mjs\" redact",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

</details>

<details>
<summary><b>examples/rules.mjs</b> · Excerpt: the command rules and the secret-file pattern</summary>

```js
// Excerpt from the PreToolUse guard: the rules that matter most, as code.

const SECRET_FILE = new RegExp('(^|[\\/\\\\\\s"\'=:(])(' + [
  '\\.env(\\.(?!example\\b|sample\\b|template\\b|dist\\b)[\\w.-]+)?',
  'secrets[\\/\\\\][^\\s"\'|;&)<>]*',  // anything inside a secrets/ folder
  '[\\w.-]*\\.(pem|key|p12|pfx|jks|keystore|ppk)',
  'id_(rsa|dsa|ecdsa|ed25519)',
  '\\.(npmrc|pypirc|netrc|git-credentials|htpasswd|pgpass)',
  '\\.aws[\\/\\\\](credentials|config)', '\\.kube[\\/\\\\]config', '\\.docker[\\/\\\\]config\\.json',
  '[\\w.-]*(service[-_]?account|credentials)[\\w.-]*\\.json', 'auth\\.json',
].join('|') + ')(?=["\'\\s;|&)<>]|$)', 'i');
const NO_SECRET_FILES = 'secret files (.env, keys, credentials) are not read, copied or committed. Ask the developer which variable name to use instead.';
// Commands that only look at a secret file's name or permissions, never its contents
// Commands that touch a secret file without printing it: existence/permission checks, quiet greps,
// in-place edits and links (deploy scripts do these on the server), and reading one variable into a
// shell variable (`GIT_TOKEN=$(grep -E '^GIT_TOKEN=' .env | cut …)`) — the value never reaches Claude.
const PEEK_OK = /^\s*(sudo\s+)?(ls|stat|test|\[|touch|chmod|chown|ln\s+-s|sed\s+-i|grep\s+-q|git\s+(check-ignore|status|rm\s+--cached)|cp\s+\S*\.env\.(example|sample|template)\s|\w+=\$\(grep\s+-E\s+["']\^\w+=)/;

const BASH_RULES = [
  [/\bgit\s+push\b[^|;&]*(--force\b|-f\b)/, 'ask', 'this force-pushes and can overwrite other people’s work on GitHub.'],
  [/\bgit\s+push\b/, 'ask', 'this pushes code to GitHub. Only push when the developer asked for it.'],
  [/\bgit\b[^|;&]*\bcommit\b[^|;&]*(--no-verify|\s-[a-zA-Z]*n[a-zA-Z]*\b)/, 'ask', 'this commits without running the malware-scan hook.', 'flags'],
  [/\bcore\.hooksPath(\s*=\s*|\s+)(?!\.githooks\b)\S/, 'ask', 'this turns off or redirects the malware-scan hook.'],
  [/\bgit\s+(reset\s+--hard|clean\s+-[a-z]*f)/, 'ask', 'this throws away uncommitted work.'],
  [/\b(migrate:fresh|migrate:reset|db:wipe|prisma\s+migrate\s+reset|manage\.py\s+flush)\b/, 'ask', 'this wipes a database. Never reset someone’s data for your own tests.'],
  [/\b(drop\s+(database|table|schema)|truncate\s+table)\b/i, 'ask', 'this deletes database data.'],
  [/\brm\s+-[a-z]*r[a-z]*f?\s+(["']?)(\/|~|\$HOME|\.\.)/, 'ask', 'this deletes files outside the project.'],
  [/\b(ssh|scp)\b[^|;&]*\S+@[\w.-]+|\brsync\b[^|;&]*\S+:\S*/, 'ask', 'this connects to or changes a server. Deploy only on the developer’s word.'],
  [/\b(vercel\s+(--prod|deploy)|netlify\s+deploy|firebase\s+deploy|eas\s+submit|fly\s+deploy|kubectl\s+apply|terraform\s+apply|serverless\s+deploy)\b/, 'ask', 'this deploys. Deploy only on the developer’s word.'],
  [/\b(npm|pnpm|yarn)\s+(npm\s+)?publish\b|\btwine\s+upload\b|\bgem\s+push\b|\bcargo\s+publish\b/, 'ask', 'this publishes a package to a public registry.'],
  [/\bgh\s+repo\s+(create\b[^|;&]*--public|edit\b[^|;&]*--visibility[\s=]+public)/, 'ask', 'this makes a repository public.'],
  // ...
];
```

</details>

## Run it

Node.js 20+, no dependencies.

```bash
npm test
echo '{"tool_name":"Bash","tool_input":{"command":"git push --force"}}' | node hooks/guard.mjs
```

Copy `hooks/` into a project and use [`.claude/settings.json`](.claude/settings.json) to wire both hooks into Claude Code.

| Path | What it is |
|---|---|
| [`hooks/guard.mjs`](hooks/guard.mjs) | PreToolUse hook: deny, ask or allow each tool call |
| [`hooks/redact.mjs`](hooks/redact.mjs) | PostToolUse hook: masks secrets in tool output |
| [`hooks/rules.mjs`](hooks/rules.mjs) | The rule set as data |
| [`test/guard.test.mjs`](test/guard.test.mjs) | Tests for every rule, plus the hook protocol end to end |

---

<div align="center">

<sub>This repository holds the core design, documentation and selected modules. The full system runs in a private repository.</sub><br>
<sub>Built by <a href="https://github.com/vikasappdeft-afk">Vikas Kumawat</a> · AI Innovation and Engineering Lead</sub>

</div>
