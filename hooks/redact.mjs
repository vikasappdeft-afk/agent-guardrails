#!/usr/bin/env node
// PostToolUse hook: mask keys, tokens and passwords in a tool's output before the model reads it.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { REDACT } from './rules.mjs';

/** Returns { text, hits } where hits counts the values that were masked. */
export function redact(text) {
  let hits = 0;
  let out = String(text);
  for (const [pattern, replacement] of REDACT) {
    out = out.replace(pattern, (...args) => {
      hits += 1;
      // Rebuild the replacement with capture groups, the same way String.replace would.
      return replacement.replace(/\$(\d)/g, (_, n) => args[Number(n)] ?? '');
    });
  }
  return { text: out, hits };
}

function outputOf(response) {
  if (typeof response === 'string') return response;
  if (response && typeof response === 'object') {
    return [response.stdout, response.stderr, response.output, response.content]
      .filter((v) => typeof v === 'string').join('\n') || JSON.stringify(response);
  }
  return '';
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let call;
  try {
    call = JSON.parse(readFileSync(0, 'utf8') || '{}');
  } catch {
    process.exit(0);
  }
  const { text, hits } = redact(outputOf(call.tool_response));
  if (hits) {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PostToolUse',
        updatedToolOutput: text,
        additionalContext: `Guardrail: ${hits} secret value(s) were masked in this output. Refer to them by variable name only.`,
      },
    }));
  }
}
