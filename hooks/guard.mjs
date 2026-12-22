#!/usr/bin/env node
// PreToolUse hook: decide whether a tool call may run, must be asked about, or is denied.
// Claude Code sends the call as JSON on stdin; we answer with a permission decision on stdout.
// Silence means "no opinion", so routine work passes untouched.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { ASK, DENY, COMMAND_RULES, SECRET_FILE, NAME_ONLY, LIVE_KEY } from './rules.mjs';

const NO_SECRETS = 'secret files (.env, keys, credentials) are not read, copied or committed. Ask the developer which variable name to use instead.';

/** Returns { decision, reason } or null when the call may run. */
export function decide(toolName, input = {}) {
  switch (toolName) {
    case 'Bash':
      return checkCommand(String(input.command ?? ''));
    case 'Read':
    case 'NotebookRead':
      return SECRET_FILE.test(' ' + (input.file_path ?? '')) ? { decision: DENY, reason: NO_SECRETS } : null;
    case 'Grep':
    case 'Glob':
      return SECRET_FILE.test(' ' + (input.path ?? '') + ' ' + (input.glob ?? '')) ? { decision: DENY, reason: NO_SECRETS } : null;
    case 'Write':
    case 'Edit':
    case 'MultiEdit': {
      if (SECRET_FILE.test(' ' + (input.file_path ?? ''))) return { decision: DENY, reason: NO_SECRETS };
      const text = [input.content, input.new_string, ...(input.edits ?? []).map((e) => e.new_string)].join('\n');
      if (LIVE_KEY.test(text)) return { decision: DENY, reason: 'this writes a live credential into a file. Read it from an environment variable instead.' };
      return null;
    }
    default:
      return null;
  }
}

export function checkCommand(command) {
  // Judge each part of a pipeline or chain on its own: `ls .env && cat .env` must still be caught.
  for (const part of command.split(/&&|\|\||;|\n/)) {
    if (SECRET_FILE.test(' ' + part) && !NAME_ONLY.test(part)) return { decision: DENY, reason: NO_SECRETS };
  }
  for (const [pattern, decision, reason] of COMMAND_RULES) {
    if (pattern.test(command)) return { decision, reason };
  }
  return null;
}

export function toHookOutput(result) {
  if (!result) return '';
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: result.decision,
      permissionDecisionReason: `Guardrail: ${result.reason}`,
    },
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let call = {};
  try {
    call = JSON.parse(readFileSync(0, 'utf8') || '{}');
  } catch {
    process.exit(0); // never block work because of a malformed payload
  }
  process.stdout.write(toHookOutput(decide(call.tool_name, call.tool_input)));
}

export { ASK, DENY };
