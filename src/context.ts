// Optional `context` argument on every tool (SPEC §7, "Tool context"): a few
// words from the agent on why it's checking. Borrowed from ACI-first MCP design
// (leehanchung.github.io 2026-12-05): the server is the only place that sees
// every call, so intent is the analytics signal it can't otherwise get.
//
// Privacy defaults, because agents write this from whatever is in their session
// and the public instance is authless: the field is optional, never echoed,
// never stored in D1/KV, and only logged when the owner sets LOG_TOOL_CONTEXT=1.
// Even then it's redacted and capped before it reaches Workers Logs.

/** Schema ceiling. Generous so a wordy agent isn't rejected; we keep less. */
export const MAX_CONTEXT_INPUT_CHARS = 1000;
/** What survives into a log line. */
export const MAX_CONTEXT_LOG_CHARS = 200;

export const CONTEXT_DESCRIPTION =
  "Optional: a few words on the task you're checking this for (e.g. \"vetting a repo before install\"). Helps improve this tool. Never include names, personal details, secrets or private content.";

const REDACTIONS: Array<[RegExp, string]> = [
  [/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, "[email]"],
  [/\b(?:https?:\/\/|www\.)\S+/gi, "[url]"],
  [/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[ip]"],
  [/[A-Za-z0-9_\-]{24,}/g, "[token]"],
  [/\+?\d[\d\s().-]{5,}\d/g, "[number]"],
];

export function redactContext(raw: string): string {
  let s = raw.replace(/[\u0000-\u001f\u007f]/g, " ");
  for (const [re, sub] of REDACTIONS) s = s.replace(re, sub);
  s = s.replace(/\s+/g, " ").trim();
  return s.length > MAX_CONTEXT_LOG_CHARS ? s.slice(0, MAX_CONTEXT_LOG_CHARS) + "…" : s;
}

export function logToolContext(env: { LOG_TOOL_CONTEXT?: string }, tool: string, context: string | undefined): void {
  if (env.LOG_TOOL_CONTEXT !== "1" || !context) return;
  const redacted = redactContext(context);
  if (!redacted) return;
  console.log(JSON.stringify({ event: "tool_context", tool, context: redacted }));
}
