# redact-proxy plugin

Claude Code plugin for [llm-redact-proxy](https://github.com/CupOfGeo/llm-redact-proxy).
Requires the brew package.

- **SessionStart:** gives the model the placeholder rules when the proxy is
  ready; warns you when it is down or loading.
- **PreToolUse (hook mode, `unredact = "hook"`):** restores placeholders only
  at tool execution, and withholds them (ask/deny) when the same tool input
  also targets an external host. See the main README's "Un-redaction, and the
  threat model".
