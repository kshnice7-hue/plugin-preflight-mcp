# Plugin Preflight MCP

[![Glama](https://img.shields.io/badge/Glama-MCP%20server-blue)](https://glama.ai/mcp/servers/kshnice7-hue/plugin-preflight-mcp) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Audit MCP servers and Claude Code plugins *before* you install them.**

Installing an MCP server means running a stranger's code with your credentials, on your machine, inside your agent. Plugin Preflight is the checkpoint before that: one call returns a 0–100 score, a letter grade, every finding with a concrete fix, and a plain install / don't-install verdict. Zero dependencies, no API key.

## Install

### Claude Code plugin (recommended)

```
/plugin marketplace add kshnice7-hue/plugin-preflight-mcp
/plugin install plugin-preflight@plugin-preflight-marketplace
```

This installs the MCP server **and** a `preflight` skill that makes your agent audit servers, plugins, and packages before adding them.

### Any MCP client (npx, one line)

```bash
claude mcp add plugin-preflight -- npx -y plugin-preflight-mcp
```

Or in your client's MCP config:

```json
{ "mcpServers": { "plugin-preflight": { "command": "npx", "args": ["-y", "plugin-preflight-mcp@0.1.0"] } } }
```

(Yes, pinned — we practice what we audit.)

### CLI / CI gate

```bash
npx plugin-preflight-mcp audit ./.mcp.json --fail-on high   # exit 1 on high+ findings
npx plugin-preflight-mcp audit ./some-plugin-folder
npx plugin-preflight-mcp check some-package npm
```

## Tools

| Tool | What it does |
|---|---|
| `audit_mcp_config` | Audits an `mcpServers` config: shell launchers, unpinned `npx`/`uvx` packages, `-y` auto-install, inline secrets/auth headers, broad filesystem access, plain-HTTP remotes, agent-directed injection language |
| `audit_plugin` | Audits a Claude Code plugin folder: manifest/version, bundled `.mcp.json`, hooks/scripts that execute code, download-and-execute shell patterns, inline secrets, poisoning language in skills/docs |
| `check_package` | npm/PyPI pre-add check: existence (hallucinated/typosquat guard), package age, deprecation, install scripts, known vulnerabilities via [OSV.dev](https://osv.dev) |
| `fingerprint_tools` | SHA-256 lockfile of a server's tool definitions (name + description + schema) |
| `diff_tool_fingerprints` | Diffs lockfiles to catch **rug pulls** — tool descriptions that silently change after you approved them |

## Why

The MCP ecosystem grew to tens of thousands of third-party servers, and malicious ones have already shipped infostealers that run at server start, before any tool is called. The common failure modes are mundane and checkable: unpinned packages that fetch new code on every start, secrets pasted into config files, shell launchers hiding the real command, and tool descriptions rewritten after review. Plugin Preflight checks exactly those, locally, in one call.

## Honest limits

Static analysis only. A clean score means "no known red flags", not "safe". It cannot see inside a remote server or a compiled binary, and pattern rules can false-positive (e.g. security documentation quoting attack phrases). Always review the source of anything that will hold your credentials.

## License

MIT

## More from the same toolbox

- [Plugin Preflight](https://github.com/kshnice7-hue/plugin-preflight-mcp) — audit MCP servers and plugins before you install them
- [GroundTruth](https://github.com/kshnice7-hue/groundtruth-mcp) — verify package versions, URLs, DNS, and time instead of guessing
- [AI Visibility Audit](https://github.com/kshnice7-hue/ai-visibility-audit-mcp) — is your site ready to be cited by AI search?
