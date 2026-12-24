---
name: preflight
description: Run a pre-install security audit before adding any MCP server, Claude Code plugin, or new dependency. Use whenever the user asks to install, add, or try an MCP server/plugin/package from the internet.
---

# Preflight before install

Before installing any MCP server, plugin, or dependency the user found online:

1. If it is an MCP config snippet, call `audit_mcp_config` with the config.
2. If it is a plugin folder/repo already downloaded, call `audit_plugin` with its path.
3. If it is an npm/PyPI package, call `check_package` first.
4. Report the score, verdict, and every critical/high finding with its fix. Do not install when the verdict says DO NOT INSTALL; ask the user how to proceed.
5. After a server is reviewed and installed, call `fingerprint_tools` on its tool list and save the lockfile. On updates or reconnects, re-fingerprint and `diff_tool_fingerprints`; changed descriptions require re-review.
