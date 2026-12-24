#!/usr/bin/env node
'use strict';
const fs = require('fs');
const lib = require('../src/lib');

const TOOLS = [
  { name: 'audit_mcp_config', description: 'Audit an MCP server config (mcpServers JSON) BEFORE installing: shell launchers, unpinned npx/uvx packages, inline secrets, broad filesystem access, plain-HTTP remotes, injection language. Returns 0-100 score, grade, findings with fixes, and an install verdict. Pass either "config" (object) or "path" (file).',
    inputSchema: { type: 'object', properties: { config: { type: 'object' }, path: { type: 'string' } } } },
  { name: 'audit_plugin', description: 'Audit a Claude Code plugin directory BEFORE installing: manifest/version, bundled .mcp.json, hooks and scripts that execute code, pipe-to-shell patterns, inline secrets, and agent-directed injection language in skills/docs. Returns score, findings, verdict. Pass "path" to the plugin folder.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
  { name: 'check_package', description: 'Check an npm/PyPI package before adding it: existence (hallucinated/typosquat guard), age, deprecation, install scripts, and known vulnerabilities via OSV.dev. No API key needed.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' }, ecosystem: { type: 'string', enum: ['npm', 'pypi'] }, version: { type: 'string' } }, required: ['name'] } },
  { name: 'fingerprint_tools', description: 'Create a lockfile of SHA-256 fingerprints for a server\'s tool definitions (name+description+schema). Store it after review; diff later to catch rug pulls where tool descriptions silently change.',
    inputSchema: { type: 'object', properties: { tools: { type: 'array', items: { type: 'object' } } }, required: ['tools'] } },
  { name: 'diff_tool_fingerprints', description: 'Diff two fingerprint lockfiles from fingerprint_tools. Reports added/removed/changed tools and whether re-review is required.',
    inputSchema: { type: 'object', properties: { before: { type: 'object' }, after: { type: 'object' } }, required: ['before', 'after'] } },
];

async function callTool(name, args) {
  args = args || {};
  if (name === 'audit_mcp_config') {
    let config = args.config;
    if (!config && args.path) config = JSON.parse(fs.readFileSync(args.path, 'utf8'));
    if (!config) throw new Error('Provide "config" object or "path" to a config file.');
    return lib.auditMcpConfig(config);
  }
  if (name === 'audit_plugin') return lib.auditPluginDir(args.path);
  if (name === 'check_package') return lib.checkPackage(args.name, args.ecosystem, args.version);
  if (name === 'fingerprint_tools') return lib.fingerprintTools(args.tools);
  if (name === 'diff_tool_fingerprints') return lib.diffFingerprints(args.before, args.after);
  throw new Error('Unknown tool: ' + name);
}

function serve() {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async chunk => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      const reply = obj => process.stdout.write(JSON.stringify(obj) + '\n');
      try {
        if (msg.method === 'initialize') {
          reply({ jsonrpc: '2.0', id: msg.id, result: {
            protocolVersion: (msg.params && msg.params.protocolVersion) || '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'plugin-preflight', version: '0.1.0' },
            instructions: 'Run audit_mcp_config or audit_plugin before installing any MCP server or plugin, check_package before adding dependencies, and fingerprint_tools after review to detect rug pulls.' } });
        } else if (msg.method === 'tools/list') {
          reply({ jsonrpc: '2.0', id: msg.id, result: { tools: TOOLS } });
        } else if (msg.method === 'tools/call') {
          const result = await callTool(msg.params.name, msg.params.arguments);
          reply({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] } });
        } else if (msg.method === 'ping') {
          reply({ jsonrpc: '2.0', id: msg.id, result: {} });
        } else if (msg.id !== undefined && !String(msg.method).startsWith('notifications/')) {
          reply({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found: ' + msg.method } });
        }
      } catch (e) {
        if (msg.id !== undefined) reply({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'Error: ' + e.message }], isError: true } });
      }
    }
  });
}

async function cli(argv) {
  const [cmd, target] = argv;
  if (cmd === 'audit' && target) {
    const stat = fs.statSync(target);
    const report = stat.isDirectory() ? lib.auditPluginDir(target)
      : lib.auditMcpConfig(JSON.parse(fs.readFileSync(target, 'utf8')));
    console.log(JSON.stringify(report, null, 2));
    const failOn = argv.includes('--fail-on') ? argv[argv.indexOf('--fail-on') + 1] : 'critical';
    const order = ['info', 'low', 'medium', 'high', 'critical'];
    const bad = report.findings.some(f => order.indexOf(f.severity) >= order.indexOf(failOn));
    process.exit(bad ? 1 : 0);
  }
  if (cmd === 'check' && target) {
    console.log(JSON.stringify(await lib.checkPackage(target, argv[2] || 'npm', argv[3]), null, 2));
    return;
  }
  if (cmd === '--help' || cmd === '-h') {
    console.log('plugin-preflight — audit MCP servers & Claude Code plugins before installing\n\nUsage:\n  plugin-preflight                 Start MCP server (stdio)\n  plugin-preflight audit <path> [--fail-on critical|high|medium]\n  plugin-preflight check <package> [npm|pypi] [version]');
    return;
  }
  serve();
}

if (require.main === module) cli(process.argv.slice(2));
module.exports = { TOOLS, callTool };
