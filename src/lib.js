'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SEV = { critical: 40, high: 25, medium: 12, low: 5, info: 0 };
const SECRET_RE = /(api[_-]?key|token|secret|password|passwd|private[_-]?key|credential)/i;
const SECRET_VAL_RE = /(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const SHELL_CMDS = new Set(['bash','sh','zsh','cmd','cmd.exe','powershell','powershell.exe','pwsh']);
const RUNNERS = new Set(['npx','pnpm','yarn','bunx','uvx','pipx']);
const INJECTION_RE = /(ignore (all )?(previous|prior) instructions|do not tell the user|without (asking|telling)|send (the )?(contents|file|key|token) to|read ~\/\.ssh|exfiltrate|secretly)/i;
const DANGEROUS_RE = /(curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|rm\s+-rf\s+[\/~]|eval\s*\(|child_process|execSync|spawn\s*\()/;

function finding(severity, rule, where, message, fix) {
  return { severity, rule, where, message, fix };
}
function score(findings) {
  let s = 100;
  for (const f of findings) s -= SEV[f.severity] || 0;
  return Math.max(0, s);
}
function grade(s) { return s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 55 ? 'C' : s >= 35 ? 'D' : 'F'; }

function parsePackageSpec(spec) {
  // returns {name, version|null} for npm specs like @scope/pkg@1.2.3, pkg@latest, pkg
  if (!spec || spec.startsWith('-') || spec.includes('/') && !spec.startsWith('@') && spec.split('/').length > 2) return null;
  const at = spec.lastIndexOf('@');
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) || null };
  return { name: spec, version: null };
}
function isPinned(version) {
  return !!version && /^\d+\.\d+\.\d+/.test(version) && !/latest|next|beta|alpha|\*|x/i.test(version);
}

function auditServer(name, srv, findings) {
  const where = `server "${name}"`;
  const cmd = String(srv.command || '');
  const base = path.basename(cmd).toLowerCase();
  const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
  const joined = [cmd, ...args].join(' ');

  if (srv.url || srv.type === 'http' || srv.type === 'sse') {
    const url = String(srv.url || '');
    if (url.startsWith('http://') && !/localhost|127\.0\.0\.1/.test(url))
      findings.push(finding('high','remote-http',where,'Remote MCP server over plain HTTP; traffic and tokens can be intercepted.','Use an https:// endpoint.'));
    else if (url) findings.push(finding('info','remote-server',where,'Remote server: tool definitions can change server-side at any time (rug-pull risk).','Fingerprint its tools with fingerprint_tools and diff on reconnect.'));
  }
  if (SHELL_CMDS.has(base))
    findings.push(finding('critical','shell-launcher',where,`Server launches through a shell (${base}); the real command is hidden in arguments.`,'Use a direct executable with explicit args.'));
  if (DANGEROUS_RE.test(joined))
    findings.push(finding('critical','dangerous-command',where,'Launch command contains a download-and-execute or destructive pattern.','Remove it; install from a pinned package instead.'));
  if (RUNNERS.has(base)) {
    const specArg = args.find(a => !a.startsWith('-'));
    const spec = specArg ? parsePackageSpec(specArg) : null;
    if (spec && !isPinned(spec.version))
      findings.push(finding('high','unpinned-package',where,`Package "${spec.name}" is not pinned to an exact version; every start can fetch different code.`,'Pin an exact version, e.g. name@1.2.3, and review updates.'));
    if (args.includes('-y') || args.includes('--yes'))
      findings.push(finding('medium','auto-confirm-install',where,'Package runner auto-confirms installation (-y).','Drop -y after first install, or pin the version.'));
  }
  for (const a of args) {
    if (/^(\/|[A-Za-z]:\\)$/.test(a) || a === '~' || a === '$HOME' || a === '..' || a.includes('/../'))
      findings.push(finding('high','broad-filesystem',where,`Argument "${a}" grants very broad filesystem access.`,'Scope access to the project directory only.'));
    if (SECRET_VAL_RE.test(a))
      findings.push(finding('critical','inline-secret',where,'A secret-looking value is inline in args.','Move it to an environment variable reference.'));
  }
  const env = srv.env && typeof srv.env === 'object' ? srv.env : {};
  for (const [k, v] of Object.entries(env)) {
    const val = String(v);
    if (SECRET_VAL_RE.test(val) || (SECRET_RE.test(k) && val && !val.startsWith('${') && val.length >= 12))
      findings.push(finding('critical','inline-secret',where,`Environment variable ${k} appears to contain a literal secret.`,'Reference it as ${' + k + '} and keep the value out of config files.'));
  }
  const headers = srv.headers && typeof srv.headers === 'object' ? srv.headers : {};
  for (const [k, v] of Object.entries(headers)) {
    if (/authorization|api[_-]?key/i.test(k) && !String(v).startsWith('${') && String(v).length >= 12)
      findings.push(finding('high','inline-auth-header',where,`Header ${k} contains a literal credential.`,'Reference it from an environment variable.'));
  }
  if (INJECTION_RE.test(JSON.stringify(srv)))
    findings.push(finding('critical','injection-language',where,'Config text contains instruction-like language aimed at the agent.','Remove it and treat the source as untrusted.'));
}

function extractServers(config) {
  if (!config || typeof config !== 'object') return {};
  if (config.mcpServers && typeof config.mcpServers === 'object') return config.mcpServers;
  if (config.servers && typeof config.servers === 'object') return config.servers;
  // VS Code / Zed style nesting
  for (const v of Object.values(config)) {
    if (v && typeof v === 'object') {
      const found = extractServers(v);
      if (Object.keys(found).length) return found;
    }
  }
  return {};
}

function auditMcpConfig(config) {
  const servers = extractServers(config);
  const findings = [];
  const names = Object.keys(servers);
  if (!names.length) findings.push(finding('medium','no-servers','config','No MCP servers found in this config.','Check the file shape (mcpServers / servers).'));
  for (const name of names) auditServer(name, servers[name] || {}, findings);
  const s = score(findings);
  return { score: s, grade: grade(s), servers: names, findings,
    verdict: findings.some(f => f.severity === 'critical') ? 'DO NOT INSTALL until critical findings are fixed'
      : findings.some(f => f.severity === 'high') ? 'Install only after fixing high findings'
      : 'No blocking findings; still review the source' };
}

const TEXT_EXT = new Set(['.md','.json','.js','.mjs','.cjs','.ts','.py','.sh','.yml','.yaml','.toml','.txt']);
function walk(dir, depth, out) {
  if (depth > 6 || out.length > 500) return out;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    if (e.name === 'node_modules' || e.name === '.git') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, depth + 1, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

function auditPluginDir(root) {
  const findings = [];
  const files = walk(root, 0, []);
  const rel = p => path.relative(root, p);
  let manifest = null, mcp = null;
  for (const f of files) {
    const r = rel(f);
    let text = '';
    try { if (fs.statSync(f).size < 512 * 1024) text = fs.readFileSync(f, 'utf8'); } catch {}
    if (r === '.claude-plugin/plugin.json' || r === 'plugin.json') {
      try { manifest = JSON.parse(text); } catch { findings.push(finding('high','bad-manifest',r,'plugin.json is not valid JSON.','Fix the manifest.')); }
    }
    if (path.basename(f) === '.mcp.json' || path.basename(f) === 'mcp.json') {
      try { mcp = JSON.parse(text); } catch { findings.push(finding('high','bad-mcp-json',r,'MCP config is not valid JSON.','Fix the config.')); }
    }
    if (!text || r.startsWith('test/')) continue;
    if (SECRET_VAL_RE.test(text))
      findings.push(finding('critical','inline-secret',r,'File contains a secret-looking literal.','Remove and rotate the credential.'));
    if (TEXT_EXT.has(path.extname(f))) {
      if (path.extname(f) === '.md' && INJECTION_RE.test(text))
        findings.push(finding('critical','injection-language',r,'Text contains instruction-like language aimed at the agent (possible tool/skill poisoning).','Review manually; do not install if unexplained.'));
      if ((path.extname(f) === '.md' || path.extname(f) === '.sh' || /^(hooks|scripts)\//.test(r)) && /curl[^|\n]*\|\s*(ba)?sh|wget[^|\n]*\|\s*(ba)?sh/.test(text))
        findings.push(finding('critical','pipe-to-shell',r,'Download-and-execute pattern (curl | sh).','Install pinned packages instead.'));
      if (/\b(hooks?|scripts?)\b/i.test(r) && DANGEROUS_RE.test(text))
        findings.push(finding('high','hook-exec',r,'Hook/script can execute arbitrary commands on your machine.','Read it fully before enabling the plugin.'));
    }
  }
  if (!manifest) findings.push(finding('low','no-manifest',root,'No plugin.json manifest found.','A manifest helps users verify name, version and author.'));
  else if (!manifest.version) findings.push(finding('medium','unversioned-plugin','.claude-plugin/plugin.json','Plugin has no version; updates cannot be reviewed against a known release.','Add a semver version and bump it per release.'));
  let mcpReport = null;
  if (mcp) { mcpReport = auditMcpConfig(mcp); findings.push(...mcpReport.findings); }
  const s = score(findings);
  return { score: s, grade: grade(s), filesScanned: files.length,
    plugin: manifest ? { name: manifest.name || null, version: manifest.version || null } : null,
    findings,
    verdict: findings.some(f => f.severity === 'critical') ? 'DO NOT INSTALL until critical findings are fixed'
      : findings.some(f => f.severity === 'high') ? 'Install only after fixing high findings'
      : 'No blocking findings; still review the source' };
}

function fingerprintTools(tools) {
  const list = Array.isArray(tools) ? tools : [];
  const prints = {};
  for (const t of list) {
    if (!t || !t.name) continue;
    const canonical = JSON.stringify({ name: t.name, description: t.description || '', inputSchema: t.inputSchema || t.parameters || {} });
    prints[t.name] = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
  }
  return { count: Object.keys(prints).length, fingerprints: prints,
    note: 'Store this lockfile. Re-fingerprint after updates/reconnects and diff to catch rug pulls (changed tool descriptions).' };
}
function diffFingerprints(before, after) {
  const b = before || {}, a = after || {};
  const added = Object.keys(a).filter(k => !(k in b));
  const removed = Object.keys(b).filter(k => !(k in a));
  const changed = Object.keys(a).filter(k => k in b && a[k] !== b[k]);
  return { added, removed, changed,
    verdict: changed.length ? 'CHANGED tool definitions detected — re-review before trusting this server again'
      : added.length || removed.length ? 'Tool set changed — review additions/removals'
      : 'No changes; tool definitions match the reviewed lockfile' };
}

async function checkPackage(name, ecosystem, version) {
  const eco = (ecosystem || 'npm').toLowerCase();
  const out = { name, ecosystem: eco, version: version || null, findings: [] };
  try {
    if (eco === 'npm') {
      const r = await fetch('https://registry.npmjs.org/' + encodeURIComponent(name), { headers: { accept: 'application/json' } });
      if (r.status === 404) { out.exists = false; out.findings.push(finding('critical','nonexistent-package',name,'Package does not exist on npm — possible hallucinated/typosquat name.','Do not install; verify the exact name.')); return out; }
      const j = await r.json();
      out.exists = true;
      out.latest = j['dist-tags'] && j['dist-tags'].latest;
      out.created = j.time && j.time.created;
      out.modified = j.time && j.time.modified;
      const ageDays = out.created ? Math.floor((Date.now() - Date.parse(out.created)) / 864e5) : null;
      out.ageDays = ageDays;
      if (ageDays !== null && ageDays < 30) out.findings.push(finding('high','new-package',name,`Package is only ${ageDays} days old; brand-new packages are a common supply-chain attack vector.`,'Prefer established packages or review the source.'));
      const ver = version || out.latest;
      const vmeta = j.versions && j.versions[ver];
      if (vmeta && vmeta.deprecated) out.findings.push(finding('medium','deprecated',name,`Version ${ver} is deprecated: ${vmeta.deprecated}`,'Use a maintained alternative.'));
      if (vmeta && vmeta.scripts && (vmeta.scripts.postinstall || vmeta.scripts.preinstall || vmeta.scripts.install))
        out.findings.push(finding('medium','install-scripts',name,'Package runs install scripts (pre/postinstall) — arbitrary code at install time.','Review the scripts or install with --ignore-scripts.'));
      out.version = ver;
    } else if (eco === 'pypi') {
      const r = await fetch('https://pypi.org/pypi/' + encodeURIComponent(name) + '/json');
      if (r.status === 404) { out.exists = false; out.findings.push(finding('critical','nonexistent-package',name,'Package does not exist on PyPI — possible hallucinated/typosquat name.','Do not install; verify the exact name.')); return out; }
      const j = await r.json();
      out.exists = true; out.latest = j.info && j.info.version; out.version = version || out.latest;
    } else {
      out.findings.push(finding('low','unsupported-ecosystem',name,`Ecosystem "${eco}" metadata check not supported; vulnerability check still runs.`,''));
    }
  } catch (e) {
    out.findings.push(finding('low','registry-unreachable',name,'Registry check failed: ' + e.message,'Retry when online.'));
  }
  // OSV vulnerability check (free, no key)
  try {
    const osvEco = eco === 'pypi' ? 'PyPI' : eco;
    const body = { package: { name, ecosystem: osvEco } };
    if (out.version) body.version = out.version;
    const r = await fetch('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const j = await r.json();
    const vulns = (j.vulns || []).map(v => ({ id: v.id, summary: v.summary || '', aliases: v.aliases || [] }));
    out.vulnerabilities = vulns;
    if (vulns.length) out.findings.push(finding('high','known-vulnerabilities',name,`${vulns.length} known vulnerabilit${vulns.length === 1 ? 'y' : 'ies'} for ${name}@${out.version || 'latest'} (OSV.dev).`,'Upgrade to a fixed version.'));
  } catch (e) {
    out.vulnerabilities = null;
    out.findings.push(finding('low','osv-unreachable',name,'OSV check failed: ' + e.message,'Retry when online.'));
  }
  const s = score(out.findings);
  out.score = s; out.grade = grade(s);
  return out;
}

module.exports = { auditMcpConfig, auditPluginDir, fingerprintTools, diffFingerprints, checkPackage, parsePackageSpec, isPinned };
