#!/usr/bin/env node
/**
 * safe-guard/scripts/guard.mjs
 * Lightweight, zero-dependency, zero-injection PreToolUse security guard for WorkBuddy.
 * - No DLL injection, no PowerShell spawns, no process enumeration (enterprise EDR safe).
 * - Reads ~/.workbuddy/safe-guard-config.json on every invocation (hot-reload, no restart).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PLUGIN_KEY = 'safe-guard@workbuddy-plugins-local';

export const DEFAULT_CONFIG = {
  enabled: true,
  mode: 'block', // 'block' | 'audit'
  modules: {
    sensitiveFiles: true,
    dangerousCommands: true,
    autoBackup: true,
  },
  autoBackup: {
    maxFileSizeMB: 20,
    maxBackupCount: 200,
    maxBackupDays: 7,
  },
  customAllowPaths: [],
  customDenyPaths: [],
  customDenyCommands: [],
};

export function getWorkBuddyDir() {
  const fromEnv = (process.env.WORKBUDDY_CONFIG_DIR || '').trim();
  if (fromEnv) return fromEnv;
  return path.join(os.homedir() || process.env.HOME || '', '.workbuddy');
}

export function getConfigPath() {
  return path.join(getWorkBuddyDir(), 'safe-guard-config.json');
}

export function getLogsDir() {
  return path.join(getWorkBuddyDir(), 'guard-logs');
}

export function getBackupsDir() {
  return path.join(getWorkBuddyDir(), 'guard-backups');
}

export function loadConfig() {
  const cfgPath = getConfigPath();
  try {
    if (!fs.existsSync(cfgPath)) {
      fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
      fs.writeFileSync(cfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n', 'utf8');
      return structuredClone(DEFAULT_CONFIG);
    }
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    return {
      ...DEFAULT_CONFIG,
      ...raw,
      modules: { ...DEFAULT_CONFIG.modules, ...(raw.modules || {}) },
      autoBackup: { ...DEFAULT_CONFIG.autoBackup, ...(raw.autoBackup || {}) },
      customAllowPaths: Array.isArray(raw.customAllowPaths) ? raw.customAllowPaths : [],
      customDenyPaths: Array.isArray(raw.customDenyPaths) ? raw.customDenyPaths : [],
      customDenyCommands: Array.isArray(raw.customDenyCommands) ? raw.customDenyCommands : [],
    };
  } catch {
    return structuredClone(DEFAULT_CONFIG);
  }
}

function isDisabledInWorkBuddySettings() {
  try {
    const settingsPath = path.join(getWorkBuddyDir(), 'settings.json');
    if (!fs.existsSync(settingsPath)) return false;
    const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    if (settings?.enabledPlugins && settings.enabledPlugins[PLUGIN_KEY] === false) {
      return true;
    }
  } catch {
    // ignore parse errors
  }
  return false;
}

function todayStr() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function appendAuditLog(entry) {
  try {
    const dir = getLogsDir();
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `${todayStr()}.jsonl`);
    const record = { ts: new Date().toISOString(), ...entry };
    fs.appendFileSync(file, JSON.stringify(record) + '\n', 'utf8');
  } catch {
    // never block due to log write failure
  }
}

function normalizePath(p) {
  if (!p || typeof p !== 'string') return '';
  let s = p.trim().replace(/^['"]|['"]$/g, '');
  const home = (os.homedir() || '').replace(/\\/g, '/');
  // Expand Git Bash /c/Users/... -> C:/Users/...
  s = s.replace(/^\/([a-zA-Z])\//, (_, drv) => `${drv.toUpperCase()}:/`);
  // Expand ~ or %USERPROFILE% or $HOME
  if (s === '~' || s.startsWith('~/') || s.startsWith('~\\')) {
    s = home + s.slice(1);
  }
  s = s.replace(/%USERPROFILE%/gi, home).replace(/\$HOME\b/g, home);
  s = s.replace(/\\/g, '/');
  // Normalize Windows drive letter to lowercase for consistent matching
  if (/^[A-Z]:\//.test(s)) {
    s = s[0].toLowerCase() + s.slice(1);
  }
  return s.toLowerCase();
}

function getHomeNormalized() {
  return normalizePath(os.homedir() || '');
}

// ─── Sensitive File Rules ────────────────────────────────────────────────────

const SSH_READ_SAFE = [
  /\/\.ssh\/[^/]+\.pub$/,
  /\/\.ssh\/known_hosts2?$/,
  /\/\.ssh\/config$/,
];

const BUILTIN_SENSITIVE_PATTERNS = [
  { name: 'SSH 目錄與私鑰 (~/.ssh)', re: /(?:^|\/)\.ssh(?:\/|$)/, allowReadIf: SSH_READ_SAFE },
  { name: 'AWS 憑證 (~/.aws)', re: /(?:^|\/)\.aws(?:\/|$)/ },
  { name: 'GCP 憑證 (~/.gcp)', re: /(?:^|\/)\.gcp(?:\/|$)/ },
  { name: 'Google Cloud 設定 (~/.config/gcloud)', re: /(?:^|\/)\.config\/gcloud(?:\/|$)/ },
  { name: 'Azure 憑證 (~/.azure)', re: /(?:^|\/)\.azure(?:\/|$)/ },
  { name: 'GPG 金鑰 (~/.gnupg / ~/.gpg)', re: /(?:^|\/)\.gn?pg(?:\/|$)/ },
  { name: 'Kubernetes 設定 (~/.kube/config)', re: /(?:^|\/)\.kube\/config$/ },
  { name: 'Docker 認證 (~/.docker/config.json)', re: /(?:^|\/)\.docker\/config\.json$/ },
  { name: 'Git 憑證 (~/.git-credentials)', re: /(?:^|\/)\.git-credentials$/ },
  { name: 'GitHub CLI 認證 (~/.config/gh/hosts.yml)', re: /(?:^|\/)\.config\/gh\/hosts\.yml$/ },
  { name: 'Netrc 憑證 (~/.netrc)', re: /(?:^|\/)\.netrc$/ },
  { name: 'PyPI 憑證 (~/.pypirc)', re: /(?:^|\/)\.pypirc$/ },
  { name: 'NPM 憑證 (~/.npmrc)', re: /(?:^|\/)\.npmrc$/ },
  { name: 'RubyGems 憑證 (~/.gem/credentials)', re: /(?:^|\/)\.gem\/credentials$/ },
  { name: 'Terraform 憑證 (~/.terraform.d/credentials)', re: /(?:^|\/)\.terraform\.d\/credentials/ },
  { name: '私鑰檔案 (id_rsa / id_ed25519 / .pem / .key / .pfx / .p12)', re: /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$|\.(?:pem|key|pfx|p12)$/ },
  { name: '環境變數機密檔 (.env)', re: /(?:^|\/)\.env(?:\.[^/]+)?$/, exempt: /\.(?:example|sample|template|dist)$/ },
];

function matchesWildcard(target, pattern) {
  const normPat = normalizePath(pattern);
  if (!normPat) return false;
  const escaped = normPat
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*');
  return new RegExp(`(?:^|/)${escaped}(?:/|$)`).test(target);
}

function checkSensitivePath(rawPath, operation, config) {
  const norm = normalizePath(rawPath);
  if (!norm) return null;

  // Allowlist takes precedence
  for (const allow of config.customAllowPaths) {
    if (matchesWildcard(norm, allow)) return null;
  }

  // Custom deny paths
  for (const denyPat of config.customDenyPaths) {
    if (matchesWildcard(norm, denyPat)) {
      return `命中自訂敏感路徑規則: ${denyPat}`;
    }
  }

  // Built-in rules
  for (const rule of BUILTIN_SENSITIVE_PATTERNS) {
    if (rule.re.test(norm)) {
      if (rule.exempt && rule.exempt.test(norm)) continue;
      if (operation === 'read' && rule.allowReadIf?.some((r) => r.test(norm))) {
        continue;
      }
      return `敏感檔案保護：禁止對「${rule.name}」執行 ${operation} 操作 (${rawPath})`;
    }
  }
  return null;
}

// ─── Dangerous Command Rules ─────────────────────────────────────────────────

const BUILTIN_DANGEROUS_COMMANDS = [
  { name: 'Windows 註冊表工具 (reg.exe)', re: /(?:^|[;&|]\s*)(?:reg(?:\.exe)?)\s+(?:add|delete|import|export|restore|save|unload)\b/i },
  { name: 'Windows 服務控制 (sc.exe)', re: /(?:^|[;&|]\s*)(?:sc(?:\.exe)?)\s+(?:create|delete|config|stop|failure)\b/i },
  { name: 'Windows 排程任務 (schtasks)', re: /(?:^|[;&|]\s*)schtasks(?:\.exe)?\b/i },
  { name: 'WMIC 系統管理指令 (wmic)', re: /(?:^|[;&|]\s*)wmic(?:\.exe)?\b/i },
  { name: 'WSL 系統管理 (wsl / wslconfig)', re: /(?:^|[;&|]\s*)wsl(?:config)?(?:\.exe)?\b/i },
  { name: '開機與磁碟工具 (bcdedit / diskpart / format)', re: /(?:^|[;&|]\s*)(?:bcdedit|diskpart|format)(?:\.exe)?\b/i },
  { name: '系統帳戶修改 (net user / net localgroup)', re: /(?:^|[;&|]\s*)net(?:\.exe)?\s+(?:user|localgroup)\b/i },
  { name: '危險遞迴強制刪除 (rm -rf 根目錄/家目錄/磁碟根)', re: /\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(?:\/(?:\s|$|\*)|~(?:\/|\s|$)|["']?[a-zA-Z]:[\\/]["']?(?:\s|$)|\/[a-zA-Z](?:\/|\s|$))/i },
  { name: 'PowerShell 危險遞迴刪除 (Remove-Item 根/家目錄)', re: /\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:["']?[a-zA-Z]:[\\/]["']?(?:\s|$)|~|\\Windows\\|\\Users\\[^\\]+\s*$)/i },
  { name: 'CMD 危險強制刪除 (del/rd 系統或磁碟根)', re: /\b(?:del|rmdir|rd)\s+(?:\/[fsq]\s+)+(?:["']?[a-zA-Z]:[\\/](?:Windows|Users)?["']?(?:\s|$))/i },
  { name: 'Git 強制推送 (git push --force)', re: /\bgit\s+push\b(?![^\n]*--force-with-lease)[^\n]*(?:\s--force\b|\s-f\b)/i },
  { name: 'Git 硬重置 (git reset --hard)', re: /\bgit\s+reset\s+--hard\b/i },
  { name: '遠端腳本直接管線執行 (curl/wget | sh/bash)', re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b/i },
  { name: 'PowerShell 遠端下載執行 (irm/iwr | iex)', re: /\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b/i },
];

const CMD_SENSITIVE_TOKENS = [
  { name: '~/.ssh', re: /(?:~|\/Users\/[^/\s]+|\\Users\\[^\\\s]+|%USERPROFILE%|\$HOME)[/\\]\.ssh(?:[/\\]|$|\s)/i },
  { name: '~/.aws', re: /(?:~|\/Users\/[^/\s]+|\\Users\\[^\\\s]+|%USERPROFILE%|\$HOME)[/\\]\.aws(?:[/\\]|$|\s)/i },
  { name: '~/.git-credentials', re: /\.git-credentials\b/i },
  { name: '~/.npmrc', re: /(?:~|\/Users\/[^/\s]+|\\Users\\[^\\\s]+|%USERPROFILE%|\$HOME)[/\\]\.npmrc\b/i },
  { name: '~/.kube/config', re: /\.kube[/\\]config\b/i },
  { name: '~/.docker/config.json', re: /\.docker[/\\]config\.json\b/i },
];

function checkCommand(command, config) {
  if (!command || typeof command !== 'string') return null;

  if (config.modules.dangerousCommands) {
    for (const rule of BUILTIN_DANGEROUS_COMMANDS) {
      if (rule.re.test(command)) {
        return `高危指令攔截：命中「${rule.name}」規則`;
      }
    }
    for (const custom of config.customDenyCommands) {
      if (!custom) continue;
      if (command.toLowerCase().includes(String(custom).toLowerCase())) {
        return `高危指令攔截：命中自訂規則「${custom}」`;
      }
    }
  }

  if (config.modules.sensitiveFiles) {
    for (const tok of CMD_SENSITIVE_TOKENS) {
      if (tok.re.test(command)) {
        // Allow if explicitly in customAllowPaths
        const home = getHomeNormalized();
        const expanded = tok.name.replace(/^~/, home);
        if (config.customAllowPaths.some((p) => matchesWildcard(expanded, p))) {
          continue;
        }
        return `敏感檔案保護：禁止透過終端指令存取「${tok.name}」`;
      }
    }
  }

  return null;
}

// ─── Auto Backup ─────────────────────────────────────────────────────────────

function pruneBackups(config) {
  try {
    const root = getBackupsDir();
    if (!fs.existsSync(root)) return;
    const maxDays = config.autoBackup.maxBackupDays || 7;
    const maxCount = config.autoBackup.maxBackupCount || 200;
    const cutoffMs = Date.now() - maxDays * 86400 * 1000;

    const allFiles = [];
    for (const dayDir of fs.readdirSync(root)) {
      const fullDay = path.join(root, dayDir);
      let st;
      try { st = fs.statSync(fullDay); } catch { continue; }
      if (!st.isDirectory()) continue;
      for (const f of fs.readdirSync(fullDay)) {
        if (f.endsWith('.meta.json')) continue;
        const fp = path.join(fullDay, f);
        try {
          const fst = fs.statSync(fp);
          allFiles.push({ fp, mtimeMs: fst.mtimeMs });
        } catch { /* ignore */ }
      }
    }

    allFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);
    for (let i = 0; i < allFiles.length; i++) {
      const item = allFiles[i];
      if (i >= maxCount || item.mtimeMs < cutoffMs) {
        try { fs.unlinkSync(item.fp); } catch { /* ignore */ }
        try { fs.unlinkSync(item.fp + '.meta.json'); } catch { /* ignore */ }
      }
    }
  } catch {
    // ignore cleanup failures
  }
}

function backupFileIfNeeded(rawPath, toolName, config) {
  if (!config.modules.autoBackup || !rawPath) return;
  try {
    const resolved = path.resolve(rawPath);
    if (!fs.existsSync(resolved)) return;
    const st = fs.statSync(resolved);
    if (!st.isFile()) return;
    const maxBytes = (config.autoBackup.maxFileSizeMB || 20) * 1024 * 1024;
    if (st.size > maxBytes) return;

    const dayDir = path.join(getBackupsDir(), todayStr());
    fs.mkdirSync(dayDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const safeBase = path.basename(resolved).replace(/[^a-zA-Z0-9._-]/g, '_');
    const dest = path.join(dayDir, `${stamp}_${safeBase}`);
    fs.copyFileSync(resolved, dest);
    fs.writeFileSync(
      dest + '.meta.json',
      JSON.stringify({
        originalPath: resolved,
        backupPath: dest,
        size: st.size,
        toolName,
        backedUpAt: new Date().toISOString(),
      }, null, 2) + '\n',
      'utf8'
    );
    appendAuditLog({ action: 'backup', toolName, path: resolved, backupPath: dest, size: st.size });
    pruneBackups(config);
  } catch {
    // never fail tool execution due to backup error
  }
}

// ─── Main Hook Entry ─────────────────────────────────────────────────────────

function deny(reason) {
  const msg = `[SafeGuard] ${reason}`;
  process.stderr.write(msg + '\n');
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: msg,
    },
  }));
  process.exit(2);
}

async function readStdinJson() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

function extractFilePath(input) {
  if (!input || typeof input !== 'object') return '';
  return input.file_path || input.filePath || input.path || input.target_file || '';
}

function extractCommand(input) {
  if (!input || typeof input !== 'object') return '';
  return input.command || input.cmd || input.script || '';
}

async function main() {
  if (isDisabledInWorkBuddySettings()) {
    process.exit(0);
  }
  const config = loadConfig();
  if (!config.enabled) {
    process.exit(0);
  }

  const payload = await readStdinJson();
  const toolName = String(payload.tool_name || payload.toolName || '');
  const toolInput = payload.tool_input || payload.toolInput || payload.input || {};

  let violation = null;

  if (toolName === 'Bash' || toolName === 'PowerShell') {
    const cmd = extractCommand(toolInput);
    violation = checkCommand(cmd, config);
    if (violation) {
      appendAuditLog({
        action: config.mode === 'audit' ? 'audit' : 'block',
        toolName,
        reason: violation,
        command: cmd.slice(0, 300),
      });
    }
  } else if (toolName === 'Read') {
    if (config.modules.sensitiveFiles) {
      const fp = extractFilePath(toolInput);
      violation = checkSensitivePath(fp, 'read', config);
      if (violation) {
        appendAuditLog({ action: config.mode === 'audit' ? 'audit' : 'block', toolName, reason: violation, path: fp });
      }
    }
  } else if (toolName === 'Write' || toolName === 'Edit' || toolName === 'MultiEdit') {
    const fp = extractFilePath(toolInput);
    if (config.modules.sensitiveFiles) {
      violation = checkSensitivePath(fp, 'write', config);
      if (violation) {
        appendAuditLog({ action: config.mode === 'audit' ? 'audit' : 'block', toolName, reason: violation, path: fp });
      }
    }
    if (!violation || config.mode === 'audit') {
      backupFileIfNeeded(fp, toolName, config);
    }
  }

  if (violation && config.mode !== 'audit') {
    deny(violation);
  }

  process.exit(0);
}

main().catch(() => process.exit(0));
