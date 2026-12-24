#!/usr/bin/env node
/**
 * safe-guard/scripts/install.mjs
 * One-click installer for WorkBuddy Safe Guard:
 * 1. Copies skills/safe-guard/SKILL.md -> ~/.workbuddy/skills/safe-guard/SKILL.md
 * 2. Registers PreToolUse hook in ~/.workbuddy/settings.json (with backup)
 * 3. Ensures ~/.workbuddy/safe-guard-config.json exists
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PLUGIN_ROOT = path.resolve(__dirname, '..');

function getWorkBuddyDir() {
  const fromEnv = (process.env.WORKBUDDY_CONFIG_DIR || '').trim();
  if (fromEnv) return fromEnv;
  return path.join(os.homedir() || process.env.HOME || '', '.workbuddy');
}

function resolveNodeExecutable(wbDir) {
  const bundledRoot = path.join(wbDir, 'binaries', 'node', 'versions');
  if (fs.existsSync(bundledRoot)) {
    const dirs = fs.readdirSync(bundledRoot).filter((d) => !d.startsWith('.')).sort().reverse();
    for (const d of dirs) {
      const candidate = path.join(bundledRoot, d, process.platform === 'win32' ? 'node.exe' : 'bin/node');
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  return process.execPath || 'node';
}

const wbDir = getWorkBuddyDir();
const skillSrc = path.join(PLUGIN_ROOT, 'skills', 'safe-guard', 'SKILL.md');
const skillDstDir = path.join(wbDir, 'skills', 'safe-guard');
fs.mkdirSync(skillDstDir, { recursive: true });
fs.copyFileSync(skillSrc, path.join(skillDstDir, 'SKILL.md'));
console.log(`✅ Installed skill to ${path.join(skillDstDir, 'SKILL.md')}`);

const guardScript = path.join(PLUGIN_ROOT, 'scripts', 'guard.mjs').replace(/\\/g, '/');
const nodeBin = resolveNodeExecutable(wbDir);
const hookCmd = `"${nodeBin}" "${guardScript}"`;

const settingsPath = path.join(wbDir, 'settings.json');
let settings = {};
if (fs.existsSync(settingsPath)) {
  const backupPath = `${settingsPath}.bak-safeguard-${Date.now()}`;
  fs.copyFileSync(settingsPath, backupPath);
  settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  console.log(`📦 Backed up settings.json to ${backupPath}`);
}

settings.hooks = settings.hooks && typeof settings.hooks === 'object' ? settings.hooks : {};
settings.hooks.PreToolUse = Array.isArray(settings.hooks.PreToolUse) ? settings.hooks.PreToolUse : [];

const alreadyInstalled = settings.hooks.PreToolUse.some((entry) =>
  Array.isArray(entry.hooks) && entry.hooks.some((h) => String(h.command || '').includes('safe-guard/scripts/guard.mjs'))
);

if (!alreadyInstalled) {
  settings.hooks.PreToolUse.push({
    matcher: 'Bash|PowerShell|Read|Write|Edit|MultiEdit',
    hooks: [{ type: 'command', command: hookCmd, timeout: 10 }],
  });
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + '\n', 'utf8');
  console.log(`✅ Registered PreToolUse hook in ${settingsPath}`);
} else {
  console.log(`ℹ️ PreToolUse hook already registered in ${settingsPath}`);
}

const configPath = path.join(wbDir, 'safe-guard-config.json');
if (!fs.existsSync(configPath)) {
  fs.writeFileSync(configPath, JSON.stringify({
    enabled: true,
    mode: 'block',
    modules: { sensitiveFiles: true, dangerousCommands: true, autoBackup: true },
    autoBackup: { maxFileSizeMB: 20, maxBackupCount: 200, maxBackupDays: 7 },
    customAllowPaths: [],
    customDenyPaths: [],
    customDenyCommands: [],
  }, null, 2) + '\n', 'utf8');
  console.log(`✅ Created default config at ${configPath}`);
}

console.log('\n🎉 Safe Guard installation complete. Please restart WorkBuddy to activate.');
