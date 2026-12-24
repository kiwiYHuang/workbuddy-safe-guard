#!/usr/bin/env node
/**
 * safe-guard/scripts/manage.mjs
 * CLI utility to inspect and toggle Safe Guard settings, logs, and backups.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function getWorkBuddyDir() {
  const fromEnv = (process.env.WORKBUDDY_CONFIG_DIR || '').trim();
  if (fromEnv) return fromEnv;
  return path.join(os.homedir() || process.env.HOME || '', '.workbuddy');
}

const CONFIG_PATH = path.join(getWorkBuddyDir(), 'safe-guard-config.json');
const LOGS_DIR = path.join(getWorkBuddyDir(), 'guard-logs');
const BACKUPS_DIR = path.join(getWorkBuddyDir(), 'guard-backups');

const DEFAULT_CONFIG = {
  enabled: true,
  mode: 'block',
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

function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) {
    saveConfig(DEFAULT_CONFIG);
    return structuredClone(DEFAULT_CONFIG);
  }
  const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  return {
    ...DEFAULT_CONFIG,
    ...raw,
    modules: { ...DEFAULT_CONFIG.modules, ...(raw.modules || {}) },
    autoBackup: { ...DEFAULT_CONFIG.autoBackup, ...(raw.autoBackup || {}) },
    customAllowPaths: Array.isArray(raw.customAllowPaths) ? raw.customAllowPaths : [],
    customDenyPaths: Array.isArray(raw.customDenyPaths) ? raw.customDenyPaths : [],
    customDenyCommands: Array.isArray(raw.customDenyCommands) ? raw.customDenyCommands : [],
  };
}

function saveConfig(cfg) {
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
}

function parseBool(v) {
  const s = String(v || '').toLowerCase();
  if (['on', 'true', '1', 'enable', 'enabled', 'yes'].includes(s)) return true;
  if (['off', 'false', '0', 'disable', 'disabled', 'no'].includes(s)) return false;
  return null;
}

function listRecentLogs(limit = 20) {
  if (!fs.existsSync(LOGS_DIR)) return [];
  const files = fs.readdirSync(LOGS_DIR).filter((f) => f.endsWith('.jsonl')).sort().reverse();
  const entries = [];
  for (const f of files) {
    const lines = fs.readFileSync(path.join(LOGS_DIR, f), 'utf8').trim().split('\n').filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      try { entries.push(JSON.parse(lines[i])); } catch { /* ignore */ }
      if (entries.length >= limit) return entries;
    }
  }
  return entries;
}

function listRecentBackups(limit = 20) {
  if (!fs.existsSync(BACKUPS_DIR)) return [];
  const days = fs.readdirSync(BACKUPS_DIR).sort().reverse();
  const items = [];
  for (const d of days) {
    const fullDay = path.join(BACKUPS_DIR, d);
    if (!fs.statSync(fullDay).isDirectory()) continue;
    const metas = fs.readdirSync(fullDay).filter((f) => f.endsWith('.meta.json')).sort().reverse();
    for (const m of metas) {
      try {
        items.push(JSON.parse(fs.readFileSync(path.join(fullDay, m), 'utf8')));
      } catch { /* ignore */ }
      if (items.length >= limit) return items;
    }
  }
  return items;
}

const [, , cmd = 'status', arg1, arg2] = process.argv;

const cfg = loadConfig();

switch (cmd) {
  case 'status': {
    const recentLogs = listRecentLogs(5);
    console.log(JSON.stringify({
      configPath: CONFIG_PATH,
      enabled: cfg.enabled,
      mode: cfg.mode,
      modules: cfg.modules,
      autoBackup: cfg.autoBackup,
      customAllowPaths: cfg.customAllowPaths,
      customDenyPaths: cfg.customDenyPaths,
      customDenyCommands: cfg.customDenyCommands,
      recentEvents: recentLogs,
    }, null, 2));
    break;
  }
  case 'on':
    cfg.enabled = true;
    saveConfig(cfg);
    console.log('✅ Safe Guard 已開啟 (enabled=true)');
    break;
  case 'off':
    cfg.enabled = false;
    saveConfig(cfg);
    console.log('⏸️ Safe Guard 已關閉 (enabled=false)');
    break;
  case 'set': {
    const valid = ['sensitiveFiles', 'dangerousCommands', 'autoBackup'];
    if (!valid.includes(arg1)) {
      console.error(`未知模組: ${arg1}。可用模組: ${valid.join(', ')}`);
      process.exit(1);
    }
    const val = parseBool(arg2);
    if (val === null) {
      console.error(`無效開關值: ${arg2}。請使用 on 或 off`);
      process.exit(1);
    }
    cfg.modules[arg1] = val;
    saveConfig(cfg);
    console.log(`✅ 模組 ${arg1} 已設為 ${val ? '開啟 (on)' : '關閉 (off)'}`);
    break;
  }
  case 'mode': {
    if (!['block', 'audit'].includes(arg1)) {
      console.error('無效模式，請使用 block 或 audit');
      process.exit(1);
    }
    cfg.mode = arg1;
    saveConfig(cfg);
    console.log(`✅ Safe Guard 模式已切換為: ${arg1}`);
    break;
  }
  case 'allow-path':
    if (!arg1) { console.error('請提供路徑樣式'); process.exit(1); }
    if (!cfg.customAllowPaths.includes(arg1)) cfg.customAllowPaths.push(arg1);
    saveConfig(cfg);
    console.log(`✅ 已加入白名單路徑: ${arg1}`);
    break;
  case 'deny-path':
    if (!arg1) { console.error('請提供路徑樣式'); process.exit(1); }
    if (!cfg.customDenyPaths.includes(arg1)) cfg.customDenyPaths.push(arg1);
    saveConfig(cfg);
    console.log(`✅ 已加入敏感路徑黑名單: ${arg1}`);
    break;
  case 'deny-cmd':
    if (!arg1) { console.error('請提供指令關鍵字'); process.exit(1); }
    if (!cfg.customDenyCommands.includes(arg1)) cfg.customDenyCommands.push(arg1);
    saveConfig(cfg);
    console.log(`✅ 已加入危險指令黑名單: ${arg1}`);
    break;
  case 'logs':
    console.log(JSON.stringify(listRecentLogs(Number(arg1) || 20), null, 2));
    break;
  case 'backups':
    console.log(JSON.stringify(listRecentBackups(Number(arg1) || 20), null, 2));
    break;
  case 'restore': {
    if (!arg1) { console.error('請提供備份檔案路徑'); process.exit(1); }
    const metaPath = arg1.endsWith('.meta.json') ? arg1 : arg1 + '.meta.json';
    if (!fs.existsSync(metaPath)) {
      console.error(`找不到備份詮釋資料: ${metaPath}`);
      process.exit(1);
    }
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    fs.copyFileSync(meta.backupPath, meta.originalPath);
    console.log(`✅ 已還原: ${meta.originalPath}`);
    break;
  }
  default:
    console.log('用法: node manage.mjs <status|on|off|set <module> <on|off>|mode <block|audit>|allow-path <p>|deny-path <p>|deny-cmd <c>|logs [N]|backups [N]|restore <backupPath>>');
}
