# WorkBuddy Safe Guard

**English** | [繁體中文](./README.zh-TW.md)

> A lightweight, zero-injection, zero-dependency security guard plugin for WorkBuddy. Provides practical daily safety guardrails when the built-in sandbox is disabled, with full compatibility for enterprise endpoint security / EDR environments.

## Why Safe Guard?

On some Windows enterprise machines, built-in user-mode sandboxes that rely on cross-process DLL injection and API hooking can trigger false-positive behavioral alerts in endpoint security / EDR software.

When you disable the built-in sandbox to avoid those false positives, **WorkBuddy Safe Guard** steps in via WorkBuddy's native `PreToolUse` hook. It runs as a pure Node.js static rule checker—**no DLL injection, no PowerShell spawns, no process tree enumeration**—taking only ~20–40ms per check.

## Features

| Module | Default | What It Protects |
|---|---|---|
| **Sensitive File Protection** (`sensitiveFiles`) | Enabled | Blocks reading, writing, or deleting `~/.ssh/` (allows reading `*.pub`, `config`, `known_hosts`), `~/.aws/`, `~/.gcp/`, `~/.azure/`, `~/.gnupg/`, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `~/.npmrc`, `.env` (allows `.env.example` / `.sample` / `.template`), and private key files (`id_rsa`, `.pem`, `.key`, `.p12`, `.pfx`). |
| **Dangerous Command Blocking** (`dangerousCommands`) | Enabled | Blocks high-risk system/destructive commands such as `reg`, `sc`, `schtasks`, `wmic`, `wsl`, `bcdedit`, `diskpart`, `format`, `net user/localgroup`, destructive `rm -rf` / `Remove-Item`, `git push --force`, `git reset --hard`, and remote pipe-to-shell (`curl \| sh`, `irm \| iex`). |
| **Pre-Edit Auto Backup** (`autoBackup`) | Enabled | Automatically backs up existing files to `~/.workbuddy/guard-backups/` before `Write` / `Edit` / `MultiEdit` overwrites them (keeps 7 days / up to 200 backups by default), with one-command restore. |

- **Zero Dependencies**: Uses only Node.js built-ins (`node:fs`, `node:os`, `node:path`).
- **Hot-Reload Toggles**: Every module and custom rule lives in `~/.workbuddy/safe-guard-config.json` and takes effect **immediately without restarting WorkBuddy**.

---

## Installation

### Option 1: One-Click Installer (Recommended)

```bash
git clone https://github.com/kiwiYHuang/workbuddy-safe-guard.git ~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard
node ~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard/scripts/install.mjs
```

The installer automatically:
1. Installs the management skill to `~/.workbuddy/skills/safe-guard/`
2. Backs up `~/.workbuddy/settings.json` and registers the `PreToolUse` hook
3. Creates the default config at `~/.workbuddy/safe-guard-config.json`

Restart WorkBuddy once to activate.

### Option 2: Manual Hook Setup

Add the following to the `hooks` section of `~/.workbuddy/settings.json`:

```json
"hooks": {
  "PreToolUse": [
    {
      "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit",
      "hooks": [
        {
          "type": "command",
          "command": "node \"~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard/scripts/guard.mjs\"",
          "timeout": 10
        }
      ]
    }
  ]
}
```

*(On Windows, using an absolute path and WorkBuddy's bundled `node.exe` is recommended.)*

---

## Usage

### 1. Natural Language inside WorkBuddy (via built-in `safe-guard` Skill)

Just ask WorkBuddy directly:
- "Check Safe Guard status"
- "Turn off Safe Guard" / "Turn on Safe Guard"
- "Disable auto backup" / "Enable sensitive file protection"
- "Switch Safe Guard to audit mode"
- "Allow `.env.local` in Safe Guard"
- "Show recent Safe Guard logs" / "List and restore recent backups"

### 2. CLI Management (`scripts/manage.mjs`)

```bash
# Inspect current status and recent events
node scripts/manage.mjs status

# Master toggle
node scripts/manage.mjs on
node scripts/manage.mjs off

# Toggle individual modules (sensitiveFiles | dangerousCommands | autoBackup)
node scripts/manage.mjs set autoBackup off
node scripts/manage.mjs set dangerousCommands on

# Switch mode (block: deny tool call | audit: log only)
node scripts/manage.mjs mode audit
node scripts/manage.mjs mode block

# Custom allow / deny rules
node scripts/manage.mjs allow-path ".env.local"
node scripts/manage.mjs deny-path "secrets/**"
node scripts/manage.mjs deny-cmd "DROP TABLE"

# Logs, backups, and restore
node scripts/manage.mjs logs 20
node scripts/manage.mjs backups 20
node scripts/manage.mjs restore "<backupFilePath>"
```

---

## Configuration (`~/.workbuddy/safe-guard-config.json`)

```json
{
  "enabled": true,
  "mode": "block",
  "modules": {
    "sensitiveFiles": true,
    "dangerousCommands": true,
    "autoBackup": true
  },
  "autoBackup": {
    "maxFileSizeMB": 20,
    "maxBackupCount": 200,
    "maxBackupDays": 7
  },
  "customAllowPaths": [],
  "customDenyPaths": [],
  "customDenyCommands": []
}
```

- **Audit & Block Logs**: `~/.workbuddy/guard-logs/YYYY-MM-DD.jsonl`
- **Auto Backups**: `~/.workbuddy/guard-backups/YYYY-MM-DD/`

---

## Scope & Limitations

`PreToolUse` checks tool arguments and commands **before** WorkBuddy executes them (`Bash`, `PowerShell`, `Read`, `Write`, `Edit`, `MultiEdit`). It prevents the vast majority of accidental file deletions, credential leaks, and destructive system commands. Unlike a kernel or DLL-injection sandbox, it does not intercept syscalls made internally by third-party scripts once launched—which is also why it remains completely friendly to enterprise endpoint security software.

## License

MIT
