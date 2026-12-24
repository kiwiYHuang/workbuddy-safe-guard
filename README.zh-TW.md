# WorkBuddy Safe Guard（輕量安全守衛）

[English](./README.md) | **繁體中文**

> 零注入、零依賴的 WorkBuddy 輕量安全守衛插件，為關閉內建沙箱後的 WorkBuddy 提供日常安全護欄，**與企業端點安全軟體／EDR 完全相容**。

## 為什麼需要這個插件？

在部分 Windows 企業環境中，依賴跨進程 DLL 注入與 API Hook 的內建沙箱容易觸發企業端點安全軟體（EDR）的行為誤報。

當你關閉內建沙箱以避免誤報後，**WorkBuddy Safe Guard** 透過 WorkBuddy 原生的 `PreToolUse` Hook 接手核心的日常安全防護：純 Node.js 靜態規則檢查，**不注入 DLL、不啟動 PowerShell、不掃描系統進程**，單次檢查僅耗時約 20～40ms。

## 功能模組

| 模組 | 預設 | 防護內容 |
|---|---|---|
| **敏感檔案保護** (`sensitiveFiles`) | 開啟 | 攔截讀／寫／刪 `~/.ssh/`（放行公鑰與 `config`/`known_hosts` 讀取）、`~/.aws/`、`~/.gcp/`、`~/.azure/`、`~/.gnupg/`、`~/.kube/config`、`~/.docker/config.json`、`~/.git-credentials`、`~/.npmrc`、`.env`（放行 `.env.example` / `.sample` / `.template`）、私鑰檔（`id_rsa` / `.pem` / `.key` / `.p12` / `.pfx`）等 |
| **高危指令攔截** (`dangerousCommands`) | 開啟 | 攔截 `reg`、`sc`、`schtasks`、`wmic`、`wsl`、`bcdedit`、`diskpart`、`format`、`net user/localgroup`、危險 `rm -rf` / `Remove-Item`、`git push --force`、`git reset --hard`、遠端管線執行腳本（`curl \| sh`、`irm \| iex`）等 |
| **改檔前自動備份** (`autoBackup`) | 開啟 | 在 `Write` / `Edit` / `MultiEdit` 覆寫既有檔案前，自動備份原檔到 `~/.workbuddy/guard-backups/`（預設保留 7 天／最多 200 份），支援一鍵還原 |

- **零外部依賴**：僅使用 Node.js 內建模組（`node:fs`、`node:os`、`node:path`）。
- **熱生效獨立開關**：所有開關與自訂規則存於 `~/.workbuddy/safe-guard-config.json`，修改後**立即生效，無需重啟 WorkBuddy**。

---

## 安裝方式

### 方式一：一鍵安裝（推薦）

```bash
git clone https://github.com/kiwiYHuang/workbuddy-safe-guard.git ~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard
node ~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard/scripts/install.mjs
```

安裝腳本會自動完成：
1. 同步管理技能（Skill）到 `~/.workbuddy/skills/safe-guard/`
2. 自動備份原 `~/.workbuddy/settings.json` 並掛載 `PreToolUse` Hook
3. 初始化預設設定檔 `~/.workbuddy/safe-guard-config.json`

完成後**重啟一次 WorkBuddy** 即可生效。

### 方式二：手動掛載 Hook

在 `~/.workbuddy/settings.json` 的 `hooks` 區塊加入：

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

*(Windows 建議使用絕對路徑，並優先指定 WorkBuddy 內建的 `node.exe`。)*

---

## 使用方式

### 1. 在 WorkBuddy 對話中直接管理（透過內建 `safe-guard` Skill）

直接用自然語言對 WorkBuddy 說：
- 「查看安全守衛狀態」
- 「關閉安全守衛」 / 「開啟安全守衛」
- 「關閉自動備份」 / 「開啟敏感檔案保護」
- 「把安全守衛切換成僅記錄模式（audit）」
- 「把 `.env.local` 加入安全守衛白名單」
- 「查看最近攔截記錄」 / 「查看最近備份並還原」

### 2. 命令列管理（`scripts/manage.mjs`）

```bash
# 查看狀態與最近事件
node scripts/manage.mjs status

# 總開關
node scripts/manage.mjs on
node scripts/manage.mjs off

# 單獨開關子模組 (sensitiveFiles | dangerousCommands | autoBackup)
node scripts/manage.mjs set autoBackup off
node scripts/manage.mjs set dangerousCommands on

# 切換模式 (block: 直接阻擋 | audit: 僅記錄不阻擋)
node scripts/manage.mjs mode audit
node scripts/manage.mjs mode block

# 自訂白名單／黑名單
node scripts/manage.mjs allow-path ".env.local"
node scripts/manage.mjs deny-path "secrets/**"
node scripts/manage.mjs deny-cmd "DROP TABLE"

# 查看日誌、備份與還原
node scripts/manage.mjs logs 20
node scripts/manage.mjs backups 20
node scripts/manage.mjs restore "<backupFilePath>"
```

---

## 設定檔結構（`~/.workbuddy/safe-guard-config.json`）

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

- **攔截與備份日誌**：`~/.workbuddy/guard-logs/YYYY-MM-DD.jsonl`
- **自動備份目錄**：`~/.workbuddy/guard-backups/YYYY-MM-DD/`

---

## 防護邊界說明

`PreToolUse` 守衛在 WorkBuddy 呼叫工具（`Bash` / `PowerShell` / `Read` / `Write` / `Edit` / `MultiEdit`）**之前**進行規則檢查與阻擋，能有效防止絕大多數 AI 誤刪檔案、誤改系統設定與誤讀敏感憑證。與底層系統呼叫或 DLL 注入沙箱不同，它不會監控外部腳本執行期間內部的檔案或網路呼叫——這也是它能與企業端點安全軟體和平共存的原因。

## License

MIT
