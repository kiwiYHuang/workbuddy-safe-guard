---
name: safe-guard
description: |
  管理 WorkBuddy 輕量安全守衛（Safe Guard）：查詢目前開關狀態、單獨開啟或關閉敏感檔案保護／高危指令攔截／改檔前自動備份、切換阻擋或僅審計模式、自訂白名單與黑名單、查看攔截日誌或還原自動備份的檔案。
  觸發詞：安全守衛、safe guard、查看安全守衛、關閉安全守衛、開啟安全守衛、關閉自動備份、開啟自動備份、敏感檔案保護、攔截記錄、還原備份。
description_en: |
  Manage WorkBuddy Safe Guard: check status, toggle sensitive file protection, dangerous command blocking, or pre-edit auto backup, switch between block and audit modes, manage custom allow/deny rules, inspect guard logs, or restore backed-up files.
---

# Safe Guard 輕量安全守衛管理

本技能透過執行 `${CLAUDE_PLUGIN_ROOT}/scripts/manage.mjs`（若環境變數未設定，路徑為 `~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard/scripts/manage.mjs`）即時管理設定檔 `~/.workbuddy/safe-guard-config.json`，**所有變更立即生效，不需重啟 WorkBuddy**。

## 常用指令

- **查詢狀態與最近攔截事件**：
  `node ~/.workbuddy/plugins/marketplaces/workbuddy-plugins-local/safe-guard/scripts/manage.mjs status`
- **總開關**：
  `node .../manage.mjs on` / `node .../manage.mjs off`
- **單獨開關子模組**（`sensitiveFiles` | `dangerousCommands` | `autoBackup`）：
  `node .../manage.mjs set autoBackup off`
  `node .../manage.mjs set sensitiveFiles on`
- **切換模式**（`block` 阻擋 / `audit` 僅記錄不阻擋）：
  `node .../manage.mjs mode audit`
- **自訂規則**：
  `node .../manage.mjs allow-path ".env.local"`
  `node .../manage.mjs deny-path "secrets/**"`
  `node .../manage.mjs deny-cmd "DROP TABLE"`
- **查看日誌與備份**：
  `node .../manage.mjs logs 20`
  `node .../manage.mjs backups 20`
  `node .../manage.mjs restore "<backupPath>"`

## 回覆原則
執行完指令後，用簡潔表格或條列回覆目前開關狀態，不需貼出冗長原始 JSON。
