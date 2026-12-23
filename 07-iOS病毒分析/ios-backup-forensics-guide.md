# iOS 本地备份 (`Manifest.db`) 与 SQLite 法证提取实战指南

> [⬅️ 返回 07-iOS病毒分析](./README.md) | [🔬 取证应急响应 SOP](./forensics-and-incident-response.md) | [🛠️ `sysdiagnose` 初筛工具](./scripts/README.md) | [🏠 返回主目录](../README.md)

在无越狱的 iOS 数字取证与安全事件调查中，**本地加密备份 (Encrypted iTunes/Finder Backup)** 是除 `sysdiagnose` 外最具价值的数据源。理解 `Manifest.db` 的哈希映射结构以及关键系统 SQLite 数据库的查询语句，是安全取证分析师的核心基本功。

---

## 一、iOS 备份目录结构与 `Manifest.db` 映射原理

使用 Finder / iTunes / `idevicebackup2` 备份 iOS 设备后，目录内包含以下核心文件：
- **`Info.plist`** & **`Status.plist`**：记录设备 UDID、序列号、iOS 版本、Build 号与已安装应用列表；
- **`Manifest.plist`**：记录备份是否加密（`IsEncrypted`）及硬件派生密钥包 (`BackupKeyBag`)；
- **`Manifest.db`**：SQLite 核心索引表（`Files` 表），将每个真实文件路径（`domain` + `relativePath`）通过 **`SHA-1(domain + "-" + relativePath)`** 映射为 40 位十六进制 `fileID`，实际文件存放在 `<fileID前两位>/<fileID>` 目录下。

> 💡 **为何必须勾选“加密本地备份”？**：未加密备份会跳过 Keychain 摘要、Safari 历史记录、健康数据与大量敏感系统日志数据库；使用 `mvt-ios decrypt-backup` 解密加密备份后，即可直接用标准 `sqlite3` 对全部数据库执行取证查询。

---

## 二、高价值取证 SQLite 查询语句速查表

> 注：Apple CoreData / Cocoa 时间戳通常以 **2001-01-01 00:00:00 UTC** 为纪元（Mac Absolute Time），需加上 **`978307200`** 秒转换为标准 Unix 时间戳；iMessage 新版数据库为纳秒级时间戳，需先除以 `1000000000`。

### 1. 在 `Manifest.db` 中定位任意系统库或目标 App 的沙盒文件
```sql
-- 查找所有与特定 App 或关键取证数据库对应的哈希 fileID
SELECT fileID, domain, relativePath
FROM Files
WHERE relativePath LIKE '%DataUsage.sqlite%'
   OR relativePath LIKE '%TCC.db%'
   OR relativePath LIKE '%sms.db%'
   OR relativePath LIKE '%History.db%';
```

### 2. 查询 `DataUsage.sqlite` 异常进程网络流量消耗（排查隐蔽外联进程）
```sql
SELECT
    p.ZPROCNAME AS process_name,
    p.ZBUNDLENAME AS bundle_id,
    datetime(u.ZTIMESTAMP + 978307200, 'unixepoch', 'localtime') AS ts,
    u.ZWIFIIN, u.ZWIFIOUT, u.ZWWANIN, u.ZWWANOUT
FROM ZLIVEUSAGE u
JOIN ZPROCESS p ON u.ZHASPROCESS = p.Z_PK
ORDER BY u.ZTIMESTAMP DESC
LIMIT 50;
```

### 3. 查询 `TCC.db` 隐私权限异常授权记录（麦克风/摄像头/定位/相册）
```sql
SELECT
    service,
    client,
    auth_value,
    datetime(last_modified, 'unixepoch', 'localtime') AS modified_at
FROM access
WHERE auth_value = 2
ORDER BY last_modified DESC;
```

### 4. 查询 `Safari History.db` 可疑钓鱼或水坑跳转链
```sql
SELECT
    datetime(v.visit_time + 978307200, 'unixepoch', 'localtime') AS visited_at,
    i.url,
    v.title
FROM history_visits v
JOIN history_items i ON v.history_item = i.id
ORDER BY v.visit_time DESC
LIMIT 50;
```

### 5. 查询 `sms.db` 疑似异常附件或特定时间窗口消息
```sql
SELECT
    datetime(m.date/1000000000 + 978307200, 'unixepoch', 'localtime') AS msg_time,
    h.id AS sender,
    a.filename,
    a.mime_type
FROM message m
LEFT JOIN handle h ON m.handle_id = h.ROWID
LEFT JOIN message_attachment_join maj ON m.ROWID = maj.message_id
LEFT JOIN attachment a ON maj.attachment_id = a.ROWID
WHERE a.filename IS NOT NULL
ORDER BY m.date DESC
LIMIT 40;
```
