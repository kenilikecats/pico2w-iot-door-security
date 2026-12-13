# Kali Linux VM 安裝說明

建置日期：2026-10-27

## 環境

| 項目 | 內容 |
|---|---|
| 主機系統 | Windows 11 Home |
| 主機記憶體 | 31.4 GB |
| 虛擬機軟體 | Oracle VirtualBox 7.2.22（r175245） |
| 客體系統 | Kali Linux 2026.3（官方 VirtualBox 預建映像檔） |

## VM 資訊

| 項目 | 內容 |
|---|---|
| VM 名稱 | `kali-linux-2026.3-virtualbox-amd64` |
| 系統類型 | Debian (64-bit) |
| CPU | 2 核心 |
| 記憶體 | 4 GB（預設 2 GB，已調高） |
| 開機模式 | BIOS |
| 顯示卡 | VMSVGA |
| 檔案位置 | `%USERPROFILE%\Downloads\KaliVM\kali-linux-2026.3-virtualbox-amd64\` |
| 虛擬硬碟 | `kali-linux-2026.3-virtualbox-amd64.vdi`（約 15.67 GB） |

## 使用方式

1. 開啟 VirtualBox。
2. 在左側清單選擇 `kali-linux-2026.3-virtualbox-amd64`，按「啟動」。
3. 登入：
   - 帳號：`kali`
   - 密碼：`kali`
4. 第一次登入後建議修改密碼：
   ```bash
   passwd
   ```

## 安裝過程

### 1. 選擇虛擬機軟體

- 原本選 VMware Workstation Pro，但從 Broadcom 下載必須註冊帳號，因此改用 VirtualBox。
- VirtualBox 由 Oracle 提供，免費開源，不需註冊即可下載。

### 2. 安裝 VirtualBox

- 下載來源：https://download.virtualbox.org/virtualbox/7.2.22/
- 安裝檔：`VirtualBox-7.2.22-175245-Win.exe`
- 驗證：
  - SHA256：`afd0ff1656cbe04ed88ce619594ae021419d97cce89fa9bdc443e9a963f1713f`（與官方一致）
  - 數位簽章：Oracle America, Inc.（有效）
- 前置需求：Visual C++ x64 執行環境（主機已安裝 v14.51）
- 安裝指令（需系統管理員權限）：
  ```powershell
  VirtualBox-7.2.22-175245-Win.exe --silent --ignore-reboot
  ```

### 3. 下載 Kali VirtualBox 映像檔

- 下載來源：https://cdimage.kali.org/current/
- 檔案：`kali-linux-2026.3-virtualbox-amd64.7z`（3.61 GB）
- SHA256：`84863c4fa46b2f1b29b152348583c6fb20f68f91971617c0d684e0eb163aab6d`（與官方一致）

### 4. 解壓縮並匯入

```powershell
# 解壓縮
& "C:\Program Files\7-Zip\7z.exe" x kali-linux-2026.3-virtualbox-amd64.7z -o"$env:USERPROFILE\Downloads\KaliVM"

# 註冊到 VirtualBox
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" registervm "$env:USERPROFILE\Downloads\KaliVM\kali-linux-2026.3-virtualbox-amd64\kali-linux-2026.3-virtualbox-amd64.vbox"

# 記憶體調為 4 GB
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm "kali-linux-2026.3-virtualbox-amd64" --memory 4096
```

### 5. 清理

安裝完成後已刪除 VirtualBox 安裝檔與 Kali 的 `.7z` 壓縮檔。

## 常用 VBoxManage 指令

```powershell
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm = "kali-linux-2026.3-virtualbox-amd64"

& $vb list vms                              # 列出所有 VM
& $vb startvm $vm                           # 開機（有視窗）
& $vb controlvm $vm acpipowerbutton         # 正常關機
& $vb snapshot $vm take "clean-install"     # 建立快照
& $vb snapshot $vm restore "clean-install"  # 還原快照（需先關機）
& $vb modifyvm $vm --cpus 4                 # 調整 CPU 數（需先關機）
```

## 專題環境設定（任務 C，2026-11-20）

### 已安裝套件

| 套件 | 版本 | 用途 |
|---|---|---|
| mosquitto | 2.1.2 | MQTT broker（已 `systemctl enable`，開機自動啟動） |
| mosquitto-clients | 2.1.2 | `mosquitto_pub` / `mosquitto_sub` 測試工具 |
| python3 / python3-pip | 3.14.7 / 26.2.2 | IDS、攻擊方測試器 |
| wireshark | 4.6.9 | 封包擷取 |

驗證：`mosquitto_sub -t test` 收到 `mosquitto_pub -t test -m hello` 的 `hello` ✅

### 快照

- `clean-install`：安裝後原始狀態（任務 C 前），弄壞可還原。

### 已知問題與注意事項

- **apt 安裝時務必加 `NEEDRESTART_SUSPEND=1`**：Kali 的 `needrestart` 會在升級函式庫後自動重啟服務，曾把桌面工作階段登出、並停掉 VirtualBox Guest 服務（VBoxService），導致從主機的 `VBoxManage guestcontrol` 斷線。解法是 VM 正常關機再開機。
  ```bash
  sudo NEEDRESTART_SUSPEND=1 apt-get install -y <套件>
  ```
- **從 Windows Git Bash 呼叫 `VBoxManage guestcontrol` 要設 `MSYS_NO_PATHCONV=1`**，否則 `/bin/bash` 會被改寫成 Windows 路徑。VirtualBox 7.2 的 `--exe` 後面 `--` 之後的參數不含 argv[0]。
- **網路目前是 NAT**（客體 IP `192.0.2.15`）：Pico 連不到這台 broker。隔離 AP 準備好後要改成「橋接」到連 AP 的那張網卡（任務 D）。
- mosquitto 2.x 預設只聽 localhost；之後會換成專題的 mTLS 設定（`host/broker/`）。

## 建議

- 開始做作業前先建一個快照，之後環境弄壞可以直接還原。
- 開機後可更新系統：
  ```bash
  sudo apt update && sudo apt full-upgrade -y
  ```
