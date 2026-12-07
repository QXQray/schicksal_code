# Schicksal TLS 憑證產生指南（Windows）

請先在 PowerShell 切換到專案資料夾：

```powershell
cd "C:\Users\User\Downloads\schicksal_code"
```

切換工作目錄，使產出的憑證與金鑰放在專案內。

## 1. 確認 OpenSSL

```powershell
openssl version
```

確認 OpenSSL 已安裝並可在終端機執行。

若找不到命令，使用 Git 內建的 OpenSSL：

```powershell
& "C:\Program Files\Git\usr\bin\openssl.exe" version
```

若 Git 安裝於其他位置，請以實際的 `openssl.exe` 完整路徑替換上面的路徑。

## 2. 設定區網 IP

編輯 `ssl.conf`，在 `[alt_names]` 區段確認或新增伺服器 IP：

```ini
IP.1 = 127.0.0.1
IP.2 = 伺服器的區網 IP
```

查看伺服器區網 IP：

```powershell
ipconfig
```

對應「IPv4 位址」。本機測試可只保留 `127.0.0.1`。

## 3. 產生憑證與私鑰

一般情況：

```powershell
openssl req -newkey rsa:2048 -nodes -keyout server.key -x509 -days 365 -out server.cer -config ssl.conf
```

若使用 Git 內建 OpenSSL：

```powershell
& "C:\Program Files\Git\usr\bin\openssl.exe" req -newkey rsa:2048 -nodes -keyout server.key -x509 -days 365 -out server.cer -config ssl.conf
```

此指令會產生：

- `server.key`：伺服器私鑰，不可公開。
- `server.cer`：伺服器憑證。

## 4. 確認檔案

```powershell
Get-Item server.key, server.cer
```

確認兩個檔案皆已產生。

檢查憑證內容：

```powershell
openssl x509 -in server.cer -noout -subject -dates -ext subjectAltName
```

檔案或憑證內容有問題時重新產生：

```powershell
Remove-Item server.key, server.cer -ErrorAction SilentlyContinue
openssl req -newkey rsa:2048 -nodes -keyout server.key -x509 -days 365 -out server.cer -config ssl.conf
```

先刪除舊檔，再一次產生成對的新憑證與私鑰。
