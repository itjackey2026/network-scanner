# network-scanner
基於 Python asyncio 與 Tkinter 開發的高效能多執行緒 IP 與 TCP Port 掃描工具，支援三級掃描模式、Banner/TLS 資訊抓取、中英文即時切換、字體縮放與 CSV/JSON 匯出。
<br>
A fast asynchronous IP & TCP Port Scanner with a Tkinter GUI built in Python. Features 3-tier scanning modes, banner/TLS info grabbing, instant Traditional Chinese/English UI switching, font scaling, and CSV/JSON export.


#### 正體中文

**Network Scanner (IPScanner)** 是一款使用 Python 標準函式庫（`asyncio` + `tkinter`）打造的輕量級網路掃描工具，免安裝第三方套件即可執行。

**主要功能**

* **高速非同步掃描**：透過 `asyncio` 併發掃描指定 IPv4 網段，支援自訂逾時、單機 Port 併發數與同時掃描主機數。
* **三級彈性掃描模式**：
* **第一級（常用）**：涵蓋網頁、遠端連線、郵件、網路基礎與資料庫等常見 TCP 埠。
* **第二級（通用）**：內建數百個常用通訊埠清單與正體中文／英文服務說明。
* **第三級（自定）**：支援自訂單一埠號、逗號分隔與區間（如 `22, 80, 8000-8080`），並提供一鍵全埠（`1-65535`）設定。


* **服務與資訊偵測**：自動解析主機名稱、對應服務名稱、抓取服務 Banner 及 TLS 憑證版本與 SAN 資訊。
* **友善介面操作**：支援樹狀結構展開／收合、**正體中文／英文即時切換**、以及**全域字體大小調整**。
* **結果匯出**：支援將掃描結果匯出為 **CSV** 或 **JSON** 檔案。



---

#### English

**Network Scanner (IPScanner)** is a lightweight, zero-dependency network scanning tool built with Python's standard library (`asyncio` + `tkinter`).

**Key Features**

* **Fast Asynchronous Scanning**: Scans IPv4 ranges concurrently using `asyncio` with configurable timeout, per-host port concurrency, and host concurrency.
* **3-Tier Flexible Scan Modes**:
* **Tier 1 (Common)**: Covers essential TCP ports for web, remote access, email, network infrastructure, and databases.
* **Tier 2 (General)**: Scans hundreds of well-known TCP ports with built-in bilingual service descriptions.
* **Tier 3 (Custom)**: Supports custom ports and ranges (e.g., `22, 80, 8000-8080`) plus a one-click All Ports (`1-65535`) preset.


* **Service & Banner Grabbing**: Resolves hostnames and service names, grabs service banners, and inspects TLS protocol versions and certificate SANs.
* **User-Friendly GUI**: Interactive tree view with Expand/Collapse All, **instant Traditional Chinese / English language switching**, and **adjustable UI font size**.
* **Export Support**: Export scan results directly to **CSV** or **JSON** formats.
