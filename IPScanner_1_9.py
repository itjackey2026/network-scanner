import asyncio
import csv
import ipaddress
import json
import re
import socket
import ssl
import threading
import tkinter as tk
from dataclasses import dataclass, asdict
from tkinter import filedialog, font as tkfont, messagebox, ttk
from typing import Callable


# 第一級：常用（依類別整理）
TIER1_CATEGORIES: dict[str, list[tuple[int, str, str, str]]] = {
    "網頁與代理": [
        (80, "TCP", "HTTP 網站服務", "HTTP Web Service"),
        (443, "TCP/QUIC", "HTTPS 加密網頁（亦常用於 QUIC）", "HTTPS Encrypted Web (also commonly used for QUIC)"),
        (8080, "TCP", "常見替代 HTTP 或代理伺服器埠（如 Tomcat 預設）", "Common alternative HTTP or proxy server port (e.g., Tomcat default)"),
    ],
    "遠端連線與檔案傳輸": [
        (20, "TCP", "FTP 檔案傳輸（資料連線）", "FTP File Transfer (Data Connection)"),
        (21, "TCP", "FTP 檔案傳輸（控制連線）", "FTP File Transfer (Control Connection)"),
        (22, "TCP", "SSH 安全遠端登入、SCP/SFTP", "SSH Secure Remote Login, SCP/SFTP"),
        (23, "TCP", "Telnet（未加密，實務上多已停用）", "Telnet (Unencrypted, mostly disabled in practice)"),
        (137, "TCP/UDP", "NetBIOS 名稱服務（Windows 檔案/印表機共用、Samba）", "NetBIOS Name Service (Windows File/Printer Sharing, Samba)"),
        (138, "TCP/UDP", "NetBIOS 資料報服務（Windows 檔案/印表機共用、Samba）", "NetBIOS Datagram Service (Windows File/Printer Sharing, Samba)"),
        (139, "TCP/UDP", "NetBIOS 工作階段服務（Windows 檔案/印表機共用、Samba）", "NetBIOS Session Service (Windows File/Printer Sharing, Samba)"),
        (445, "TCP", "SMB 檔案共用", "SMB File Sharing"),
        (3389, "TCP", "Windows 遠端桌面（RDP）", "Windows Remote Desktop (RDP)"),
    ],
    "電子郵件": [
        (25, "TCP", "SMTP 寄信（許多雲端主機或電信商預設限制，常改用加密埠如 465）", "SMTP Mail Sending (often restricted by cloud/ISPs; encrypted ports like 465 are commonly used)"),
        (110, "TCP", "POP3 收信（未加密）", "POP3 Mail Retrieval (Unencrypted)"),
        (143, "TCP", "IMAP 收信（未加密）", "IMAP Mail Retrieval (Unencrypted)"),
        (993, "TCP", "IMAPS（加密 IMAP）", "IMAPS (Encrypted IMAP)"),
    ],
    "網路基礎與目錄服務": [
        (53, "TCP/UDP", "DNS 網域名稱解析（查詢多走 UDP，區域傳輸等常用 TCP）", "DNS Domain Name Resolution (UDP for queries, TCP for zone transfers)"),
        (67, "UDP", "DHCP 自動分配 IP（伺服器）", "DHCP Dynamic IP Assignment (Server)"),
        (68, "UDP", "DHCP 自動分配 IP（用戶端）", "DHCP Dynamic IP Assignment (Client)"),
        (123, "UDP", "NTP 時間同步", "NTP Time Synchronization"),
        (161, "TCP/UDP", "SNMP 網路裝置監控", "SNMP Network Device Monitoring"),
        (389, "TCP/UDP", "LDAP 目錄服務", "LDAP Directory Service"),
    ],
    "資料庫與快取": [
        (1433, "TCP", "Microsoft SQL Server", "Microsoft SQL Server"),
        (1434, "UDP", "Microsoft SQL Server（瀏覽器/執行個體探索）", "Microsoft SQL Server (Browser / Instance Discovery)"),
        (1521, "TCP", "Oracle 資料庫", "Oracle Database"),
        (3306, "TCP", "MySQL 資料庫", "MySQL Database"),
        (5432, "TCP", "PostgreSQL 資料庫", "PostgreSQL Database"),
        (6379, "TCP", "Redis 快取資料庫", "Redis Cache Database"),
    ],
}

TIER1_TCP_PORTS: list[int] = sorted({
    port
    for items in TIER1_CATEGORIES.values()
    for port, proto, _, _ in items
    if "TCP" in proto
})

TIER1_DESCRIPTIONS_ZH: dict[int, str] = {
    port: desc_zh
    for items in TIER1_CATEGORIES.values()
    for port, _, desc_zh, _ in items
}

TIER1_DESCRIPTIONS_EN: dict[int, str] = {
    port: desc_en
    for items in TIER1_CATEGORIES.values()
    for port, _, _, desc_en in items
}

# 第二級：通用（完整埠號對照字典 - 中文）
TIER2_DESCRIPTIONS_ZH: dict[int, str] = {
    1: "TCPMUX（傳輸控制協定埠服務多工選擇器）",
    5: "RJE（遠端作業登入）",
    7: "ECHO（回應）協定",
    9: "DISCARD（捨棄）協定",
    11: "SYSTAT 協定",
    13: "DAYTIME 協定",
    15: "NETSTAT 協定",
    17: "QOTD（Quote of the Day，每日引言）協定",
    18: "訊息傳送協定",
    19: "CHARGEN（字元產生器）協定",
    20: "檔案傳輸協定 - 預設資料埠",
    21: "檔案傳輸協定 - 控制埠",
    22: "SSH（Secure Shell）- 安全遠端登入協定，用於安全登入、檔案傳輸（SCP、SFTP）及埠轉發",
    23: "Telnet 終端模擬協定 - 未加密純文字通訊",
    25: "SMTP（簡易郵件傳輸協定）- 用於郵件伺服器間的電子郵件傳遞",
    26: "RSFTP - 類似 FTP 的簡易協定",
    35: "QMS Magicolor 2 printer",
    37: "TIME 時間協定",
    39: "Resource Location Protocol（資源定位協定）",
    41: "圖形",
    42: "Host Name Server（主機名稱服務） / WINS（WINS 主機名稱服務）",
    43: "WHOIS 協定",
    49: "TACACS 登入主機協定",
    53: "DNS（網域名稱系統）",
    56: "遠端存取協定",
    57: "MTP（郵件傳輸協定）",
    67: "BOOTP（Bootstrap 協定）伺服器；同時用於動態主機組態協定（DHCP）",
    68: "BOOTP 用戶端；同時用於動態主機組態協定（DHCP）",
    69: "TFTP（簡易檔案傳輸協定）",
    70: "Gopher 資訊檢索協定",
    79: "Finger 協定",
    80: "HTTP（超文字傳輸協定）- 用於傳輸網頁",
    81: "HTTP 備用埠（超文字傳輸協定） / Torpark - Onion routing ORport",
    82: "Torpark - 控制埠",
    88: "Kerberos - 驗證代理",
    101: "主機名稱",
    102: "ISO-TSAP 協定",
    107: "遠端 Telnet 協定",
    109: "POP2（Post Office Protocol，郵局協定第 2 版）",
    110: "POP3（郵局協定第 3 版）- 用於接收電子郵件",
    111: "Sun RPC 協定",
    113: "ident - 舊式伺服器身分識別系統，仍被 IRC 伺服器用來驗證使用者",
    115: "SFTP（簡易檔案傳輸協定）",
    117: "UUCP-PATH",
    118: "SQL 服務",
    119: "NNTP（網路新聞傳輸協定）- 用於收取新聞群組訊息",
    123: "NTP（網路時間協定）- 用於時間同步",
    135: "EPMAP (End Point Mapper) / Microsoft RPC Locator Service",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram Service",
    139: "NetBIOS Session Service",
    143: "IMAP4（Internet Message Access Protocol 4） - used for retrieving E-mails",
    152: "BFTP, Background File Transfer Program",
    153: "SGMP, Simple Gateway Monitoring Protocol",
    156: "SQL 服務",
    158: "DMSP, Distributed Mail Service Protocol",
    161: "SNMP (Simple Network Management Protocol)",
    162: "SNMPTRAP",
    170: "Print-srv",
    179: "BGP (Border Gateway Protocol)",
    194: "IRC（網際網路中繼聊天）",
    201: "AppleTalk Routing Maintenance",
    209: "Quick Mail 傳輸協定",
    213: "IPX",
    218: "MPP（訊息發布協定）",
    220: "IMAP3（互動式郵件存取協定第 3 版）",
    259: "ESRO, Efficient Short Remote Operations",
    264: "BGMP，Border Gateway Multicast Protocol",
    308: "Novastor Online Backup",
    311: "Apple Server-Admin-Tool, Workgroup-Manager-Tool",
    318: "TSP（時間戳記協定，Time Stamp Protocol）",
    323: "IMMP, Internet Message Mapping Protocol",
    366: "SMTP, ODMR, On-Demand Mail Relay",
    369: "Rpc2portmap",
    371: "ClearCase albd",
    383: "HP OpenView HTTPs Operations Agent",
    384: "遠端網路伺服器系統",
    387: "AURP, AppleTalk Update-based Routing Protocol",
    389: "輕量型目錄存取協定（LDAP）",
    401: "UPS Uninterruptible Power Supply",
    411: "Direct Connect Hub port",
    412: "Direct Connect Client-To-Client port",
    427: "SLP (Service Location Protocol)",
    443: "HTTPS - HTTP over TLS/SSL（加密傳輸）",
    444: "SNPP，Simple Network Paging Protocol",
    445: "Microsoft-DS (Active Directory, Windows shares)",
    464: "Kerberos Change/Set password",
    465: "Cisco protocol / SMTP over SSL",
    475: "tcpnethaspsrv（Hasp services, TCP/IP version）",
    497: "dantz backup service",
    500: "ISAKMP，IKE-Internet Key Exchange",
    502: "Modbus，Protocol",
    512: "exec, Remote Process Execution",
    513: "登入（login）",
    514: "rsh protocol",
    515: "Line Printer Daemon (LPD)",
    520: "efs",
    524: "NCP（NetWare Core Protocol）",
    530: "遠端程序呼叫（RPC）",
    531: "AOL Instant Messenger, IRC",
    532: "netnews",
    540: "UUCP (Unix-to-Unix Copy Protocol)",
    542: "commerce (Commerce Applications)",
    543: "klogin, Kerberos login",
    544: "kshell, Kerberos Remote shell",
    546: "DHCPv6 用戶端",
    547: "DHCPv6 伺服器",
    548: "AFP (Apple Filing Protocol)",
    554: "RTSP (Real Time Streaming Protocol)",
    556: "Remotefs, rfs, rfs_server",
    563: "NNTP protocol over TLS/SSL (NNTPS)",
    587: "email message submission（SMTP，RFC 2476）",
    591: "FileMaker 6.0（及之後版本）網路共用",
    593: "HTTP RPC Ep Map（RPC over HTTP）",
    604: "TUNNEL",
    631: "網際網路列印協定（IPP）",
    636: "LDAP over SSL (LDAPS)",
    639: "MSDP, Multicast Source Discovery Protocol",
    646: "LDP, Label Distribution Protocol",
    647: "DHCP Failover Protocol",
    648: "RRP, Registry Registrar Protocol",
    652: "DTCP, Dynamic Tunnel Configuration Protocol",
    665: "sun-dr, Remote Dynamic Reconfiguration",
    674: "ACAP, Application Configuration Access Protocol",
    691: "MS Exchange Routing",
    692: "Hyperwave-ISP",
    695: "IEEE-MMS-SSL",
    699: "Access Network",
    700: "EPP, Extensible Provisioning Protocol",
    701: "LMP, Link Management Protocol",
    702: "IRIS over BEEP",
    706: "SILC, Secure Internet Live Conferencing",
    711: "TDP, Tag Distribution Protocol",
    712: "TBRPF",
    720: "SMQP, Simple Message Queue Protocol",
    749: "kerberos-adm, Kerberos administration",
    782: "Conserver serial-console management server",
    829: "CMP (Certificate Management Protocol)",
    860: "iSCSI",
    873: "rsync File synchronisation protocol",
    901: "Samba Web Administration Tool (SWAT)",
    902: "VMware 伺服器主控台",
    904: "VMware 伺服器備用埠",
    911: "Network Console on Acid（NCA）",
    981: "SofaWare Technologies Remote HTTPS management",
    989: "FTP Protocol (data) over TLS/SSL",
    990: "FTP Protocol (control) over TLS/SSL",
    991: "NAS (Netnews Admin System)",
    992: "Telnet protocol over TLS/SSL",
    993: "IMAP4 over SSL",
    995: "POP3 over SSL",
    1025: "NFS-or-IIS",
    1026: "Microsoft DCOM services",
    1029: "Microsoft DCOM services",
    1058: "nim AIX Network Installation Manager",
    1059: "nimreg",
    1080: "SOCKS proxy",
    1099: "RMI Registry",
    1109: "Kerberos POP",
    1140: "AutoNOC",
    1176: "Perceptive Automation Indigo home control server",
    1182: "AcceleNet",
    1198: "The cajo project",
    1214: "Kazaa",
    1223: "TGP: TrulyGlobal Protocol",
    1241: "Nessus Security Scanner",
    1248: "NSClient/NSClient++/NC_Net (Nagios)",
    1270: "Microsoft Operations Manager 2005 agent",
    1311: "Dell Open Manage Https Port",
    1313: "Xbiim (Canvii server) Port",
    1337: "WASTE Encrypted File Sharing Program",
    1352: "IBM Lotus Notes/Domino RPC",
    1387: "Computer Aided Design Software Inc LM",
    1414: "IBM MQSeries",
    1431: "RGTP",
    1433: "Microsoft SQL database system",
    1434: "Microsoft SQL Monitor",
    1494: "Citrix Presentation Server ICA Client",
    1512: "WINS",
    1521: "Oracle database default listener",
    1524: "ingreslock, ingres",
    1526: "Oracle database common alternative for listener",
    1533: "IBM Sametime IM",
    1547: "Laplink",
    1550: "Gadu-Gadu",
    1627: "iSketch",
    1677: "Novell GroupWise",
    1716: "America's Army MMORPG",
    1723: "Microsoft PPTP VPN",
    1755: "Microsoft Media Services (MMS)",
    1761: "cft-0 / Novell Zenworks Remote Control",
    1762: "cft-1",
    1763: "cft-2",
    1764: "cft-3",
    1765: "cft-4",
    1766: "cft-5",
    1767: "cft-6",
    1768: "cft-7",
    1863: "Windows Live Messenger, MSN",
    1935: "Real Time Messaging Protocol (RTMP)",
    1970: "Danware Data NetOp Remote Control",
    1971: "Danware Data NetOp School",
    1972: "InterSystems Caché",
    1984: "Big Brother - network monitoring tool",
    1994: "STUN-SDLC protocol",
    1998: "Cisco X.25 service (XOT)",
    2000: "Cisco SCCP (Skinny)",
    2002: "Cisco Secure Access Control Server (ACS)",
    2030: "Oracle Services for MTS",
    2031: "mobrien-chat",
    2053: "knetd, Kerberos de-multiplexor",
    2073: "DataReel Database",
    2074: "Vertel VMF SA",
    2082: "CPanel, default port",
    2083: "CPanel default SSL port / radsec",
    2086: "WebHost Manager default port / GNUnet",
    2087: "WebHost Manager default SSL port",
    2095: "CPanel default webmail port",
    2096: "CPanel default SSL webmail port",
    2161: "APC Agent",
    2181: "EForward-document transport system",
    2200: "Tuxanci game server",
    2219: "NetIQ NCAP Protocol",
    2220: "NetIQ End2End",
    2222: "DirectAdmin default port",
    2301: "HP System Management Redirect to port 2381",
    2369: "BMC Software CONTROL-M/Server - Config Agent",
    2370: "BMC Software CONTROL-M/Server",
    2381: "HP Insight Manager default port for webserver",
    2404: "IEC 60870-5-104",
    2447: "ovwdb - OpenView NNM daemon",
    2483: "Oracle database (unsecure)",
    2484: "Oracle database (SSL)",
    2546: "Vytal Vault - Data Protection Services",
    2593: "RunUO - Ultima Online server",
    2598: "Citrix ICA (Session Reliability)",
    2612: "QPasa from MQSoftware",
    2710: "XBT Bittorrent Tracker",
    2735: "NetIQ Monitor Console",
    2809: "corbaloc:iiop URL / IBM WebSphere Node Agent",
    2948: "WAP-push MMS",
    2949: "WAP-pushsecure MMS",
    2967: "Symantec AntiVirus Corporate Edition",
    3000: "Miralix License server",
    3001: "Miralix Phone Monitor",
    3002: "Miralix CSTA",
    3003: "Miralix GreenBox API",
    3004: "Miralix InfoLink",
    3006: "Miralix SMS Client Connector",
    3007: "Miralix OM Server",
    3025: "netpd.org",
    3050: "gds_db (Interbase/Firebird)",
    3074: "Xbox Live",
    3128: "HTTP web cache / Squid proxy",
    3260: "iSCSI target",
    3268: "msft-gc, Microsoft Global Catalog",
    3269: "msft-gc-ssl, Microsoft Global Catalog over SSL",
    3300: "TripleA game server",
    3305: "ODETTE-FTP",
    3306: "MySQL Database system",
    3333: "Network Caller ID server",
    3386: "GTP' 3GPP GSM/UMTS CDR logging",
    3389: "遠端桌面協定（RDP）",
    3396: "Novell NDPS Printer Agent",
    3689: "DAAP Apple iTunes",
    3690: "Subversion version control system",
    3702: "WS-Discovery",
    3724: "World of Warcraft Online",
    3784: "Ventrilo VoIP",
    3868: "Diameter base protocol",
    3872: "Oracle Management Remote Agent",
    3899: "Remote Administrator",
    3900: "Unidata UDT OS udt_os",
    3945: "Emcads server service port",
    4000: "Diablo II / NoMachine NX (nxd)",
    4007: "PrintBuzzer printer monitoring",
    4089: "OpenCORE Remote Control Service",
    4093: "PxPlus Client server interface",
    4100: "WatchGuard Authentication Applet",
    4111: "Xgrid / SharePoint Portal Server",
    4224: "Cisco CDP",
    4226: "Aleph One",
    4662: "OrbitNet / eMule",
    4664: "Google 桌面搜尋",
    4894: "LysKOM Protocol A",
    4899: "Radmin 遠端控制工具",
    5000: "UPnP / commplex-main",
    5001: "Iperf / Slingbox",
    5003: "FileMaker Pro",
    5031: "AVM CAPI-over-TCP",
    5050: "Yahoo! Messenger",
    5051: "ita-agent Symantec Intruder Alert",
    5060: "SIP (Session Initiation Protocol)",
    5061: "SIP over TLS",
    5104: "IBM NetCOOL / IMPACT HTTP Service",
    5106: "A-Talk Common connection",
    5107: "A-Talk 遠端伺服器連線",
    5110: "ProRat Server",
    5121: "Neverwinter Nights",
    5176: "ConsoleWorks default UI",
    5190: "ICQ and AOL Instant Messenger",
    5222: "XMPP/Jabber client",
    5223: "XMPP/Jabber SSL client",
    5269: "XMPP/Jabber server",
    5351: "NAT Port Mapping Protocol",
    5402: "StarBurst AutoCast MFTP",
    5405: "NetSupport",
    5421: "Net Support 2",
    5432: "PostgreSQL database system",
    5495: "Applix TM1 Admin server",
    5498: "Hotline tracker server",
    5500: "VNC remote desktop viewer",
    5501: "Hotline file transfer",
    5517: "Setiqueue Proxy server",
    5555: "Freeciv / HP Data Protector / SAP",
    5556: "Freeciv multiplay port",
    5631: "賽門鐵克 pcAnywhere",
    5666: "NRPE (Nagios)",
    5667: "NSCA (Nagios)",
    5800: "VNC over HTTP",
    5814: "HP Support Automation",
    5900: "VNC remote desktop protocol",
    6000: "X11",
    6005: "BMC Software CONTROL-M/Server",
    6050: "Brightstor Arcserve Backup",
    6051: "Brightstor Arcserve Backup",
    6100: "Vizrt System",
    6110: "softcm HP SoftBench CM",
    6111: "spc HP SoftBench Sub-Process Control",
    6112: "dtspcd / Blizzard Battle.net",
    6129: "Dameware Remote Control",
    6346: "gnutella-svc",
    6347: "gnutella-rtr",
    6444: "Sun Grid Engine Qmaster",
    6445: "Sun Grid Engine Execution",
    6502: "Danware Data NetOp Remote Control",
    6522: "Gobby",
    6566: "SANE network scanner daemon",
    6600: "Music Playing Daemon (MPD)",
    6619: "ODETTE-FTP over TLS/SSL",
    6665: "Internet Relay Chat",
    6666: "Internet Relay Chat",
    6667: "Internet Relay Chat",
    6668: "Internet Relay Chat",
    6669: "Internet Relay Chat",
    6679: "IRC SSL",
    6697: "IRC SSL",
    6699: "WinMX",
    **{p: "BitTorrent 通常使用的埠" for p in range(6881, 7000) if p != 6969},
    6969: "BitTorrent tracker / acmsoda",
    7000: "Azureus HTTPS Bittorrent Tracker",
    7001: "BEA WebLogic Server HTTP",
    7002: "BEA WebLogic Server HTTPS",
    7005: "BMC CONTROL-M Agent-to-Server",
    7006: "BMC CONTROL-M Server-to-Agent",
    7010: "Cisco AON AMC",
    7025: "Zimbra lmtp",
    7047: "Zimbra conversion server",
    7171: "Tibia",
    7306: "Zimbra mysql [mailbox]",
    7307: "Zimbra mysql [logger]",
    7670: "BrettspielWelt BSW",
    7777: "Windows backdoor tini.exe",
    8000: "iRDMI / SHOUTcast",
    8002: "Cisco Unified Call Manager",
    8008: "HTTP 替代埠 / IBM HTTP Server",
    8009: "Apache JServ Protocol (ajp13)",
    8010: "XMPP/Jabber file transfer",
    8074: "Gadu-Gadu",
    8080: "HTTP 替代埠 / Apache Tomcat",
    8086: "HELM / Kaspersky AV Control Center",
    8087: "Hosting Accelerator / Plesk",
    8090: "HTTP Alternate (http_alt_alt)",
    8118: "Privoxy web proxy",
    8200: "GoToMyPC",
    8220: "Bloomberg",
    8222: "VMware Server Management (HTTP)",
    8291: "MikroTik Winbox",
    8294: "Bloomberg",
    8333: "VMware Server Management (HTTPS)",
    8400: "Commvault Unified Data Management",
    8443: "Plesk Control Panel (HTTPS)",
    8500: "Adobe ColdFusion Webserver",
    8880: "WebSphere SOAP Connector",
    8881: "Atlasz Secure Application Server",
    8882: "Atlasz Secure Application Server",
    8888: "NewsEDGE / GNUmp3d / HTTP alt",
    9000: "Buffalo LinkSystem / DBGp",
    9001: "Tor / cisco-xremote / DBGp Proxy",
    9009: "Pichat Server",
    9043: "WebSphere Admin Console (HTTPS)",
    9060: "WebSphere Admin Console",
    9100: "Jetdirect HP Print Services",
    9101: "Bacula Director",
    9102: "Bacula File Daemon",
    9103: "Bacula Storage Daemon",
    9119: "MXit Instant Messenger",
    9535: "man / mngsuite Remote Control",
    9800: "WebDAV Source Port / WebCT",
    9999: "Hydranode / Urchin Web Analytics",
    10000: "Webmin / BackupExec",
    10008: "Octopus Multiplexer",
    10017: "AIX/NeXT/HPUX rexd daemon",
    10024: "Zimbra smtp [mta]",
    10025: "Zimbra smtp [mta]",
    10050: "Zabbix-Agent",
    10051: "Zabbix-Server",
    10113: "NetIQ Endpoint",
    10114: "NetIQ Qcheck",
    10115: "NetIQ Endpoint",
    10116: "NetIQ VoIP Assessor",
    10480: "SWAT 4 Dedicated Server",
    11211: "memcached",
    11235: "Savage Server Hosting",
    11294: "Blood Quest Online Server",
    11371: "OpenPGP HTTP Keyserver",
    11576: "IPStor Server management",
    12345: "NetBus / Little Fighter 2",
    12975: "LogMeIn Hamachi",
    13720: "Symantec NetBackup - bprd",
    13721: "Symantec NetBackup - bpdbm",
    13724: "Symantec Network Utility - vnet",
    13782: "Symantec NetBackup - bpcd",
    13783: "Symantec VOPIED protocol",
    15000: "psyBNC / Wesnoth",
    16000: "shroudBNC",
    16080: "Mac OS X Server HTTP cache",
    19226: "Panda AdminSecure",
    19638: "Ensim Control Panel",
    19813: "4D database",
    20000: "Usermin",
    20720: "Symantec i3 Web GUI",
    22347: "WibuKey Network Server",
    22350: "CodeMeter Server",
    24554: "binkp - Fidonet",
    24800: "Synergy",
    24842: "StepMania",
    25999: "Xfire",
    26000: "Quake / EVE Online",
    27374: "Sub7",
    28910: "任天堂 Wi-Fi 連線",
    28960: "Call of Duty 2",
    30000: "Pokemon Netbattle",
    30564: "Multiplicity",
    31337: "Back Orifice",
    31415: "ThoughtSignal",
    31456: "TetriNET",
    31457: "TetriNET",
    31458: "TetriNET",
    32245: "MMTSG",
    33434: "traceroute",
    36963: "Counter Strike 2D",
    37777: "Digital Video Recorder hardware",
    40000: "SafetyNET p",
    40523: "data packets",
    43594: "RuneScape",
    43595: "RuneScape",
    47808: "BACnet Building Automation",
}

# Tier 2: General (English overrides for Chinese entries; remaining entries are already English)
_TIER2_EN_OVERRIDES: dict[int, str] = {
    1: "TCPMUX (TCP Port Service Multiplexer)",
    5: "RJE (Remote Job Entry)",
    7: "ECHO Protocol",
    9: "DISCARD Protocol",
    11: "SYSTAT Protocol",
    13: "DAYTIME Protocol",
    15: "NETSTAT Protocol",
    17: "QOTD (Quote of the Day) Protocol",
    18: "Message Send Protocol",
    19: "CHARGEN (Character Generator) Protocol",
    20: "FTP (File Transfer Protocol) - Default Data Port",
    21: "FTP (File Transfer Protocol) - Control Port",
    22: "SSH (Secure Shell) - Secure remote login, file transfer (SCP, SFTP), and port forwarding",
    23: "Telnet - Unencrypted text communications",
    25: "SMTP (Simple Mail Transfer Protocol) - Email routing between mail servers",
    26: "RSFTP - A simple FTP-like protocol",
    37: "TIME Protocol",
    39: "Resource Location Protocol (RLP)",
    41: "Graphics",
    42: "Host Name Server / WINS (Windows Internet Name Service)",
    43: "WHOIS Protocol",
    49: "TACACS Login Host Protocol",
    53: "DNS (Domain Name System)",
    56: "Route Access Protocol (RAP)",
    57: "MTP (Mail Transfer Protocol)",
    67: "BOOTP (Bootstrap Protocol) Server; also used by DHCP",
    68: "BOOTP Client; also used by DHCP",
    69: "TFTP (Trivial File Transfer Protocol)",
    70: "Gopher Protocol",
    79: "Finger Protocol",
    80: "HTTP (Hypertext Transfer Protocol) - Web traffic",
    81: "HTTP Alternate / Torpark - Onion routing ORport",
    82: "Torpark - Control port",
    88: "Kerberos - Authentication system",
    101: "NIC Host Name",
    102: "ISO-TSAP Protocol",
    107: "Remote Telnet Service",
    109: "POP2 (Post Office Protocol v2)",
    110: "POP3 (Post Office Protocol v3) - Retrieving e-mails",
    111: "Sun RPC",
    113: "ident - Authentication Service (used by IRC servers)",
    115: "SFTP (Simple File Transfer Protocol)",
    118: "SQL Services",
    119: "NNTP (Network News Transfer Protocol)",
    123: "NTP (Network Time Protocol) - Time synchronization",
    143: "IMAP4 (Internet Message Access Protocol 4) - Retrieving e-mails",
    156: "SQL Services",
    194: "IRC (Internet Relay Chat)",
    209: "Quick Mail Transfer Protocol (QMTP)",
    218: "MPP (Message Posting Protocol)",
    220: "IMAP v3 (Interactive Mail Access Protocol)",
    264: "BGMP (Border Gateway Multicast Protocol)",
    318: "TSP (Time Stamp Protocol)",
    384: "A Remote Network Server System",
    389: "LDAP (Lightweight Directory Access Protocol)",
    443: "HTTPS - HTTP over TLS/SSL (Encrypted)",
    444: "SNPP (Simple Network Paging Protocol)",
    475: "tcpnethaspsrv (Hasp services, TCP/IP version)",
    500: "ISAKMP / IKE (Internet Key Exchange)",
    502: "Modbus Protocol",
    513: "Login",
    524: "NCP (NetWare Core Protocol)",
    530: "RPC (Remote Procedure Call)",
    546: "DHCPv6 Client",
    547: "DHCPv6 Server",
    587: "Email Message Submission (SMTP, RFC 2476)",
    591: "FileMaker 6.0 (and later) Web Sharing",
    593: "HTTP RPC Ep Map (RPC over HTTP)",
    631: "IPP (Internet Printing Protocol)",
    902: "VMware Server Console",
    904: "VMware Server Alternate",
    911: "Network Console on Acid (NCA)",
    3389: "Remote Desktop Protocol (RDP)",
    4664: "Google Desktop Search",
    4899: "Radmin Remote Control Tool",
    5107: "A-Talk Remote Server Connection",
    5631: "Symantec pcAnywhere",
    **{p: "BitTorrent common port" for p in range(6881, 7000) if p != 6969},
    8008: "HTTP Alternate / IBM HTTP Server",
    8080: "HTTP Alternate / Apache Tomcat",
    28910: "Nintendo Wi-Fi Connection",
}

TIER2_DESCRIPTIONS_EN: dict[int, str] = {
    **TIER2_DESCRIPTIONS_ZH,
    **_TIER2_EN_OVERRIDES,
}

TIER2_TCP_PORTS: list[int] = sorted(TIER2_DESCRIPTIONS_ZH.keys())

CUSTOM_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp-server",
    68: "dhcp-client",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1434: "ms-sql-m",
    1521: "oracle",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "upnp/synology",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9100: "jetdirect",
}

TLS_PORTS = {443, 465, 636, 993, 995, 8443}

# 多語系 UI 文字字典
UI_TEXT: dict[str, dict[str, str]] = {
    "zh": {
        "ctrl_frame": "彈性掃描設定",
        "start_ip": "起始 IP:",
        "end_ip": "結束 IP:",
        "timeout": "逾時 (秒):",
        "port_conc": "單機併發:",
        "host_conc": "同時主機:",
        "scan_tier": "掃描層級：",
        "tier1_radio": "第一級：常用 ({n} TCP Ports)",
        "tier2_radio": "第二級：通用 ({n} TCP Ports)",
        "tier3_radio": "第三級：自定掃描",
        "grab_banner": "抓取服務名稱與 Banner",
        "custom_port_label": "自定 Port / 範圍:",
        "all_ports_btn": "全 Port (1-65535)",
        "custom_port_hint": "（支援逗號與區間，例：22, 80, 443, 8000-8080）",
        "tier1_info": (
            "第一級（常用）：涵蓋網頁與代理、遠端連線與檔案傳輸、電子郵件、網路基礎與目錄服務、資料庫與快取。"
            "（註：本程式為 TCP 掃描，67/68/123/1434 等純 UDP 埠已列入字典對照）"
        ),
        "tier2_info": "第二級（通用）：掃描通用清單共 {n} 個 TCP 埠，並自動帶出對應中文/英文服務描述。",
        "tier3_info": "第三級（自定）：自行輸入 Port 或範圍（例如 1-1024 或點擊全 Port 1-65535）。",
        "start_scan": "開始掃描",
        "stop_scan": "停止",
        "expand_all": "展開全部",
        "collapse_all": "收合全部",
        "export_csv": "匯出 CSV",
        "export_json": "匯出 JSON",
        "lang_switch": "English",
        "font_label": "字體：",
        "font_inc": "大",
        "font_dec": "小",
        "col_node": "節點",
        "col_ip_port": "IP / Port",
        "col_host_svc": "主機名稱 / 服務",
        "col_desc": "說明",
        "col_banner": "Banner / TLS 資訊",
        "status_ready": "就緒",
        "status_scanning": "掃描中...（每台主機掃描 {n} 個 TCP Ports）",
        "status_stopping": "正在停止掃描...",
        "status_progress": "進度：{done}/{total}（剛完成 {last_ip}），已發現 {found} 台主機",
        "status_stopped": "已停止掃描，目前共發現 {found} 台主機",
        "status_done": "掃描完成，共發現 {found} 台主機",
        "err_param_title": "參數錯誤",
        "err_scan_title": "掃描錯誤",
        "info_title": "提示",
        "no_export_data": "目前沒有可匯出的掃描結果",
        "export_ok_title": "匯出成功",
        "export_ok_msg": "已儲存至：\n{path}",
        "err_ip_range": "結束 IP 不可小於起始 IP",
        "err_port_empty": "請輸入至少一個自定 Port 或範圍（例如：80, 443, 1-1024）",
        "err_port_range": "Port 範圍超出有效值 (1-65535)：{part}",
        "err_port_val": "Port 超出有效值 (1-65535)：{part}",
    },
    "en": {
        "ctrl_frame": "Flexible Scan Settings",
        "start_ip": "Start IP:",
        "end_ip": "End IP:",
        "timeout": "Timeout (s):",
        "port_conc": "Port Concurrency:",
        "host_conc": "Host Concurrency:",
        "scan_tier": "Scan Tier:",
        "tier1_radio": "Tier 1: Common ({n} TCP Ports)",
        "tier2_radio": "Tier 2: General ({n} TCP Ports)",
        "tier3_radio": "Tier 3: Custom Scan",
        "grab_banner": "Grab Service Name & Banner",
        "custom_port_label": "Custom Port / Range:",
        "all_ports_btn": "All Ports (1-65535)",
        "custom_port_hint": "(Supports commas and ranges, e.g., 22, 80, 443, 8000-8080)",
        "tier1_info": (
            "Tier 1 (Common): Covers Web & Proxy, Remote Access & File Transfer, Email, Network Infra & Directory, Database & Cache. "
            "(Note: TCP scan only; UDP-only ports like 67/68/123/1434 are included for reference.)"
        ),
        "tier2_info": "Tier 2 (General): Scans {n} common TCP ports and automatically shows service descriptions.",
        "tier3_info": "Tier 3 (Custom): Enter custom ports or ranges (e.g., 1-1024 or click All Ports 1-65535).",
        "start_scan": "Start Scan",
        "stop_scan": "Stop",
        "expand_all": "Expand All",
        "collapse_all": "Collapse All",
        "export_csv": "Export CSV",
        "export_json": "Export JSON",
        "lang_switch": "中文",
        "font_label": "Font:",
        "font_inc": "Large",
        "font_dec": "Small",
        "col_node": "Node",
        "col_ip_port": "IP / Port",
        "col_host_svc": "Hostname / Service",
        "col_desc": "Description",
        "col_banner": "Banner / TLS Info",
        "status_ready": "Ready",
        "status_scanning": "Scanning... ({n} TCP Ports per host)",
        "status_stopping": "Stopping scan...",
        "status_progress": "Progress: {done}/{total} (Finished {last_ip}), Found {found} hosts",
        "status_stopped": "Scan stopped. Found {found} hosts so far",
        "status_done": "Scan completed. Found {found} hosts",
        "err_param_title": "Parameter Error",
        "err_scan_title": "Scan Error",
        "info_title": "Notice",
        "no_export_data": "No scan results available to export",
        "export_ok_title": "Export Successful",
        "export_ok_msg": "Saved to:\n{path}",
        "err_ip_range": "End IP cannot be less than Start IP",
        "err_port_empty": "Please enter at least one custom port or range (e.g., 80, 443, 1-1024)",
        "err_port_range": "Port range out of valid bounds (1-65535): {part}",
        "err_port_val": "Port out of valid bounds (1-65535): {part}",
    },
}


@dataclass
class PortInfo:
    port: int
    service: str
    description: str
    banner: str


@dataclass
class HostScanResult:
    ip: str
    hostname: str
    ports: list[PortInfo]


def expand_ip_range(start_ip: str, end_ip: str, lang: str = "zh") -> list[str]:
    start = int(ipaddress.IPv4Address(start_ip.strip()))
    end = int(ipaddress.IPv4Address(end_ip.strip()))
    if end < start:
        raise ValueError(UI_TEXT[lang]["err_ip_range"])
    return [str(ipaddress.IPv4Address(i)) for i in range(start, end + 1)]


def parse_custom_ports(text: str, lang: str = "zh") -> list[int]:
    ports: set[int] = set()
    parts = [p.strip() for p in re.split(r"[,;\s]+", text.strip()) if p.strip()]
    if not parts:
        raise ValueError(UI_TEXT[lang]["err_port_empty"])
    for part in parts:
        if "-" in part:
            bounds = part.split("-", 1)
            start = int(bounds[0].strip())
            end = int(bounds[1].strip())
            if not (1 <= start <= end <= 65535):
                raise ValueError(UI_TEXT[lang]["err_port_range"].format(part=part))
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(UI_TEXT[lang]["err_port_val"].format(part=part))
            ports.add(p)
    return sorted(ports)


def resolve_service(port: int, proto: str = "tcp") -> str:
    if port in CUSTOM_SERVICES:
        return CUSTOM_SERVICES[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unknown"


def resolve_description(port: int, lang: str = "zh") -> str:
    if lang == "en":
        if port in TIER1_DESCRIPTIONS_EN:
            return TIER1_DESCRIPTIONS_EN[port]
        if port in TIER2_DESCRIPTIONS_EN:
            return TIER2_DESCRIPTIONS_EN[port]
        return ""
    if port in TIER1_DESCRIPTIONS_ZH:
        return TIER1_DESCRIPTIONS_ZH[port]
    if port in TIER2_DESCRIPTIONS_ZH:
        return TIER2_DESCRIPTIONS_ZH[port]
    return ""


def sanitize_banner(raw: bytes, limit: int = 160) -> str:
    text = raw.decode("utf-8", errors="replace")
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = "".join(ch for ch in text if ch.isprintable())
    return text.strip()[:limit]


async def probe_port(
    ip: str,
    port: int,
    semaphore: asyncio.Semaphore,
    timeout: float,
    cancel_event: threading.Event,
) -> int | None:
    if cancel_event.is_set():
        return None
    async with semaphore:
        if cancel_event.is_set():
            return None
        try:
            conn = asyncio.open_connection(ip, port)
            _, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return port
        except Exception:
            return None


async def grab_tls_summary(ip: str, port: int, timeout: float = 1.2) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def _connect_tls() -> str:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                proto = tls_sock.version() or "TLS"
                if sans:
                    return f"{proto} SAN={','.join(sans[:3])}"
                return f"{proto} (no-SAN)"

    try:
        return await asyncio.to_thread(_connect_tls)
    except Exception as exc:
        return f"tls-err: {type(exc).__name__}"


async def grab_banner(
    ip: str,
    port: int,
    lang: str = "zh",
    connect_timeout: float = 0.5,
    banner_timeout: float = 1.0,
) -> PortInfo:
    service = resolve_service(port)
    desc = resolve_description(port, lang)

    if port in TLS_PORTS:
        banner = await grab_tls_summary(ip, port, timeout=banner_timeout)
        return PortInfo(port=port, service=service, description=desc, banner=banner)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=connect_timeout,
        )
    except Exception:
        return PortInfo(port=port, service=service, description=desc, banner="")

    banner = ""
    try:
        try:
            data = await asyncio.wait_for(reader.read(256), timeout=0.5)
            banner = sanitize_banner(data)
        except asyncio.TimeoutError:
            banner = ""

        if not banner:
            if port in {80, 8000, 8080, 8888}:
                payload = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode()
            elif port == 6379:
                payload = b"PING\r\n"
            else:
                payload = b"\r\n"

            writer.write(payload)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=banner_timeout)
            banner = sanitize_banner(data)

        if "HTTP/" in banner:
            match = re.search(r"Server:\s*([^ ]+)", banner, re.IGNORECASE)
            if match:
                service = "http"
                banner = f"HTTP Server: {match.group(1)}"
    except Exception:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    return PortInfo(port=port, service=service, description=desc, banner=banner)


async def enrich_open_ports(ip: str, open_ports: list[int], lang: str = "zh") -> list[PortInfo]:
    sem = asyncio.Semaphore(80)

    async def _worker(p: int) -> PortInfo:
        async with sem:
            return await grab_banner(ip, p, lang=lang)

    results = await asyncio.gather(*(_worker(p) for p in open_ports))
    results.sort(key=lambda x: x.port)
    return results


async def scan_host(
    ip: str,
    target_ports: list[int],
    port_concurrency: int,
    timeout: float,
    grab_banners: bool,
    cancel_event: threading.Event,
    lang: str = "zh",
) -> HostScanResult | None:
    if cancel_event.is_set():
        return None

    sem = asyncio.Semaphore(port_concurrency)
    tasks = [
        probe_port(ip, port, sem, timeout, cancel_event)
        for port in target_ports
    ]
    results = await asyncio.gather(*tasks)
    open_ports = sorted(p for p in results if p is not None)

    if not open_ports or cancel_event.is_set():
        return None

    try:
        hostname = await asyncio.to_thread(lambda: socket.gethostbyaddr(ip)[0])
    except Exception:
        hostname = ""

    if grab_banners:
        port_infos = await enrich_open_ports(ip, open_ports, lang=lang)
    else:
        port_infos = [
            PortInfo(
                port=p,
                service=resolve_service(p),
                description=resolve_description(p, lang),
                banner="",
            )
            for p in open_ports
        ]

    return HostScanResult(ip=ip, hostname=hostname, ports=port_infos)


async def scan_range(
    start_ip: str,
    end_ip: str,
    target_ports: list[int],
    host_concurrency: int,
    port_concurrency: int,
    timeout: float,
    grab_banners: bool,
    cancel_event: threading.Event,
    on_progress: Callable[[int, int, str], None],
    on_host_found: Callable[[HostScanResult], None],
    lang: str = "zh",
) -> list[HostScanResult]:
    ips = expand_ip_range(start_ip, end_ip, lang=lang)
    total = len(ips)
    completed = 0
    found: list[HostScanResult] = []
    host_sem = asyncio.Semaphore(host_concurrency)
    lock = asyncio.Lock()

    async def runner(ip: str):
        nonlocal completed
        async with host_sem:
            if cancel_event.is_set():
                return
            res = await scan_host(
                ip=ip,
                target_ports=target_ports,
                port_concurrency=port_concurrency,
                timeout=timeout,
                grab_banners=grab_banners,
                cancel_event=cancel_event,
                lang=lang,
            )
            async with lock:
                completed += 1
                if res:
                    found.append(res)
                    on_host_found(res)
                on_progress(completed, total, ip)

    await asyncio.gather(*(runner(ip) for ip in ips))
    found.sort(key=lambda r: tuple(int(x) for x in r.ip.split(".")))
    return found


class NetworkScannerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Network Scanner (By IT-Jackey)")
        self.root.geometry("1120x660")
        self.root.minsize(860, 520)

        self.lang = "zh"
        self.results: list[HostScanResult] = []
        self.cancel_event = threading.Event()
        self.is_scanning = False

        self.style = ttk.Style(self.root)
        default_font = tkfont.nametofont("TkDefaultFont")
        self.font_size = max(9, abs(int(default_font.cget("size"))))
        self.min_font_size = 8
        self.max_font_size = 20

        self._build_ui()
        self._apply_font_size()
        self._apply_language()
        self._on_tier_change()

    def _t(self, key: str, **kwargs) -> str:
        text = UI_TEXT[self.lang][key]
        return text.format(**kwargs) if kwargs else text

    def _build_ui(self):
        # 頂部 IP 與分級設定
        self.ctrl_frame = ttk.LabelFrame(self.root, text="", padding=10)
        self.ctrl_frame.pack(fill=tk.X, padx=10, pady=(10, 5))

        self.lbl_start_ip = ttk.Label(self.ctrl_frame, text="")
        self.lbl_start_ip.grid(row=0, column=0, sticky=tk.W, padx=(0, 4))
        self.start_ip_var = tk.StringVar(value="192.168.1.1")
        ttk.Entry(self.ctrl_frame, textvariable=self.start_ip_var, width=16).grid(row=0, column=1, padx=(0, 12))

        self.lbl_end_ip = ttk.Label(self.ctrl_frame, text="")
        self.lbl_end_ip.grid(row=0, column=2, sticky=tk.W, padx=(0, 4))
        self.end_ip_var = tk.StringVar(value="192.168.1.255")
        ttk.Entry(self.ctrl_frame, textvariable=self.end_ip_var, width=16).grid(row=0, column=3, padx=(0, 12))

        self.lbl_timeout = ttk.Label(self.ctrl_frame, text="")
        self.lbl_timeout.grid(row=0, column=4, sticky=tk.W, padx=(0, 4))
        self.timeout_var = tk.StringVar(value="0.35")
        ttk.Entry(self.ctrl_frame, textvariable=self.timeout_var, width=7).grid(row=0, column=5, padx=(0, 12))

        self.lbl_port_conc = ttk.Label(self.ctrl_frame, text="")
        self.lbl_port_conc.grid(row=0, column=6, sticky=tk.W, padx=(0, 4))
        self.port_conc_var = tk.StringVar(value="300")
        ttk.Entry(self.ctrl_frame, textvariable=self.port_conc_var, width=7).grid(row=0, column=7, padx=(0, 12))

        self.lbl_host_conc = ttk.Label(self.ctrl_frame, text="")
        self.lbl_host_conc.grid(row=0, column=8, sticky=tk.W, padx=(0, 4))
        self.host_conc_var = tk.StringVar(value="6")
        ttk.Entry(self.ctrl_frame, textvariable=self.host_conc_var, width=6).grid(row=0, column=9)

        # 三級模式選擇
        tier_frame = ttk.Frame(self.ctrl_frame)
        tier_frame.grid(row=1, column=0, columnspan=10, sticky=tk.W, pady=(10, 4))

        self.tier_var = tk.StringVar(value="tier1")
        self.lbl_scan_tier = ttk.Label(tier_frame, text="")
        self.lbl_scan_tier.pack(side=tk.LEFT, padx=(0, 6))

        self.rb_tier1 = ttk.Radiobutton(
            tier_frame,
            text="",
            variable=self.tier_var,
            value="tier1",
            command=self._on_tier_change,
        )
        self.rb_tier1.pack(side=tk.LEFT, padx=(0, 12))

        self.rb_tier2 = ttk.Radiobutton(
            tier_frame,
            text="",
            variable=self.tier_var,
            value="tier2",
            command=self._on_tier_change,
        )
        self.rb_tier2.pack(side=tk.LEFT, padx=(0, 12))

        self.rb_tier3 = ttk.Radiobutton(
            tier_frame,
            text="",
            variable=self.tier_var,
            value="tier3",
            command=self._on_tier_change,
        )
        self.rb_tier3.pack(side=tk.LEFT, padx=(0, 16))

        self.banner_var = tk.BooleanVar(value=True)
        self.chk_banner = ttk.Checkbutton(tier_frame, text="", variable=self.banner_var)
        self.chk_banner.pack(side=tk.LEFT)

        # 第三級自定輸入列
        self.custom_frame = ttk.Frame(self.ctrl_frame)
        self.custom_frame.grid(row=2, column=0, columnspan=10, sticky=tk.EW, pady=(4, 0))
        self.lbl_custom_port = ttk.Label(self.custom_frame, text="")
        self.lbl_custom_port.pack(side=tk.LEFT, padx=(0, 6))

        self.custom_ports_var = tk.StringVar(value="1-1024")
        self.custom_entry = ttk.Entry(self.custom_frame, textvariable=self.custom_ports_var, width=42)
        self.custom_entry.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_all_ports = ttk.Button(
            self.custom_frame,
            text="",
            command=lambda: self.custom_ports_var.set("1-65535"),
        )
        self.btn_all_ports.pack(side=tk.LEFT, padx=(0, 8))

        self.lbl_custom_hint = ttk.Label(self.custom_frame, text="", foreground="#555555")
        self.lbl_custom_hint.pack(side=tk.LEFT)

        # 層級說明列
        self.tier_info_var = tk.StringVar(value="")
        ttk.Label(self.ctrl_frame, textvariable=self.tier_info_var, foreground="#2b579a").grid(
            row=3, column=0, columnspan=10, sticky=tk.W, pady=(6, 0)
        )

        # 按鈕列
        btn_frame = ttk.Frame(self.root, padding=(10, 4))
        btn_frame.pack(fill=tk.X)

        self.start_btn = ttk.Button(btn_frame, text="", command=self.start_scan)
        self.start_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.stop_btn = ttk.Button(btn_frame, text="", command=self.stop_scan, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.expand_btn = ttk.Button(btn_frame, text="", command=lambda: self._toggle_expand(True))
        self.expand_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.collapse_btn = ttk.Button(btn_frame, text="", command=lambda: self._toggle_expand(False))
        self.collapse_btn.pack(side=tk.LEFT, padx=(0, 6))

        # 右側按鈕（pack side=RIGHT 由最右往左排列：字體大小 -> 語言切換 -> 匯出 JSON -> 匯出 CSV）
        font_frame = ttk.Frame(btn_frame)
        font_frame.pack(side=tk.RIGHT, padx=(10, 0))

        self.lbl_font = ttk.Label(font_frame, text="")
        self.lbl_font.pack(side=tk.LEFT, padx=(0, 4))

        self.font_inc_btn = ttk.Button(
            font_frame, text="", width=5, command=lambda: self.change_font_size(1)
        )
        self.font_inc_btn.pack(side=tk.LEFT, padx=(0, 4))

        self.font_dec_btn = ttk.Button(
            font_frame, text="", width=5, command=lambda: self.change_font_size(-1)
        )
        self.font_dec_btn.pack(side=tk.LEFT)

        self.lang_btn = ttk.Button(btn_frame, text="", command=self.toggle_language)
        self.lang_btn.pack(side=tk.RIGHT, padx=(6, 0))

        self.export_json_btn = ttk.Button(btn_frame, text="", command=self.export_json)
        self.export_json_btn.pack(side=tk.RIGHT, padx=(6, 0))

        self.export_csv_btn = ttk.Button(btn_frame, text="", command=self.export_csv)
        self.export_csv_btn.pack(side=tk.RIGHT)

        # 樹狀結果表
        tree_frame = ttk.Frame(self.root, padding=(10, 4))
        tree_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("ip_port", "hostname_service", "description", "banner")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="tree headings")

        self.tree.column("#0", width=90, stretch=False)
        self.tree.column("ip_port", width=150, stretch=False)
        self.tree.column("hostname_service", width=180, stretch=False)
        self.tree.column("description", width=330, stretch=True)
        self.tree.column("banner", width=320, stretch=True)

        y_scroll = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)

        # 底部狀態列
        status_frame = ttk.Frame(self.root, padding=(10, 6))
        status_frame.pack(fill=tk.X)

        self.progress = ttk.Progressbar(status_frame, mode="determinate")
        self.progress.pack(fill=tk.X, pady=(0, 4))

        self.status_var = tk.StringVar(value="")
        ttk.Label(status_frame, textvariable=self.status_var).pack(anchor=tk.W)

    def change_font_size(self, delta: int):
        new_size = max(self.min_font_size, min(self.max_font_size, self.font_size + delta))
        if new_size != self.font_size:
            self.font_size = new_size
            self._apply_font_size()

    def _apply_font_size(self):
        for name in ("TkDefaultFont", "TkTextFont", "TkHeadingFont", "TkMenuFont", "TkCaptionFont"):
            try:
                tkfont.nametofont(name).configure(size=self.font_size)
            except tk.TclError:
                pass
        base_font = tkfont.nametofont("TkDefaultFont")
        family = base_font.cget("family")
        row_height = max(22, int(self.font_size * 2.3))
        self.style.configure("Treeview", font=(family, self.font_size), rowheight=row_height)
        self.style.configure("Treeview.Heading", font=(family, self.font_size, "bold"))
        self.style.configure("TLabelframe.Label", font=(family, self.font_size))

    def toggle_language(self):
        self.lang = "en" if self.lang == "zh" else "zh"
        self._apply_language()
        self._refresh_tree_descriptions()

    def _apply_language(self):
        self.ctrl_frame.configure(text=self._t("ctrl_frame"))
        self.lbl_start_ip.configure(text=self._t("start_ip"))
        self.lbl_end_ip.configure(text=self._t("end_ip"))
        self.lbl_timeout.configure(text=self._t("timeout"))
        self.lbl_port_conc.configure(text=self._t("port_conc"))
        self.lbl_host_conc.configure(text=self._t("host_conc"))

        self.lbl_scan_tier.configure(text=self._t("scan_tier"))
        self.rb_tier1.configure(text=self._t("tier1_radio", n=len(TIER1_TCP_PORTS)))
        self.rb_tier2.configure(text=self._t("tier2_radio", n=len(TIER2_TCP_PORTS)))
        self.rb_tier3.configure(text=self._t("tier3_radio"))
        self.chk_banner.configure(text=self._t("grab_banner"))

        self.lbl_custom_port.configure(text=self._t("custom_port_label"))
        self.btn_all_ports.configure(text=self._t("all_ports_btn"))
        self.lbl_custom_hint.configure(text=self._t("custom_port_hint"))

        self.start_btn.configure(text=self._t("start_scan"))
        self.stop_btn.configure(text=self._t("stop_scan"))
        self.expand_btn.configure(text=self._t("expand_all"))
        self.collapse_btn.configure(text=self._t("collapse_all"))
        self.export_csv_btn.configure(text=self._t("export_csv"))
        self.export_json_btn.configure(text=self._t("export_json"))
        self.lang_btn.configure(text=self._t("lang_switch"))
        self.lbl_font.configure(text=self._t("font_label"))
        self.font_inc_btn.configure(text=self._t("font_inc"))
        self.font_dec_btn.configure(text=self._t("font_dec"))

        self.tree.heading("#0", text=self._t("col_node"))
        self.tree.heading("ip_port", text=self._t("col_ip_port"))
        self.tree.heading("hostname_service", text=self._t("col_host_svc"))
        self.tree.heading("description", text=self._t("col_desc"))
        self.tree.heading("banner", text=self._t("col_banner"))

        self._on_tier_change()

        if not self.is_scanning:
            if not self.results:
                self.status_var.set(self._t("status_ready"))
            elif self.cancel_event.is_set():
                self.status_var.set(self._t("status_stopped", found=len(self.results)))
            else:
                self.status_var.set(self._t("status_done", found=len(self.results)))

    def _refresh_tree_descriptions(self):
        for host in self.results:
            for p in host.ports:
                p.description = resolve_description(p.port, self.lang)

        for parent_id in self.tree.get_children():
            for child_id in self.tree.get_children(parent_id):
                vals = list(self.tree.item(child_id, "values"))
                if vals and "/tcp" in vals[0]:
                    try:
                        port_num = int(vals[0].split("/")[0])
                        vals[2] = resolve_description(port_num, self.lang)
                        self.tree.item(child_id, values=vals)
                    except ValueError:
                        pass

    def _on_tier_change(self):
        tier = self.tier_var.get()
        if tier == "tier1":
            self.custom_entry.configure(state=tk.DISABLED)
            self.btn_all_ports.configure(state=tk.DISABLED)
            self.tier_info_var.set(self._t("tier1_info"))
        elif tier == "tier2":
            self.custom_entry.configure(state=tk.DISABLED)
            self.btn_all_ports.configure(state=tk.DISABLED)
            self.tier_info_var.set(self._t("tier2_info", n=len(TIER2_TCP_PORTS)))
        else:
            self.custom_entry.configure(state=tk.NORMAL)
            self.btn_all_ports.configure(state=tk.NORMAL)
            self.tier_info_var.set(self._t("tier3_info"))

    def _toggle_expand(self, open_state: bool):
        for item in self.tree.get_children():
            self.tree.item(item, open=open_state)

    def _get_target_ports(self) -> list[int]:
        tier = self.tier_var.get()
        if tier == "tier1":
            return TIER1_TCP_PORTS
        if tier == "tier2":
            return TIER2_TCP_PORTS
        return parse_custom_ports(self.custom_ports_var.get(), lang=self.lang)

    def start_scan(self):
        if self.is_scanning:
            return
        try:
            start_ip = self.start_ip_var.get().strip()
            end_ip = self.end_ip_var.get().strip()
            expand_ip_range(start_ip, end_ip, lang=self.lang)
            target_ports = self._get_target_ports()
            timeout = float(self.timeout_var.get())
            port_conc = max(1, int(self.port_conc_var.get()))
            host_conc = max(1, int(self.host_conc_var.get()))
            grab_banners = self.banner_var.get()
        except Exception as exc:
            messagebox.showerror(self._t("err_param_title"), str(exc))
            return

        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self.cancel_event.clear()
        self.is_scanning = True
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.progress["value"] = 0
        self.status_var.set(self._t("status_scanning", n=len(target_ports)))

        thread = threading.Thread(
            target=self._run_scan_thread,
            args=(start_ip, end_ip, target_ports, host_conc, port_conc, timeout, grab_banners, self.lang),
            daemon=True,
        )
        thread.start()

    def stop_scan(self):
        if self.is_scanning:
            self.cancel_event.set()
            self.status_var.set(self._t("status_stopping"))

    def _run_scan_thread(
        self,
        start_ip: str,
        end_ip: str,
        target_ports: list[int],
        host_conc: int,
        port_conc: int,
        timeout: float,
        grab_banners: bool,
        lang: str,
    ):
        try:
            def on_progress(done: int, total: int, last_ip: str):
                self.root.after(0, self._update_progress, done, total, last_ip)

            def on_host_found(res: HostScanResult):
                self.root.after(0, self._add_host_node, res)

            results = asyncio.run(
                scan_range(
                    start_ip=start_ip,
                    end_ip=end_ip,
                    target_ports=target_ports,
                    host_concurrency=host_conc,
                    port_concurrency=port_conc,
                    timeout=timeout,
                    grab_banners=grab_banners,
                    cancel_event=self.cancel_event,
                    on_progress=on_progress,
                    on_host_found=on_host_found,
                    lang=lang,
                )
            )
            self.results = results
        except Exception as exc:
            self.root.after(0, lambda: messagebox.showerror(self._t("err_scan_title"), str(exc)))
        finally:
            self.root.after(0, self._scan_finished)

    def _update_progress(self, done: int, total: int, last_ip: str):
        self.progress["maximum"] = max(1, total)
        self.progress["value"] = done
        self.status_var.set(
            self._t("status_progress", done=done, total=total, last_ip=last_ip, found=len(self.results))
        )

    def _add_host_node(self, res: HostScanResult):
        self.results.append(res)
        parent = self.tree.insert(
            "",
            tk.END,
            text="Host",
            values=(res.ip, res.hostname or "-", f"Open Ports: {len(res.ports)}", ""),
            open=True,
        )
        for p in res.ports:
            desc = resolve_description(p.port, self.lang)
            p.description = desc
            self.tree.insert(
                parent,
                tk.END,
                text="Port",
                values=(f"{p.port}/tcp", p.service, desc, p.banner),
            )

    def _scan_finished(self):
        self.is_scanning = False
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        if self.cancel_event.is_set():
            self.status_var.set(self._t("status_stopped", found=len(self.results)))
        else:
            self.status_var.set(self._t("status_done", found=len(self.results)))

    def export_json(self):
        if not self.results:
            messagebox.showinfo(self._t("info_title"), self._t("no_export_data"))
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            initialfile="scan_result.json",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump([asdict(r) for r in self.results], f, ensure_ascii=False, indent=2)
        messagebox.showinfo(self._t("export_ok_title"), self._t("export_ok_msg", path=path))

    def export_csv(self):
        if not self.results:
            messagebox.showinfo(self._t("info_title"), self._t("no_export_data"))
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="scan_result.csv",
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["IP", "Hostname", "Port", "Protocol", "Service", "Description", "Banner"])
            for host in self.results:
                for p in host.ports:
                    writer.writerow([host.ip, host.hostname, p.port, "tcp", p.service, p.description, p.banner])
        messagebox.showinfo(self._t("export_ok_title"), self._t("export_ok_msg", path=path))


if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkScannerApp(root)
    root.mainloop()
