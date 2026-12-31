<div align="center">

# Windows DFIR Triage

**Offline, RAM-Only, Zero-Install Windows Incident Response & Digital Forensics Triage Suite**

[🇬🇧 English](#english) | [🇹🇷 Türkçe](#türkçe)

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D6?style=flat-square&logo=windows)](https://www.microsoft.com/windows)
[![Python](https://img.shields.io/badge/Python-3.13%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Air-Gapped](https://img.shields.io/badge/Air--Gapped-100%25%20Offline%20Ready-22c55e?style=flat-square)](#english)
[![Bilingual](https://img.shields.io/badge/UI-EN%20%2F%20TR-06b6d4?style=flat-square)](#english)
[![License](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](#disclaimer)

</div>

---

<a id="english"></a>

## 🇬🇧 English

### Overview

**Windows DFIR Triage** is a portable, read-only, RAM-first Digital Forensics and Incident Response (DFIR) triage platform built for Windows 10/11 (x64) endpoints. Designed for live incident response in both connected and strictly air-gapped environments, it runs directly from a USB drive without requiring Python installation, internet access, or disk-polluting temporary artifacts (`PYTHONDONTWRITEBYTECODE=1`).

Through a self-contained local web interface bound strictly to `127.0.0.1`, responders can rapidly collect host telemetry, inspect process trees, hunt stealth persistence and RMM remnants, evaluate Sigma-Lite detections, sweep custom IOC feeds, correlate a unified UTC Super Timeline, optionally leverage an AI Forensics Analyst, and export chain-of-custody evidence bundles or standalone HTML reports.

---

### Core Features

| Category | Capabilities |
| :--- | :--- |
| **System & Security Posture Audit** | OS/hardware/disk inventory, top CPU/RAM/Disk processes, local accounts & live WTS/RDP sessions, Defender status & exclusions, Firewall profiles, LSASS PPL / Credential Guard / WDigest checks, Rogue Root CA audit (`T1553.004`), Volume Shadow Copy (VSS) & Boot Recovery tampering (`T1490`), and PowerShell logging posture (`T1059.001`). |
| **Process Tree** | Pure `psutil`, RAM-only hierarchical parent-child process tree with PID-reuse protection, cycle breaking, and deterministic suspicious-branch detection (e.g., Office/PDF/Browser spawning shells or LOLBins). |
| **Signatures & Kernel Drivers** | SHA-256 hashing and batch Authenticode signature verification for running process binaries and loaded `.sys` kernel drivers (BYOVD & non-standard path detection). |
| **Persistence & Deep Forensics** | 10-vector stealth persistence hunt (IFEO, Winlogon, AppInit/AppCert DLLs, Scheduled Task XMLs, HKCU COM hijacking, PowerShell profiles, WMI Event Subscriptions, BITS Jobs, Netsh/Print Monitors), 20-source read-only artifact collection (Prefetch, Shimcache, UserAssist, Recent `.lnk`/JumpLists, RunMRU, PSReadLine, MOTW, `$Recycle.Bin` `$I`, NTFS ADS, magic-byte mismatches), infostealer/ABE posture audit (zero credential decryption), LSASS/EDR integrity checks, and opt-in live memory forensics (excluding LSASS/OS/EDR). |
| **RMM & Tunneling Remnants** | Detects both active installations and uninstalled remnants (Registry keys, Windows/orphaned services, profile & log directories) of dual-use RMM and tunneling tools (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop, MeshAgent, Atera, ngrok, cloudflared, etc.) mapped to `T1219`, `T1572`, and `T1070.004`. |
| **Sigma-Lite Detection Engine** | Zero-dependency, air-gap compatible detection engine running strictly in RAM with built-in DFIR rules, custom rule import (up to 1 MB / 100 rules), Base64 PowerShell payload decoding, multi-stage attack-chain correlation, and telemetry blind-spot coverage reporting. |
| **Custom IOC Sweep & Feed Import** | RAM-only bulk IOC sweep supporting IP addresses, domains, SHA-256 hashes (64 KB chunked read-only hashing), and filenames from pasted lists, local files (TXT/CSV/JSON), or external IOC feed URLs. |
| **Network Monitor & Web/DNS History** | Live 1-second polling connection monitor with reverse-DNS lookup and LOLBin/C2-port heuristics, exposed listening ports, `netsh portproxy`, TUN/TAP/VPN adapters, IPv4 routes, ARP duplicate-MAC MITM alerts, plus read-only Chromium/Gecko history and OS DNS logs. |
| **Event Logs, USB Audit & Super Timeline** | Locale-independent Windows Event Log XML parser (Security, System, RDP, Defender, PowerShell 4104, TaskScheduler, WinRM, Log Clears, New Services), USB `USBSTOR`/`MountedDevices`/PnP session timeline (`T1091`), and a unified Plaso-Lite UTC **Super Timeline** correlating 6 forensic sources with CSV export. |
| **AI Forensics Analyst (Optional)** | Multi-provider LLM triage and interactive DFIR chat (Google Gemini, OpenAI, Anthropic) with RAM-only ephemeral API keys, 25 read-only forensic inspection tools, deterministic CISA KEV vulnerability audit, optional VirusTotal/AbuseIPDB enrichment, and strict Human-in-the-Loop (HITL) approval cards for any remediation action. |
| **HTML Reports & ZIP Evidence Export** | 100% offline, self-contained bilingual Executive & Technical HTML report (`DFIR_Executive_Report.html`) with built-in search/sort/print-to-PDF styling, plus an in-memory forensic `.zip` evidence bundle containing `00_manifest.json`, SHA-256 `hashes_sha256.txt` Chain of Custody, and Super Timeline CSV. |
| **Privacy, Path Masking & Bilingual UI** | One-click **Path Masking** replaces local user profile segments with `<REDACTED>` before AI prompts or external report exports. Full **English (EN) / Turkish (TR)** live interface switcher with zero external CDN dependencies (local vendored Tailwind CSS). |

---

### Installation & Usage

#### Method 1: Portable / USB Edition (Recommended)

No Python installation or internet connection is required on the target Windows 10/11 (x64) host.

1. Download **`dfir-triage-portable-v1.0.zip`** from the [GitHub Releases](https://github.com/deragent47/dfir-triage/releases) page.
2. Extract the archive to a USB drive or a local directory on the target system.
3. Double-click **`start_dfir.bat`**.
4. Accept the **Administrator (UAC)** elevation prompt when asked.
5. The launcher automatically uses the bundled embeddable Python runtime, starts the local server, and opens the web UI in your default browser.
6. Press `Ctrl+C` in the terminal window (or close it) to stop the server.

#### Method 2: From Source (Developer / Custom Build)

Requires **Python 3.12+ / 3.13+** on Windows 10/11 (x64).

```powershell
# 1. Clone the repository
git clone https://github.com/deragent47/dfir-triage.git
cd dfir-triage

# 2. Install dependencies
pip install -r backend/requirements.txt

# 3. Run the application (either option)
.\start_dfir.bat
# or
python -B run.py
```

**Building Your Own Portable USB Package:**
On a development machine with internet access, run **`build_portable.bat`** from the repository root. It downloads the official Windows embeddable Python x64 runtime, installs dependencies into an isolated `site-packages`, copies the application and vendored frontend assets, and outputs a ready-to-use package under `dist\dfir-triage-portable\`. *(Do not run `build_portable.bat` on a target incident machine.)*

**Running the Test Suite:**
```powershell
python -m pytest -q
```

---

### Access Address & Privilege Notes

* **Local Web Interface:** `http://127.0.0.1:8765`
  *(The server binds exclusively to loopback `127.0.0.1` and opens automatically in your browser. If a preferred port is busy or reserved on the host, `run.py` automatically selects the next available local port and prints the active URL in the console.)*
* **Administrator Privileges (Recommended):** Running as **Administrator** is strongly recommended to collect Security Event Logs (`4624`/`4625`/`1102`/`4720`), Defender Exclusions, full process command lines, Prefetch/Shimcache artifacts, and HKLM/System32 scheduled tasks. If UAC elevation is declined, the tool gracefully continues in **Restricted Mode** and clearly highlights any limited collectors in the UI.

---

### Disclaimer

<a id="disclaimer"></a>

> **For Authorized DFIR & Security Analysis Only.**
> Windows DFIR Triage is intended exclusively for authorized digital forensics, incident response, threat hunting, and security auditing on systems you own or have explicit written permission to examine. The author assumes no liability for misuse, unauthorized access, or damages resulting from the use of this software.

---

<a id="türkçe"></a>

## 🇹🇷 Türkçe

### Proje Özeti ve Amaç

**Windows DFIR Triage**, Windows 10/11 (x64) uç noktaları için geliştirilmiş; **kurulum gerektirmeyen**, **salt okunur (read-only)** ve **RAM odaklı** bir Adli Bilişim ve Olay Müdahale (DFIR) ön inceleme aracıdır. Hem internete bağlı hem de tamamen kapalı (**air-gapped**) ağlarda canlı olay müdahalesi için tasarlanmıştır. USB bellek üzerinden doğrudan çalışır, hedef makinede Python kurulumu veya internet bağlantısı gerektirmez ve diske geçici dosya ya da `__pycache__` artığı bırakmaz (`PYTHONDONTWRITEBYTECODE=1`).

Yalnızca yerel arayüze (`127.0.0.1`) bağlı çalışan yerleşik web arayüzü üzerinden sistem duruşu, süreç ağacı, kalıcılık mekanizmaları, RMM kalıntıları, Sigma-Lite kuralları, özel IOC taramaları, birleşik UTC Super Timeline ve isteğe bağlı Yapay Zeka Adli Analisti tek bir ekrandan yönetilebilir; inceleme sonunda SHA-256 doğrulamalı ZIP kanıt paketi veya çevrimdışı HTML rapor üretilebilir.

---

### Temel Özellikler

| Kategori | Yetenekler |
| :--- | :--- |
| **Sistem ve Güvenlik Duruşu (Posture Audit)** | İşletim sistemi/donanım/disk envanteri, en yüksek CPU/RAM/Disk tüketen süreçler, yerel hesaplar ve aktif WTS/RDP oturumları, Defender durumu ve istisnaları, Güvenlik Duvarı profilleri, LSASS PPL / Credential Guard / WDigest kontrolleri, sahte Kök CA sertifika denetimi (`T1553.004`), Volume Shadow Copy (VSS) & kurtarma kurcalama tespiti (`T1490`) ve PowerShell günlükleme denetimi (`T1059.001`). |
| **Süreç Ağacı (Process Tree)** | Tamamen `psutil` tabanlı, RAM üzerinde çalışan ebeveyn-çocuk süreç ağacı; PID yeniden kullanım koruması, döngü kırıcı ve şüpheli dal tespiti (Office/PDF/Tarayıcı altından komut satırı veya LOLBin tetiklenmesi). |
| **İmza ve Çekirdek Sürücü Doğrulama** | Çalışan süreç ikili dosyaları ve yüklü `.sys` çekirdek sürücüleri için SHA-256 özetleme ve toplu Authenticode imza doğrulaması (BYOVD ve standart dışı dizin tespiti). |
| **Kalıcılık (Persistence) ve Derin Adli Artıklar** | 10 vektörlü gizli kalıcılık avı (IFEO, Winlogon, AppInit/AppCert DLL, Zamanlanmış Görev XML'leri, HKCU COM hijacking, PowerShell profilleri, WMI Event Subscriptions, BITS görevleri, Netsh/Print Monitor DLL'leri), 20 kaynaklı derin salt-okunur adli analiz (Prefetch, Shimcache, UserAssist, Recent `.lnk`/JumpLists, RunMRU, PSReadLine, MOTW, `$Recycle.Bin` `$I`, NTFS ADS, dosya başlık/uzantı uyuşmazlığı), infostealer/ABE denetimi (parola çözme yapmaz), LSASS/EDR bütünlük kontrolü ve isteğe bağlı canlı bellek taraması (LSASS/OS/EDR hariç tutulur). |
| **RMM ve Tünel Kalıntıları (RMM Remnants)** | Çift amaçlı uzaktan erişim ve tünelleme araçlarının (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop, MeshAgent, Atera, ngrok, cloudflared vb.) hem aktif kurulumlarını hem de kaldırıldıktan sonra kalan izlerini (Kayıt Defteri, öksüz servisler, profil/log klasörleri) `T1219`, `T1572` ve `T1070.004` eşleşmeleriyle tespit eder. |
| **Sigma-Lite Tespit Motoru** | Harici paket gerektirmeyen, %100 çevrimdışı ve RAM üzerinde çalışan Sigma-Lite kural motoru; yerleşik DFIR kuralları, özel kural içe aktarma (1 MB / 100 kurala kadar), Base64 PowerShell çözümleme, çok aşamalı saldırı zinciri (attack-chain) korelasyonu ve kör nokta (coverage) raporlaması. |
| **Özel IOC Taraması ve Feed İçe Aktarma** | Çalışan süreçler, SHA-256 özetleri (64 KB bloklu salt-okunur okuma), ağ bağlantıları ve DNS önbelleği üzerinde RAM içi toplu IOC taraması; yapıştırılan listeler, yerel dosyalar (TXT/CSV/JSON) veya harici IOC feed URL'leri ile uyumlu. |
| **Ağ İzleme ve Web/DNS Geçmişi** | 1 saniyelik aralıklarla canlı bağlantı izleme, ters DNS çözümü, LOLBin/C2 port sezgileri, açık dinleme portları, `netsh portproxy`, TUN/TAP/VPN arayüzleri, IPv4 yönlendirme tablosu, ARP çift-MAC (MITM) uyarıları; ayrıca Chromium/Gecko tarayıcı geçmişi ve işletim sistemi DNS günlükleri. |
| **Olay Günlükleri, USB Denetimi ve Super Timeline** | Dil bağımsız Windows Event Log XML ayrıştırıcısı (Security, System, RDP, Defender, PowerShell 4104, TaskScheduler, WinRM, Log Temizleme, Yeni Servis), USB `USBSTOR`/`MountedDevices`/PnP zaman çizelgesi (`T1091`) ve 6 adli kaynağı UTC zaman damgasıyla birleştiren CSV dışa aktarımlı **Super Timeline**. |
| **Yapay Zeka Adli Analisti (İsteğe Bağlı)** | Google Gemini, OpenAI ve Anthropic destekli çoklu LLM analizi ve etkileşimli DFIR sohbeti; yalnızca RAM'de tutulan geçici API anahtarları, 25 salt-okunur adli inceleme aracı, deterministik CISA KEV zafiyet denetimi, isteğe bağlı VirusTotal/AbuseIPDB zenginleştirmesi ve tüm müdahale eylemleri için zorunlu İnsan Onaylı (HITL) kartlar. |
| **HTML Raporlama ve ZIP Kanıt Dışa Aktarma** | Harici bağlantı içermeyen, %100 çevrimdışı, arama/sıralama/PDF yazdırma destekli Yönetici ve Teknik HTML raporu (`DFIR_Executive_Report.html`) ve bellek içinde üretilen `00_manifest.json` + SHA-256 `hashes_sha256.txt` (Chain of Custody) + Super Timeline CSV içeren `.zip` kanıt paketi. |
| **Gizlilik, Yol Maskeleme (Path Masking) ve EN/TR Arayüz** | Tek tıkla **Path Masking** seçeneği, dışa aktarımlarda ve AI sorgularında yerel kullanıcı profil adlarını `<REDACTED>` ile maskeler. Harici CDN bağımlılığı olmadan (yerel Tailwind CSS) canlı **İngilizce (EN) / Türkçe (TR)** arayüz desteği sunar. |

---

### Kurulum ve Kullanım

#### Yöntem 1: Taşınabilir / Portable Sürüm (Önerilen)

Hedef Windows 10/11 (x64) bilgisayarında Python kurulu olması veya internet erişimi bulunması gerekmez.

1. [GitHub Releases](https://github.com/deragent47/dfir-triage/releases) sayfasından **`dfir-triage-portable-v1.0.zip`** dosyasını indirin.
2. Arşivi bir USB belleğe veya hedef makinede uygun bir klasöre ayıklayın.
3. Klasör içindeki **`start_dfir.bat`** dosyasına çift tıklayın.
4. Ekrana gelen **Yönetici (UAC)** yetki onayını kabul edin.
5. Başlatıcı, pakete gömülü Python çalışma zamanını otomatik olarak kullanır, yerel sunucuyu başlatır ve web arayüzünü varsayılan tarayıcınızda açar.
6. Uygulamayı kapatmak için terminal penceresinde `Ctrl+C` tuşlarına basın veya pencereyi kapatın.

#### Yöntem 2: Kaynak Koddan Çalıştırma (Geliştirici / Özel Paket)

Windows 10/11 (x64) üzerinde **Python 3.12+ / 3.13+** gerektirir.

```powershell
# 1. Depoyu klonlayın
git clone https://github.com/deragent47/dfir-triage.git
cd dfir-triage

# 2. Bağımlılıkları kurun
pip install -r backend/requirements.txt

# 3. Uygulamayı başlatın (iki seçenekten biri)
.\start_dfir.bat
# veya
python -B run.py
```

**Kendi Taşınabilir USB Paketinizi Üretme:**
İnternet erişimi olan bir geliştirme makinesinde depo kök dizininden **`build_portable.bat`** betiğini çalıştırın. Betik; resmi gömülü Windows Python (x64) paketini indirir, bağımlılıkları izole `site-packages` içine kurar, uygulama ve yerel frontend dosyalarını kopyalayarak `dist\dfir-triage-portable\` altında kullanıma hazır taşınabilir paketi oluşturur. *(`build_portable.bat` hedef olay müdahale makinelerinde çalıştırılmamalıdır.)*

**Test Paketini Çalıştırma:**
```powershell
python -m pytest -q
```

---

### Varsayılan Erişim Adresi ve Yönetici Yetkisi Notu

* **Yerel Erişim Adresi:** `http://127.0.0.1:8765`
  *(Sunucu yalnızca yerel geri döngü arayüzüne `127.0.0.1` bağlanır ve tarayıcıyı otomatik açar. Tercih edilen port sistemde dolu veya rezerve edilmişse `run.py` otomatik olarak boş bir yerel port seçer ve konsolda aktif adresi gösterir.)*
* **Yönetici (Administrator) Yetkisi:** Security olay günlükleri (`4624`/`4625`/`1102`/`4720`), Windows Defender istisnaları, tam süreç komut satırları, Prefetch/Shimcache kayıtları ve sistem seviyesi zamanlanmış görevlerin eksiksiz toplanabilmesi için **Yönetici (UAC)** yetkisiyle çalıştırılması önerilir. Yetki verilmezse araç **Kısıtlı Mod (Restricted Mode)** ile çalışmaya devam eder ve erişilemeyen kaynakları arayüzde açıkça belirtir.

---

### Sorumluluk Reddi (Disclaimer)

> **Yalnızca Yetkili DFIR ve Güvenlik Analizi Amaçlıdır.**
> Windows DFIR Triage yalnızca size ait olan veya üzerinde inceleme yapmak için açık yazılı yetkiniz bulunan sistemlerde adli bilişim, olay müdahalesi, tehdit avcılığı ve güvenlik denetimi amacıyla kullanılmak üzere geliştirilmiştir. Bu yazılımın yetkisiz veya amacına aykırı kullanımından doğabilecek her türlü hukuki ve teknik sorumluluk kullanıcıya aittir.
