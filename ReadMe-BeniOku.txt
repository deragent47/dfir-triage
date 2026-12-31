Windows DFIR Triage — Quick Start Guide / Hızlı Başlangıç Kılavuzu


## English

### 1. Running on a Target Machine (Portable / USB — Recommended)
No Python installation or internet connection is required on the target Windows 10/11 (x64) machine.

1. Copy the portable folder (`dfir-triage-portable`) to a USB drive or a local directory on the target system.
2. Double-click **`start_dfir.bat`**.
3. Approve the **Administrator (UAC)** prompt when asked. *(Elevation is recommended for full Event Log, Security, Registry, and Process telemetry.)*
4. The launcher automatically uses the bundled Python runtime, selects an available local port (`127.0.0.1`), and opens the **DFIR Triage** web interface in your default browser.
5. **To stop the tool:** Press `Ctrl+C` in the terminal window or simply close the terminal window.

> **Forensic & Privacy Notes:**
> - **RAM-Only Execution:** All scans and analysis run in memory; no temporary files or `__pycache__` artifacts are written to disk.
> - **100% Air-Gapped Ready:** Works completely offline without external CDNs or internet access.
> - **Path Masking:** Enable **Actions → Mask Paths (External Share)** before exporting reports to redact local usernames (`<REDACTED>`).

### 2. Recommended Triage Workflow
1. Click **`Refresh Data`** (top bar) to run a full scan across all modules (System & Posture Audit, Signatures, Process Tree, Persistence, RMM Remnants, Network, Event Logs, USB Devices, Super Timeline, and Sigma-Lite).
2. Inspect findings across the 6 tabs (use **Actions → Help** anytime for a built-in module guide).
3. Export results via **Actions → HTML Report** or **Actions → Export Evidence (.zip)**.

### 3. Developer / Rebuilding the Portable Package
* **Run from source:** Double-click `start_dfir.bat` in the repository root (uses your local Python / `.venv`).
* **Build USB package:** On a development machine with internet access, run **`build_portable.bat`** to generate a fresh, self-contained package under `dist\dfir-triage-portable\`. *(Never run `build_portable.bat` on a target incident machine.)*

---

## Türkçe

### 1. Hedef Bilgisayarda Çalıştırma (Taşınabilir / USB — Önerilen)
Hedef Windows 10/11 (x64) bilgisayarda Python kurulu olması veya internet bağlantısı bulunması gerekmez.

1. Taşınabilir paket klasörünü (`dfir-triage-portable`) bir USB belleğe veya hedef sistemde uygun bir klasöre kopyalayın.
2. Klasör içindeki **`start_dfir.bat`** dosyasına çift tıklayın.
3. Ekrana gelen **Yönetici (UAC)** onayını kabul edin. *(Olay Günlükleri, Kayıt Defteri, Güvenlik ve Süreç telemetrisinin eksiksiz okunması için yönetici yetkisi önerilir.)*
4. Başlatıcı, paketin içindeki gömülü Python'u otomatik kullanır, boş bir yerel port (`127.0.0.1`) seçer ve **DFIR Triage** arayüzünü varsayılan tarayıcınızda açar.
5. **Uygulamayı kapatmak için:** Açık olan komut istemi (CMD) penceresinde `Ctrl+C` tuşlarına basın veya pencereyi kapatın.

> **Adli Bilişim ve Gizlilik Notları:**
> - **Salt RAM Çalışma (RAM-Only):** Tüm taramalar ve analizler bellekte yürütülür; diske geçici dosya veya `__pycache__` artığı yazılmaz.
> - **%100 Çevrimdışı (Air-Gap) Uyumlu:** Dış CDN veya internet bağlantısı olmadan tamamen kapalı ağlarda çalışır.
> - **Yol Maskeleme:** Raporları dışarı paylaşmadan önce **Actions → Mask Paths (External Share)** seçeneğini aktif ederek yerel kullanıcı adlarını (`<REDACTED>`) gizleyebilirsiniz.

### 2. Önerilen İnceleme Akışı
1. Üst çubuktaki **`Refresh Data`** butonuna tıklayarak tüm modülleri (Sistem & Posture Audit, İmza/Hash, Process Tree, Kalıcılık, RMM Kalıntıları, Ağ, Olay Günlükleri, USB Cihazları, Super Timeline ve Sigma-Lite) tek seferde tarayın.
2. 6 ana sekme üzerinden bulguları inceleyin (yerleşik rehber için istediğiniz zaman **Actions → Help** menüsünü açabilirsiniz).
3. Sonuçları **Actions → HTML Report** veya **Actions → Export Evidence (.zip)** ile dışa aktarın.

### 3. Geliştirici / Taşınabilir Paketi Yeniden Üretme
* **Kaynak koddan çalıştırma:** Proje kök dizinindeki `start_dfir.bat` dosyasını çalıştırın (sistemdeki Python / `.venv` ortamını kullanır).
* **USB paketi üretme:** İnternet erişimi olan geliştirme bilgisayarında **`build_portable.bat`** dosyasını çalıştırarak `dist\dfir-triage-portable\` altında güncel taşınabilir paketi oluşturabilirsiniz. *(`build_portable.bat` hedef inceleme makinelerinde çalıştırılmaz.)*