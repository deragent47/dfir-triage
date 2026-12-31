# AGENTS.md — Proje Anayasası

Bu belge, Windows DFIR (Adli Bilişim) Triage uygulaması geliştirilirken uyulması zorunlu kuralları tanımlar:

1. Sadece görevde açıkça belirtilen dosyaları düzenle; tamamlanmış modülleri izinsiz refactor etme veya silme.
2. `backend/schemas.py` içindeki onaylanmış Pydantic modellerini ve mevcut API endpoint isimlerini değiştirme.
3. Her yeni adli bilişim yeteneği `backend/modules/` altında kendi ayrı dosyasında yazılmalıdır.
4. `frontend/index.html` içindeki mevcut sekme yapısını koru; yeni modüller yalnızca kendi sekmelerine eklenmelidir.
5. Her değişiklikten sonra `pytest` çalıştırılmalı ve tüm testlerin geçtiği doğrulanmalıdır.
6. Bilingual EN/TR UI (English default; all user-facing strings must exist in both `en` and `tr` dictionaries).
