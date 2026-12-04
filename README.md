# Tuuf LLM Scanner

Hugging Face'teki bir model reposunun, kullanıcının haberi olmadan sohbet bağlamına (context window) soktuğu içeriği
ve model yüklenirken kod çalıştırma risklerini, modeli indirmeden tarayan araç.

> **Durum (04.12.2026): yapım aşamasında, henüz çalışan bir komut yok.** Tasarım, verilen kararlar, yazılan ve
> eksik dosyalar ile sonraki adımlar: [docs/tasarim.md](docs/tasarim.md).

Ne tarar (1. aşama):

- **M1 – Chat template:** Şablon örnek konuşmalarla sandbox'ta render edilir; kullanıcının yazmadığı ama modele giden
  metin, gizli koşullar (tetikleyici kelime, tarih), Jinja üzerinden kod çalıştırma denemeleri.
- **M2 – Gizli karakter:** Görünmez Unicode, TAG karakterleri, bidi, ANSI, karışık alfabe.
- **M3 – Metin:** Model kartı (gizli HTML yorumları dahil), varsayılan sistem prompt'ları; desenler ve B30
  sınıflandırıcısı ([OrhanOztas/tuuf-mcp-firewall](https://huggingface.co/OrhanOztas/tuuf-mcp-firewall)).
- **M4 – Kod:** Pickle dosyalarındaki importlar, `trust_remote_code` ile çalışan `.py` dosyaları.

2. aşama: **M5 – Ağırlık farkı** (base modelle karşılaştırma).
