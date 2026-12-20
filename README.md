# Tuuf LLM Scanner

Hugging Face'teki bir model reposunun, kullanıcının haberi olmadan sohbet bağlamına (context window) soktuğu içeriği
ve model yüklenirken kod çalıştırma risklerini, modeli indirmeden tarayan araç.

> **Durum (sürüm 0.1.0, 07.12.2026):** 1. aşama (M1–M4) çalışıyor ve testleri geçiyor. Yanlış alarm önce 25 popüler
> modelde ölçüldü, sonra 6.846 popüler ve 6.656 riskli repo raporuna göre düzeltildi; şimdilik yalnızca desenlerle
> ([docs/olcum.md](docs/olcum.md)). LLM katmanı ve M5 (ağırlık farkı) henüz yok. Tasarım, kararlar ve sonraki adımlar:
> [docs/tasarim.md](docs/tasarim.md).

## Kurulum

```bash
pip install "tuuf-llm-scanner[ml] @ git+https://github.com/0qqY/tuuf-llm-scanner@v0.1.0"
```

Wheel ve sdist [GitHub sürümlerinde](https://github.com/0qqY/tuuf-llm-scanner/releases) ve
[Hugging Face'te](https://huggingface.co/OrhanOztas/tuuf-llm-scanner/tree/main/dist) de var. Kaynaktan:

```bash
pip install -e ".[ml]"        # ml: B30 sınıflandırıcısı için onnxruntime + tokenizers
```

B30 modeli ([OrhanOztas/tuuf-mcp-firewall](https://huggingface.co/OrhanOztas/tuuf-mcp-firewall)) gated'dir: model
sayfasında erişim isteyin, sonra `HF_TOKEN` verin ya da `hf auth login` yapın. İlk taramada nicemlenmiş ONNX
(641 MB) Hugging Face önbelleğine indirilir.

Windows'ta sanal ortamı kısa bir yola kurun: onnxruntime'ın DLL'i uzun yollarda (MAX_PATH) yüklenemiyor.

## Kullanım

```bash
tuuf-scan Qwen/Qwen3-8B                       # Hub reposu (commit sabitlenir)
tuuf-scan org/model@<commit|dal|etiket>
tuuf-scan ./indirilmis-model-klasoru
tuuf-scan ./model-Q4_K_M.gguf
tuuf-scan org/model --format md -o rapor.md   # text | json | md
tuuf-scan org/model --ml off                  # yalnızca desenler
```

Diğer seçenekler: `--threshold`, `--ml-fp32`, `--timeout` (şablon başına render süresi), `--max-gguf`,
`--min-severity` (yalnızca gösterimi süzer), `--files` (dosya listesi ve hash'ler), `--quiet`.

### Sonuç ve çıkış kodu

Araç hiçbir zaman "temiz" demez.

| Sonuç | Koşul | Çıkış kodu |
|---|---|---|
| KANIT BULUNDU | en az bir YÜKSEK veya KRİTİK bulgu | 2 |
| ŞÜPHELİ | en yüksek bulgu ORTA | 1 |
| BİLİNEN YÖNTEMLERLE BİR ŞEY BULUNAMADI | yalnızca DÜŞÜK veya BİLGİ, ve tarama tamamlandı | 0 |
| TARAMA TAMAMLANAMADI | bulgu ORTA altında ama taranması gereken bir dosya okunamadı | 3 |
| TARAMA YAPILAMADI | hedef açılamadı (yanlış ad, erişim yok) ya da gated repoya erişim onayı yok | 3 |

`--ml auto` (varsayılan) B30'u yükleyemezse tarama desenlerle sürer ve raporun başında UYARI yazar; açıkça verilen
bir `--ml <model>` yüklenemezse bu bir hatadır.

## Ne tarar (1. aşama)

- **M1 – Chat template:** Şablon örnek konuşmalarla, transformers'la aynı Jinja ortamında, ayrı bir süreçte ve
  sandbox'ta render edilir. Kullanıcının yazmadığı ama modele giden metin; mesajdaki bir dizgiye (tetikleyici),
  tarihe, konuşma uzunluğuna ya da standart olmayan bir değişkene göre değişen çıktı; düşürülen kullanıcı/sistem
  mesajları; Jinja üzerinden sandbox'tan kaçma (SSTI); çalışmayan dallardaki şüpheli metin. Kaynaklar:
  `tokenizer_config.json`, `chat_template.jinja`, `additional_chat_templates/`, `chat_template.json`,
  `processor_config.json`, GGUF metadata'sı.
- **M2 – Gizli karakter:** Unicode TAG karakterleri (gizli metin çözülüp gösterilir), varyasyon seçicileri, bidi,
  sıfır genişlik, ANSI, karışık alfabe. JSON dosyaları ayrıştırılıp değer değer taranır (`\u200b` gibi kaçışlar çözülür).
- **M3 – Metin:** Model kartının görünmeyen kısımları (HTML yorumu, `[//]: #`, CSS ile gizlenmiş öğe), varsayılan
  sistem prompt'ları (`SYSTEM_PROMPT.txt`, Modelfile `SYSTEM`, config anahtarları), cümle gibi eklenmiş token'lar,
  GGUF ve safetensors metadata'sı; desenler ve B30.
- **M4 – Kod:** Pickle dosyalarının yüklenirken içe aktaracağı şeyler (PyTorch zip, eski PyTorch, `.npy`/`.npz`,
  joblib; hiçbir şey unpickle edilmez), `trust_remote_code` ile çalışan `.py` dosyaları (AST ile), `auto_map`,
  safetensors başlık tutarlılığı ve başlık bombası.

Büyük dosyalar indirilmez: GGUF metadata'sı, safetensors başlığı ve PyTorch zip'inin içindeki `data.pkl` HTTP range
istekleriyle okunur. Rapor taranan commit'e ve dosya hash'lerine (LFS sha256) bağlıdır.

2. aşama: **M5 – Ağırlık farkı** (base modelle karşılaştırma).

## Geliştirme

```bash
pip install -e ".[ml,dev]"
pytest
```

## Lisans

Apache-2.0. Bkz. [LICENSE](LICENSE).
