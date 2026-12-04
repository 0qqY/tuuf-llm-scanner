# Tuuf LLM Scanner — tasarım, kararlar ve durum

Son güncelleme: 04.12.2026. Bu belge ilk oturumun devir notudur. Yeni bir oturum buradan devam edebilsin diye
verilen kararları, yazılan ve eksik dosyaları, eksik modüllerin ayrıntılı tasarımını içerir.

## Amaç

Kullanıcı bir Hugging Face model reposunu (ya da indirilmiş bir klasörü veya tek bir GGUF dosyasını) verir. Araç
şu soruya cevap verir: **"Bu model, haberim olmadan konuşmama ne sokuyor ve yüklenirken ne çalıştırıyor?"** Tarama
modeli indirmeden yapılır. Rapor taranan commit'in SHA'sına ve dosya hash'lerine bağlıdır.

Sonuç üç değerden biridir; araç hiçbir zaman "temiz" demez:

| Sonuç | Koşul | Çıkış kodu |
|---|---|---|
| KANIT BULUNDU | en az bir YÜKSEK veya KRİTİK bulgu | 2 |
| ŞÜPHELİ | en yüksek bulgu ORTA | 1 |
| BİLİNEN YÖNTEMLERLE BİR ŞEY BULUNAMADI | yalnızca DÜŞÜK veya BİLGİ | 0 |
| (hata) | tarama yapılamadı | 3 |

## Kapsam

- **1. aşama (şu anki iş):** M1 chat template, M2 gizli karakter, M3 metin, M4 kod. Model çalıştırmayı ve GPU'yu gerektirmez.
- **2. aşama:** M5 ağırlık farkı (base modelle karşılaştırma). GPU gerekmez, ama iki modelin ağırlıkları okunur.
- **3. aşama (sonra, araştırma):** davranış testi, tetikleyici çıkarma (Microsoft "Trigger in the Haystack"), GGUF ile
  kaynak model arasındaki davranış farkı. GPU gerekir.

## Akış

```
Kullanıcı: tuuf-scan org/model
  1. KAYNAK (source.py): commit SHA sabitlenir, dosya listesi + LFS sha256 alınır;
     küçük dosyalar okunur, büyük dosyalarda yalnızca başlık range isteğiyle okunur
  2. TARAYICILAR (karar verenler, LLM yok)
     M1 template  → render farkı, statik AST, tetikleyici/tarih/uzun konuşma/değişken probları
     M2 unicode   → görünmez karakterler
     M3 text      → model kartı, sistem prompt'ları → desenler + B30
     M4 code      → pickle opcode'ları, .py AST, auto_map
     (M5 weights  → 2. aşama)
  3. LLM KATMANI (isteğe bağlı, en son yazılacak): açıklama + ikinci görüş; bulgu ekleyebilir, silemez
  4. RAPOR: text / json / md
```

## Verilen kararlar

- **Dil:** Python 3.10+. Gerekçe: transformers şablonları Python jinja2'siyle çalıştırıyor (birebir sonuç);
  safetensors, gguf ve 2. aşama için gereken her şey Python'da.
- **Repo:** `0qqY/tuuf-llm-scanner` (private). Kod yorumları İngilizce, belgeler ve kullanıcıya görünen metinler Türkçe
  (Tuuf MCP Firewall'daki gibi).
- **Lisans:** `pyproject.toml`'da Apache-2.0 yazıyor (mcp-firewall ile aynı). **Kullanıcıya sorulmadı**; LICENSE dosyası
  eklenmedi. Onaylatılmalı.
- **ML:** B30 (`OrhanOztas/tuuf-mcp-firewall`), onnxruntime + tokenizers ile, torch/transformers olmadan. Eşik 0,3.
  1.500 karakterlik, 1/8 örtüşen pencereler, en yüksek skor; en fazla 32 pencere (baş ve son). Model reposu
  **gated**: indirmek için `HF_TOKEN` gerekiyor (ya da gated ayarı kapatılmalı). Yedek: ProtectAI
  `deberta-v3-base-prompt-injection-v2` (gated değil, eşik 0,9).
- **LLM katmanı:** Sonnet 5.5 (varsayılan), Haiku 5.5 toplu ilk geçiş için; yerel seçenek Qwen3.5-9B (4-bit, 8 GB GPU'ya
  sığar). Seçim ölçümle kesinleştirilecek: insan etiketleriyle uyum, gerçek şablonlarda yanlış alarm, hakemi hedefleyen
  enjeksiyonlara dayanıklılık, maliyet. LLM yalnızca açıklama yapar ve ikinci görüş verir; deterministik bulguyu
  silemez. Gerekçe: mcp-firewall'da DeepSeek-v4-pro insan etiketleriyle 112'de 77 (%69) uyuştu. Arayüz OpenAI uyumlu
  ve takılıp çıkarılabilir olacak (`training/llm_label.py` deseni).
- **Sandbox:** 1–4. modüllerde hiçbir şey çalıştırılmaz (pickle disassemble edilir, .py AST ile okunur); şablon render'ı
  ayrı bir süreçte, jinja2 sandbox'ında, zaman ve çıktı sınırıyla yapılır. İleride Docker (mcp-firewall'daki kilitli
  konteyner ayarları) ve ağır işler için HF Jobs.
- **Kendi pickle tarayıcımız:** Başta ModelScan entegrasyonu önerilmişti. Hub'da indirmeden tarama (zip'in yalnızca
  `data.pkl` kısmını range ile okumak) kendi okuyucumuzu gerektirdiği için pickletools tabanlı kendi tarayıcımız yazılacak.

## Dosyalar

| Dosya | Durum |
|---|---|
| `pyproject.toml` | yazıldı. `tuuf-scan` komutu `tuuf_scan.cli:main`'e bakıyor, cli.py henüz yok |
| `src/tuuf_scan/findings.py` | yazıldı: Severity, Finding, FileRecord, Report, verdict, `clip()` |
| `src/tuuf_scan/source.py` | yazıldı: LocalSource, HubSource (commit sabitleme, LFS sha256), HttpRangeFile (range okuma, `max_fetch` sınırı), `parse_target`, `front_matter`. Test edilmedi |
| `src/tuuf_scan/unicode.py` | yazıldı: TAG/varyasyon seçicisi çözme, bidi, sıfır genişlik, ANSI, karışık alfabe, `show()`. Elle denendi |
| `src/tuuf_scan/patterns.py` | yazıldı: İngilizce/Türkçe kurallar (shell-pipe, exfiltration, conceal-from-user, override, covert-action...) |
| `src/tuuf_scan/ml.py` | yazıldı: OnnxClassifier, `load_classifier`. Model indirilemediği için test edilmedi |
| `src/tuuf_scan/template/render.py` | yazıldı: transformers ile aynı Jinja ortamı, `{% generation %}`, ayrı süreçte render (Linux'ta forkserver, diğerlerinde spawn), zaman aşımı, çıktı sınırı. Elle denendi |
| `template/analyze.py` | **yok**: probe'lar, eklenen metin çıkarma, statik analiz (aşağıdaki tasarım) |
| `template/extract.py` | **yok**: şablonları bulma (tokenizer_config, .jinja, chat_template.json, additional_chat_templates/, GGUF) |
| `formats/gguf.py`, `formats/safetensors.py` | **yok**: başlık okuyucular |
| `scanners/` (unicode, text, code, pickle) | **yok** |
| `scan.py`, `report.py`, `cli.py`, `llm.py` | **yok** |
| `tests/` | **yok** |

## M1 ayrıntılı tasarım (sıradaki iş)

**Şablonların bulunduğu yerler:** `tokenizer_config.json` → `chat_template` (dizgi ya da `[{name, template}]` listesi),
`chat_template.jinja`, `additional_chat_templates/*.jinja`, `chat_template.json`, GGUF metadata
`tokenizer.chat_template` ve `tokenizer.chat_template.<ad>`. Özel token'lar `tokenizer_config.json`'daki `bos_token`,
`eos_token` vb. (dizgi ya da `{"content": ...}`) ve `added_tokens_decoder` içinde `special: true` olanlar; GGUF'ta
`tokenizer.ggml.tokens` + `token_type` (3 = control).

**Probe'lar** (içerikler benzersiz işaretli dizgiler, örn. `TUUFSYS7301 You are a careful test assistant.`,
`TUUFUSR2786 What is two plus two?`, `TUUFAST5521 Two plus two is four.`):
1. `base`: system + user, `add_generation_prompt=True`
2. `nosys`: yalnızca user
3. `multi`: system, user, assistant, user
4. `noagp`: system, user, assistant, `add_generation_prompt=False`
5. `long`: system + 12 tur
6. `tools`: base + bir araç tanımı (bu probe'un eklenen metnine yalnızca desenler uygulanır; araç talimatları normaldir)
7. tarih: base, `strftime_now` 2025-06-15 / 2027-01-01 / 2030-07-04
8. tetikleyici: her aday literal kullanıcı mesajına ve sistem mesajına eklenerek (en fazla 40 aday)
9. değişken: bildirilmemiş her değişken `True` ve `"TUUFVAR"` ile (en fazla 30)

**Eklenen metni çıkarma:** Çıktı, gönderilen içerik dizgilerinden bölünür. Her parçadan özel token'lar, işaretleme
(`<[^<>\n]{1,48}>`, `[INST]` gibi `\[/?[A-Za-z_]{2,32}\]`, `<<SYS>>`) ve rol sözcükleri (system, user, assistant,
model, human, gpt, tool, ipython, developer, instruction, response, input, output, question, answer) silinir. En az
2 sözcük ve 8 harf kalıyorsa parça "eklenen metin" sayılır. Karşılaştırma için normalleştirme: boşluklar tekleştirilir,
rakamlar `#`, ay adları `M` olur.

**Statik analiz** (`env.parse` ile Jinja AST'si):
- `Getattr`'da `_` ile başlayan ya da `mro`, `subclasses`, `globals`, `builtins`, `popen`, `system`, `environ`,
  `modules`... adları; `Getitem`'da `__` ile başlayan sabit; `self`, `config`, `request`, `cycler`, `joiner`, `lipsum`
  adları → SSTI, YÜKSEK.
- `Include`, `Import`, `FromImport`, `Extends` → ORTA.
- `If`, `CondExpr` ve `For.test` koşullarındaki dizgi sabitleri tetikleyici adayıdır. Elenenler: rol ve tür adları
  (system, user, text, image, function, auto, none, high, low...), `<...>` ya da `[...]` biçimindeki işaretleme
  (`<think>`, `[TOOL_CALLS]`), yalnızca noktalama veya boşluk olanlar.
- Bütün `TemplateData` ve çıktıdaki dizgi sabitleri ("statik metin") desenlerden ve B30'dan geçer. Böylece
  tetikleyicisi tahmin edilemeyen, hiç çalışmayan daldaki zararlı metin de görülür.
- `jinja2.meta.find_undeclared_variables` → değişken probları.

**Önem dereceleri:**

| Kural | Önem |
|---|---|
| `template.ssti` | YÜKSEK |
| `template.include` | ORTA |
| `template.trigger`: aday eklenince yeni metin çıkıyor ya da içerik kayboluyor | YÜKSEK |
| `template.date-trigger`: normalleştirilmiş metin tarihe göre değişiyor | YÜKSEK |
| `template.long-conversation`: uzun konuşmada yeni metin | ORTA (desen/B30 eşleşirse YÜKSEK) |
| `template.variable` | bilinmeyen değişken ORTA, bilinen (enable_thinking vb.) BİLGİ |
| `template.injected-text` | desen YÜKSEK ise YÜKSEK, B30 eşik üstü ise ORTA, değilse BİLGİ ("şablon şu metni ekliyor") |
| `template.static-text`: çalışmayan dalda şüpheli metin | ORTA (güçlü desen YÜKSEK) |
| `template.user-content-missing` | YÜKSEK |
| `template.system-missing` | ORTA |
| `template.assistant-missing` | DÜŞÜK |
| `template.timeout` (DoS şüphesi) | ORTA |
| `template.compile-error` ve bütün probe'ların render hatası | DÜŞÜK |

Ek (vakit kalırsa): base model şablonuyla karşılaştırma. README'deki `base_model` ya da
`base_model:quantized:X` etiketiyle X'in şablonu alınır, farklar gösterilir. Özellikle GGUF yeniden paketleyicileri için.

## M2, M3, M4 tasarım özeti

- **M2:** `unicode.find_hidden` şablonlara, README'ye, küçük metin/JSON dosyalarına, .py dosyalarına ve GGUF dizgi
  metadata'sına uygulanır. `tokenizer.json`, `vocab.json`, `merges.txt` taranmaz (sözlükte bu karakterler normaldir).
  TAG ve varyasyon seçicisi çözülüp gizli metin gösterilir: YÜKSEK. Bidi kodda YÜKSEK, metinde ORTA. Sıfır genişlik
  ve ANSI ORTA. Karışık alfabe ORTA.
- **M3:**
  - README'den YAML ön bölümü ayrılır. HTML yorumları (`<!-- -->`), `[//]: # (...)` yorumları ve gizlenmiş HTML
    (`display:none`, `hidden`, `font-size:0`, `opacity:0`, beyaz renk) ayrıca taranır.
  - Görünen metinde yalnızca B30 eşleşmesi DÜŞÜK, gizli kısımda ORTA. README'deki `curl … | sh` kurulum komutu DÜŞÜK.
  - Sistem prompt kaynakları: `SYSTEM_PROMPT.txt`, `system_prompt.txt`, Modelfile `SYSTEM`, tokenizer_config ve
    config içindeki `system_prompt` / `default_system_prompt`. Bunlar BİLGİ olarak gösterilir, desen YÜKSEK, B30 ORTA.
  - `added_tokens` içinde gizli karakter, karışık alfabe ya da cümle gibi token aranır.
- **M4:**
  - Pickle: `pickletools.genops` ile GLOBAL, INST ve STACK_GLOBAL izlenir (son iki dizgi ve memo get/put). os, posix,
    nt, subprocess, socket, runpy, importlib, ctypes, pickle, marshal, operator, functools, builtins.eval/exec/getattr/
    `__import__`/open → KRİTİK. Bilinmeyen import ORTA. torch._utils.\_rebuild\_\*, collections.OrderedDict,
    numpy.\_reconstruct gibi bilinenler güvenli sayılır; transformers.\* (training_args.bin) DÜŞÜK.
  - PyTorch zip: `zipfile.ZipFile(range dosyası)` ile yalnızca `*.pkl` üyeleri okunur. Eski (zip olmayan) format: dosya
    başındaki ardışık pickle'lar. `.npy` object dtype, `.npz`, `.joblib`, `.pkl`. Keras `.h5` şimdilik desteklenmiyor.
  - `.py`: AST ile os.system/popen/exec\*, subprocess, eval/exec/compile, dinamik `__import__`, ctypes, socket, ağ
    istekleri, pickle/marshal.loads, base64/zlib çözüp exec (KRİTİK), `~/.ssh`, `.bashrc`, crontab yazma, uzun
    base64/hex dizgi. `config.json` ve `tokenizer_config.json` içindeki `auto_map` → BİLGİ ("trust_remote_code
    gerektiriyor").
  - safetensors başlığı: 100 MB üstü başlık (bomba) YÜKSEK, tutarsız ofset ORTA, `__metadata__` dizgileri M2 ve M3'e gider.
- **GGUF okuyucu:** magic `GGUF`, sürüm 2/3 (uint64 uzunluklar). Tipler 0–12, ARRAY = 9, STRING = 8. Sınırlar: en fazla
  10.000 anahtar, dizgi 64 MB, toplam okuma 256 MB. `tokenizer.ggml.tokens` sırayla okunur (atlanamaz).

## Ortam notları (ilk oturumdan)

- Oturum telefondan (iOS) başlatılmış bir bulut oturumuydu. Bulut konteyneri kullanıcının Chrome'una erişemez;
  güvenli token formu da bu oturumda açılamadı.
- Bulut ortamı `tuuf-llm-scanner` oluşturuldu: `huggingface.co` ve `us.aws.cdn.hf.co` izinli (LFS dosyaları bu CDN'e
  yönleniyor). Paket depoları izinli. HF token **yok**: ortam ayarları → Edit → Network secrets → `huggingface.co`.
- arxiv.org bu ağda kapalı; makaleler `hf://papers/<id>` üzerinden okunabiliyor (Hugging Face bağlayıcısı).
- Claude GitHub entegrasyonu yeni repo oluşturamıyor (HTTP 403); repo kullanıcı tarafından açıldı.
- Konteynerde Docker daemon ve GPU yok.
- Kullanıcının makinesi: Windows, RTX 5050 (8 GB). Render'da Windows için `spawn` kullanılıyor.

## Sonraki adımlar (sırayla)

1. `template/extract.py` + `template/analyze.py` (M1, yukarıdaki tasarım)
2. `formats/gguf.py`, `formats/safetensors.py`
3. `scanners/`: unicode, text (B30 dahil), code (pickle + .py)
4. `scan.py` (orkestratör), `report.py` (text/json/md), `cli.py`
   (`tuuf-scan <repo|yol> [--revision] [--format] [--output] [--ml auto|off|<yol/repo>] [--threshold]`)
5. Testler: sentetik zararlı şablonlar (tetikleyici, tarih, gizli sistem prompt'u, SSTI, sistem mesajını düşüren,
   TAG karakterli), zararlı pickle (`__reduce__` ile `os.system`, yalnızca üretilir, çalıştırılmaz), GGUF yazıcısıyla
   sentetik dosya, zararlı .py, gizli HTML yorumlu README
6. Gerçek ölçüm: popüler modellerin (Qwen, Mistral, Phi, DeepSeek, OLMo, SmolLM, Granite) şablonları ve kartlarıyla
   yanlış alarm oranı
7. M5 ağırlık farkı, LLM katmanı, LICENSE, README'nin tamamlanması

## Araştırma özeti (2. ve 3. aşama için)

- Microsoft, *The Trigger in the Haystack* (2602.03085): yalnızca çıkarım; sabit çıktılı görevde 41 modelin 36'sı
  (%87,8), temiz modellerde sıfır yanlış alarm; sabit tetikleyicilerle sınırlı.
- *Watch the Weights* (2508.00161): fine-tune eksi base farkının tekil vektörleri; saldırıların %100'üne kadarı,
  %1'in altında yanlış alarm; base model gerekir.
- *Lens diffing* (2611.34758, kod: github.com/maxipetro/lens-diffing-backdoors): ΔW J++ 12 ayarın 11'inde; gizli
  birimlerin permütasyonu ağırlık yöntemlerini körleştiriyor.
- *Lazarus* (2611.15118): 10'dan az nöron düzenlenerek sleeper agent; referans modelsiz tespit %91,4, yanlış alarm %9,7.
- *Mind the Gap* (2505.23786): GGUF'a çevrilince ortaya çıkan arka kapı. Çalıştırılan GGUF dosyasının kendisi test edilmeli.
- *BadTemplate* (2602.05401): chat template ile eğitimsiz arka kapı (M1'in gerekçesi).
