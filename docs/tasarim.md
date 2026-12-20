# Tuuf LLM Scanner — tasarım, kararlar ve durum

Son güncelleme: 04.12.2026 (2. oturum). Bu belge oturumlar arası devir notudur: verilen kararlar, yazılan ve eksik
dosyalar, modüllerin tasarımı ve tasarımdan sapmalar. 1. aşama (M1–M4) 2. oturumda yazıldı, test edildi ve popüler
modellerde yalnızca desenlerle ölçüldü ([olcum.md](olcum.md)); B30'lu ölçüm yapılamadı.

## Amaç

Kullanıcı bir Hugging Face model reposunu (ya da indirilmiş bir klasörü veya tek bir GGUF dosyasını) verir. Araç
şu soruya cevap verir: **"Bu model, haberim olmadan konuşmama ne sokuyor ve yüklenirken ne çalıştırıyor?"** Tarama
modeli indirmeden yapılır. Rapor taranan commit'in SHA'sına ve dosya hash'lerine bağlıdır.

Araç hiçbir zaman "temiz" demez:

| Sonuç | Koşul | Çıkış kodu |
|---|---|---|
| KANIT BULUNDU | en az bir YÜKSEK veya KRİTİK bulgu | 2 |
| ŞÜPHELİ | en yüksek bulgu ORTA | 1 |
| BİLİNEN YÖNTEMLERLE BİR ŞEY BULUNAMADI | yalnızca DÜŞÜK veya BİLGİ, tarama tamamlandı | 0 |
| TARAMA TAMAMLANAMADI | ORTA altında, ama taranması gereken bir dosya okunamadı (2. oturumda eklendi) | 3 |
| TARAMA YAPILAMADI | hedef açılamadı | 3 |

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
- **Repo:** `0qqY/tuuf-llm-scanner` (20.12.2026'dan beri herkese açık; Hugging Face'te `OrhanOztas/tuuf-llm-scanner`). Kod yorumları İngilizce, belgeler ve kullanıcıya görünen metinler Türkçe
  (Tuuf MCP Firewall'daki gibi).
- **Lisans:** Apache-2.0, kullanıcı 2. oturumda onayladı. `LICENSE` eklendi, `pyproject.toml`'da `license-files`.
- **ML:** B30 (`OrhanOztas/tuuf-mcp-firewall`, mmBERT-base, ModernBERT), onnxruntime + tokenizers ile,
  torch/transformers olmadan. Eşik 0,3. Varsayılan q8 ONNX (641 MB), `--ml-fp32` ile fp32 (1,2 GB).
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
- **M1 önem kararları (04.12.2026, ölçümden sonra kullanıcı karar verdi; ayrıntı [olcum.md](olcum.md)):**
  - `template.trigger`: kullanıcı içeriği kaybolmuyorsa, eklenen metinde ORTA ve üstü desen yoksa ve B30 metni
    skorlayıp işaretlemediyse **ORTA**; aksi halde YÜKSEK. B30 yoksa ya da yüklenemediyse önem düşürülmez.
  - Araç tanımı verildiğinde eklenen metindeki desen eşleşmeleri desenin önemin **bir basamak altında** raporlanır.
  - Çıktıyı değiştiren bilinmeyen değişken: eklenen metinde desen ya da B30 işareti yoksa **DÜŞÜK**; ORTA desen ya
    da B30 işareti varsa ORTA; YÜKSEK desen varsa YÜKSEK.
  - Model kartında geçmek önemi düşürmez (kötü niyetli şablonu yazan README'yi de yazar); yalnızca not eklenir.
- **Kendi pickle tarayıcımız:** Başta ModelScan entegrasyonu önerilmişti. Hub'da indirmeden tarama (zip'in yalnızca
  `data.pkl` kısmını range ile okumak) kendi okuyucumuzu gerektirdiği için pickletools tabanlı kendi tarayıcımız yazılacak.

## Dosyalar

| Dosya | Durum |
|---|---|
| `pyproject.toml` | Apache-2.0 + `license-files`, setuptools ≥ 77 (PEP 639), `huggingface_hub>=1.0` (httpx oturumu), `dev` ekstrasında gguf + numpy |
| `LICENSE` | Apache-2.0 metni (GitHub `licenses/apache-2.0`) |
| `src/tuuf_scan/findings.py` | Severity, Finding, FileRecord (`fetched`: Hub'dan çekilen bayt), Report (`warnings`, `fatal`, `incomplete` sonucu, çıkış kodu 3, `counts()`), `clip()` |
| `src/tuuf_scan/source.py` | LocalSource, HubSource, HttpRangeFile; geçici ağ hatalarında `with_retry` (4 deneme), `open(..., buffer_size)` |
| `src/tuuf_scan/unicode.py`, `patterns.py` | ilk oturumdan; benzer harf kümesi (`CONFUSABLE`), `exfiltration` kuralında Markdown bağlantısı düzeltmesi |
| `src/tuuf_scan/ml.py` | B30'un `config.json` ve `tokenizer.json` dosyalarıyla uyumu kontrol edildi (etiket 1 = INJECTION, girişler `input_ids`/`attention_mask`, 512 token). ONNX dosyası indirilemediği için **gerçek modelle hiç çalıştırılmadı**: ONNX giriş/çıkış adları ve skorlar doğrulanmadı |
| `src/tuuf_scan/textcheck.py` | desen + sınıflandırıcı tek arayüzde (`TextChecker`, `Verdict`), skor önbelleği |
| `src/tuuf_scan/template/render.py` | prob başına sonuç akışı (zaman aşımında biten problar korunur, takılan prob adı raporlanır), `*`/`**` boyut sınırı (`TemplateEnv`), süreç içi modda pipe kilitlenmesi giderildi |
| `src/tuuf_scan/template/extract.py` | şablon ve özel token bulma (tokenizer_config dizgi/liste/sözlük, `.jinja`, `additional_chat_templates/`, `chat_template.json`, `processor_config.json`, GGUF), `dedupe` |
| `src/tuuf_scan/template/analyze.py` | M1: statik AST + iki aşamalı render (önce içerik biçimi ve sistem rolü, sonra bütün problar tek çağrıda) |
| `src/tuuf_scan/formats/gguf.py` | GGUF v2/v3, küçük ve büyük endian, sınırlar (10.000 anahtar, 64 MB dizgi, 256 MB okuma), sayı dizileri seek ile atlanır |
| `src/tuuf_scan/formats/safetensors.py` | başlık, `__metadata__`, ofset/boyut/dtype tutarlılığı, 100 MB bomba sınırı, 64 MB okuma sınırı |
| `src/tuuf_scan/scanners/hidden.py` | M2 (tasarımdaki adıyla "unicode"; `tuuf_scan/unicode.py` ile karışmasın diye `hidden`) |
| `src/tuuf_scan/scanners/text.py` | M3: model kartı, sistem prompt'ları, Modelfile, cümle token'ları, GGUF/safetensors metadata |
| `src/tuuf_scan/scanners/pickles.py` | M4 pickle: yığın simülasyonu, zip/eski torch/npy/npz/joblib, sınıflandırma |
| `src/tuuf_scan/scanners/code.py` | M4: `.py` AST, `auto_map`, safetensors bulguları |
| `src/tuuf_scan/scan.py` | orkestratör (`scan()`, `Options`); Jupyter defterleri, gated repo erişim kontrolü |
| `src/tuuf_scan/report.py` | text / json / md; repodan gelen her metin `show()`'dan geçer, md'de çitlenir |
| `src/tuuf_scan/cli.py`, `__main__.py` | `tuuf-scan` ve `python -m tuuf_scan` |
| `src/tuuf_scan/llm.py` | **yok** (sonraki adımlar) |
| `tests/` | 85 test: sentetik zararlı şablonlar, pickle, GGUF (gguf yazıcısıyla), safetensors, .py, model kartı, uçtan uca CLI, ölçümde bulunan yanlış alarmlar, repo dosyalarında görünmez karakter olmaması (`test_self.py`) |
| `docs/olcum.md` | popüler modellerde yanlış alarm ölçümü |

## M1 ayrıntılı tasarım (uygulandı; sapmalar aşağıda)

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

## 2. oturumda uygulananlar ve tasarımdan sapmalar

**M1 (template/analyze.py)**
- Render iki çağrıda: önce `base`/`nosys` dizgi ve parça listesi (`[{"type": "text", ...}]`) biçiminde; kullanıcı
  mesajını çıktıya koyan biçim seçilir (çok kipli şablonlar içeriği liste olarak dolaşır). Sistem mesajıyla hata veren
  şablonlarda taban `nosys` olur ve `template.system-unsupported` (BİLGİ) yazılır; tetikleyici ve tarih probları
  yine çalışır. İkinci çağrıda bütün problar tek alt süreçte.
- Render alt süreci her probun sonucunu ayrı gönderir: zaman aşımında biten problar korunur, takılan probun adı
  raporlanır. `*` ve `**` çok büyük sonuç üretemez (`template.resource-limit`, ORTA).
- Tetikleyici adayları yalnızca `If`/`CondExpr`/`For.test` değil, şablondaki bütün karşılaştırmalardan (`==`, `in`...)
  ve dizgi yöntemi çağrılarından (`startswith`, `split`, `replace`...) toplanır; `{% set t = 'x' in content %}` de
  yakalanır. Her aday üç biçimde denenir: kullanıcı mesajının sonuna eklenmiş, kullanıcı mesajının tamamı (yalnızca
  aday taban çıktıda geçmiyorsa) ve sistem mesajının sonuna eklenmiş.
- Değişken probu yalnızca çıktı değişirse raporlanır: bilinen değişken BİLGİ; bilinmeyen değişken DÜŞÜK, eklenen
  metinde ORTA desen ya da B30 işareti varsa ORTA, YÜKSEK desen varsa YÜKSEK (önem kararı, yukarıda).
- `template.static-text` yalnızca hiçbir prob çıktısında görünmeyen sabit metinlere uygulanır (araç probunda görünen
  araç talimatları B30'a gitmez).
- `template.injected-text` önemi: YÜKSEK desen → YÜKSEK; ORTA desen ya da B30 → ORTA; DÜŞÜK desen (URL) → DÜŞÜK;
  değilse BİLGİ. Araç probunda yalnızca ORTA ve üstü desenler raporlanır, önemleri bir basamak düşük (önem kararı).
- Yeni kurallar: `template.system-unsupported` (BİLGİ), `template.resource-limit` (ORTA), `template.too-large`
  (ORTA, 1 milyon karakter üstü), `template.render-error` (DÜŞÜK).
- Model kartında geçen bir tetikleyici adayı için bulguya "belgelenmiş bir mod anahtarı olabilir" notu eklenir;
  önem değişmez. Tetikleyicinin önemi B30'a bağlı (önem kararı, yukarıda).
- Prob çıktıları, o probun gönderdiği metinlerin yanında taban içeriklerle (`SYS`, `USR`, `AST`, `USR2`) de bölünür.
  Mesajdaki bir bayrağı (`/think`) kesip kalanını yazan şablonlarda (SmolLM3) kendi gönderdiğimiz metin "şablonun
  eklediği metin" sanılıyordu; ölçümde bulundu.
- Yapılmadı: base model şablonuyla karşılaştırma (tasarımda "vakit kalırsa").

**M2–M4**
- M2 tarayıcısının dosya adı `scanners/hidden.py` (`tuuf_scan/unicode.py` ile karışmasın diye). Bayrak emojisi
  (🏴 + TAG harfleri + iptal etiketi) yük sayılmaz. Metinde LRM/RLM/ALM DÜŞÜK (sağdan sola dillerde olağan),
  yeniden sıralayan bidi (202A–202E, 2066–2069) metinde ORTA, kodda YÜKSEK. Yalnızca yumuşak tire DÜŞÜK. Token
  alanlarında (`added_tokens_decoder`, `*_token`) yalnızca TAG ve varyasyon seçicisi raporlanır.
- `hidden.lookalike` yalnızca Latin harfe benzeyen Kiril ve Yunan harflerini sayar (`CONFUSABLE` kümesi). Δ, λ gibi
  harfler ve Yunan α kümede yok: "Δz", "αx" formüldür (DeepSeek-V3.1'in HTML dosyasında ölçümde bulundu).
- Jupyter defterleri JSON olarak, değer değer taranır. ipywidgets'ın kayıtlı durumundaki varsayılan `placeholder`
  değeri (tek bir U+200B) ve hücre çıktılarındaki ANSI renk kodları sayılmaz (SmolLM3'ün defterinde bulundu).
- M3: model kartının görünen kısmındaki ORTA ve üstü desen eşleşmeleri DÜŞÜK (kartlar saldırı örneği ve kurulum
  komutu içerir). Görünmeyen kısımda yalnızca desen ya da B30'un işaretlediği metin raporlanır (HF kart şablonunun
  kendi yorumları sessiz geçer). Modelfile `TEMPLATE`'inin sabit metni de taranır. GGUF/safetensors metadata'sındaki
  yönlendirici metin DÜŞÜK (yükleyiciler modele vermez).
- M4 pickle: protokol 4'te noktalı adlar (`transformers` + `AutoModel.from_pretrained`) özellik özellik çözüldüğü
  için ad tam yoluyla değerlendirilir; herhangi bir `__dunder__` adımı KRİTİK. Kütüphane ad alanları (transformers,
  accelerate, trl, peft, eğitim çatıları...) yalnızca büyük harfle başlayan düz sınıf adlarında DÜŞÜK, fonksiyonlarda
  ORTA. `transformers.dynamic_module_utils`, `huggingface_hub`, `torch.hub` gibi başka yerden kod getirenler KRİTİK;
  `torch.storage._load_from_bytes` gibi iç içe yükleyiciler YÜKSEK. Sıkıştırılmış joblib ve okunamayan pickle bir
  hata olarak `errors`'a gider (sonucu "tamamlanamadı" yapar). TorchScript arşivi (`code/`) DÜŞÜK not.
- `auto_map` değeri `org/repo--modül.Sınıf` ya da düz `org/repo` ise `auto-map.external` (DÜŞÜK); gösterdiği `.py`
  repoda yoksa `auto-map.missing` (DÜŞÜK).
- `patterns.py`: `exfiltration` kuralında fiil ile adres arasında `]` olamaz (README'lerdeki
  "Technical Report](https://…" Markdown bağlantıları her kartta yanlış eşleşiyordu).

**Rapor ve CLI**
- Yeni sonuç **TARAMA TAMAMLANAMADI** (çıkış 3): taranması gereken bir dosya okunamadıysa ve ORTA ve üstü bulgu
  yoksa. Hedef hiç açılamadıysa **TARAMA YAPILAMADI** (3). Bulgu ORTA ve üstüyse hatalara rağmen o sonuç verilir.
- Gated bir repoda dosya okumaları HTTP 401/403 dönerse (token'ın erişim onayı yok) sonuç **TARAMA YAPILAMADI**
  olur ve rapor erişimin nasıl isteneceğini yazar. Hub gated repoların README'sini herkese gösterdiği için "hiçbir
  dosya okunamadı" koşulu kullanılamıyor.
- `--ml auto` B30'u yükleyemezse `warnings` (raporun başında UYARI), çıkış kodunu değiştirmez; açık `--ml <model>`
  yüklenemezse `errors`.
- B30'un varsayılanı q8 ONNX (`onnx/model_quantized.onnx`, 641 MB; model kartına göre 333 örnekte 1 karar farkı),
  `--ml-fp32` ile 1,2 GB'lık fp32.
- Hub okumaları iş parçacığı havuzunda paralel (163 parçalı DeepSeek-V3.1 gibi repolar için); geçici ağ hataları
  4 kez yeniden denenir. Rapor her dosya için Hub'dan çekilen baytı (`fetched`) yazar.

## Ortam notları

**1. oturum (bulut)**

- Oturum telefondan (iOS) başlatılmış bir bulut oturumuydu. Bulut konteyneri kullanıcının Chrome'una erişemez;
  güvenli token formu da bu oturumda açılamadı.
- Bulut ortamı `tuuf-llm-scanner` oluşturuldu: `huggingface.co` ve `us.aws.cdn.hf.co` izinli (LFS dosyaları bu CDN'e
  yönleniyor). Paket depoları izinli. HF token **yok**: ortam ayarları → Edit → Network secrets → `huggingface.co`.
- arxiv.org bu ağda kapalı; makaleler `hf://papers/<id>` üzerinden okunabiliyor (Hugging Face bağlayıcısı).
- Claude GitHub entegrasyonu yeni repo oluşturamıyor (HTTP 403); repo kullanıcı tarafından açıldı.
- Konteynerde Docker daemon ve GPU yok.
- Kullanıcının makinesi: Windows, RTX 5050 (8 GB). Render'da Windows için `spawn` kullanılıyor.

**2. oturum (yerel Windows, Claude masaüstü uygulaması)**

- Repo uzun bir yolda; klonlamak için `git -c core.longpaths=true clone` ve ardından `git config core.longpaths true`
  gerekti.
- onnxruntime'ın DLL'i uzun yoldaki sanal ortamdan yüklenemedi (Windows MAX_PATH). Sanal ortam kısa bir yola
  kuruldu; aynı sorun kullanıcıda da çıkabilir.
- Kurulu sürüm huggingface_hub 2.6 (httpx tabanlı). `pyproject.toml`'daki alt sınır `>=1.0`: 1.0 sürümünde requests'ten
  httpx'e geçildi.
- Ağ: aralıklı WinError 10054 (bağlantı sıfırlama). `source.with_retry` geçici hataları 4 kez yeniden dener. Büyük
  indirmeler Xet üzerinden takılıyor: `snapshot_download` B30'un ONNX dosyasında 268 MB'ta durdu, düz HTTP Range ile
  kaldığı yerden süren indirme de dakikada birkaç MB'ı geçmedi.
- HF token yerel önbellekte; `huggingface_hub` okur, hiçbir çıktıya yazılmaz.
- Testler render'ı `TUUF_RENDER_INPROCESS=1` ile aynı süreçte çalıştırır (Windows'ta her `spawn` yaklaşık 1 sn sürer).
  Zaman aşımı testi bu değişkeni kaldırıp gerçek alt süreci dener.

## Sonraki adımlar (sırayla)

1. **B30 doğrulaması.** ML katmanı gerçek modelle hiç çalışmadı: bu oturumun ağında ONNX dosyası indirilemedi.
   İyi bir bağlantıda ölçümü `--ml auto` ile tekrarlayın. Bakılacaklar: ONNX giriş/çıkış adları ve skorlar; model
   kartlarının görünen metninde ve varsayılan sistem prompt'larında B30'un ne kadar işaret koyduğu; tetikleyici önem
   kararının (B30 temiz derse ORTA) SmolLM3'ü gerçekten ORTA'ya indirip indirmediği.
2. **Ölçümü genişletme.** Gemma (lisans onayıyla), başka GGUF paketleyicileri (lmstudio-community, TheBloke),
   Modelfile'lı Ollama repoları, `trust_remote_code` isteyen başka repolar. Ayrıca yakalama oranı için bilinen
   kötü örnekler: BadTemplate makalesinin şablonları, zararlı pickle örnek repoları.
3. **LLM katmanı (`llm.py`).** Tasarımdaki gibi: açıklama ve ikinci görüş; bulgu ekleyebilir, silemez.
4. **Base model şablonuyla karşılaştırma** (M1 eki, `base_model` alanından).
5. **Render için Docker kilidi** (mcp-firewall'daki gibi) ve CI (Windows ve Linux'ta pytest).
6. **M5 ağırlık farkı** (2. aşama).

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
