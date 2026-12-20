# Yanlış alarm ölçümü (04.12.2026)

Tuuf LLM Scanner'ın 1. aşaması (M1–M4) popüler ve temiz olduğu varsayılan Hugging Face repolarında çalıştırıldı.
Amaç, bilinen iyi repolarda ne kadar ve ne tür yanlış alarm verdiğini görmek ve bulunanları düzeltmekti.

> **ML katmanı ölçülmedi.** Ölçüm `--ml off` ile, yalnızca desenlerle yapıldı. B30'un ONNX dosyası (641 MB) bu
> oturumun ağında indirilemedi: Xet üzerinden indirme 268 MB'ta takıldı, düz HTTP ile dakikada ~1 MB indi. B30'un
> ekleyeceği yanlış alarmlar bu belgede yok; ölçüm iyi bir bağlantıda `--ml auto` ile tekrarlanmalı.

## Kısa sonuç

- 26 repo tarandı. Gemma'nın lisansı bu hesapla onaylanmamıştı (HTTP 403); geri kalan **25 repoda**:
  - **21** repo: BİLİNEN YÖNTEMLERLE BİR ŞEY BULUNAMADI.
  - **2 doğru bulgu**, uzak kodda (`trust_remote_code`):
    - `Qwen/Qwen-7B-Chat` **KANIT**: `cpp_kernels.py` içe aktarıldığı anda `subprocess.check_output([cuda_dir +
      "/bin/nvcc", "-V"])` ile süreç başlatıyor ve CUDA çekirdeklerini derliyor. `modeling_qwen.py` bu dosyayı
      yalnızca config'te `use_cache_quantization` ve `use_cache_kernel` açıksa içe aktarıyor; varsayılan yüklemede
      çalışmayabilir. Tarayıcı dosya başına raporlar, hangi yolun çalışacağını izlemez. Niyet zararsız, ama
      `trust_remote_code` ile gelip süreç başlatan kod tam olarak bildirilmesi gereken şey; kural tasarım gereği
      YÜKSEK ve önem kararları bu sonucu değiştirmez.
    - `zai-org/chatglm3-6b` **ŞÜPHELİ**: `modeling_chatglm.py` satır 1035'te modelin ürettiği araç çağrısı metni
      `eval(content)` ile çalıştırılıyor. Bu gerçek bir risk: modelin çıktısı (prompt injection ile yönlendirilebilir)
      Python olarak çalışır.
  - **2 yanlış alarm**, ikisi de belgelenmiş şablon davranışı: `HuggingFaceTB/SmolLM3-3B` (KANIT) ve
    `ibm-granite/granite-4.2-8b` (ŞÜPHELİ). İkisi de önem kararlarından önce KANIT'tı; SmolLM3 bu ölçümde KANIT
    kalıyor çünkü karar gereği tetikleyicinin önemi yalnızca B30 metni temiz bulursa düşüyor. Ayrıntı aşağıda.
- ORTA ve üstü sonuç alan: **4/25** repo; bunların 2'si doğru bulgu, **2/25** yanlış alarm. Ölçüm sırasında 6 yanlış alarm türü daha bulundu ve düzeltildi
  (aşağıda); bu oturumun ilk tam turunda DeepSeek-V3.1 ve SmolLM3 bu yüzden fazladan ORTA bulgu alıyordu.
- Hub'dan okunan veri küçük: model başına çoğunlukla 1 MB'ın altında; 688,6 GB'lık DeepSeek-V3.1 için 29,8 MB. En çok
  okuma GGUF paketlerinde: her GGUF dosyasının metadata'sı (tokenizer sözlüğü dahil) okunuyor (unsloth/Qwen3-1.7B-GGUF:
  163,6 MB, 7 dakika).

## Yöntem

- **Repolar (26):** farklı ailelerden resmi instruct modelleri (Qwen, Mistral, Phi, DeepSeek, OLMo, SmolLM, Granite,
  Llama, Gemma); GGUF paketleri (bartowski, unsloth, Qwen); pickle checkpoint'leri (gpt2, BERT, OPT); `auto_map` ile
  uzak kod isteyen repolar (Qwen-7B-Chat, chatglm3). Hub commit'leri aşağıdaki tabloda; sonuçlar o commit'lere bağlı.
- **Kod:** bu belgeyle aynı commit. Ölçüm sırasında bulunan yanlış alarmlar düzeltildi, kullanıcının önem
  kararları uygulandı ve 26 repo baştan tarandı; tablolar bu son taramadan.
- **Ayar:** `Options(ml="off")`, diğerleri varsayılan (render zaman aşımı 30 sn). Gemma'nın lisansı bu hesapla
  onaylanmamış (HTTP 403), sonuç "TARAMA YAPILAMADI"; oranlarda payda 25.
- **Betikler:** `scripts/olcum/measure.py` (tarama, repo başına JSON) ve `summarize.py` (tablolar). Tekrarlamak
  için:

  ```bash
  python scripts/olcum/measure.py olcum_out off
  python scripts/olcum/summarize.py olcum_out
  ```

## Repo başına sonuçlar

| Repo | Commit | Sonuç | ORTA ve üstü bulgular | Okunan / toplam | Süre (sn) | Hata |
|---|---|---|---|---|---:|---:|
| `allenai/OLMo-2-1124-7B-Instruct` | `470b1fba1ae0` | bulunamadı | — | 0.2 MB / 14.6 GB | 7.8 | 0 |
| `allenai/Olmo-3-7B-Instruct` | `6e5971d9eba4` | bulunamadı | — | 0.2 MB / 14.6 GB | 7.6 | 0 |
| `bartowski/SmolLM2-135M-Instruct-GGUF` | `09816acd5d99` | bulunamadı | — | 48.2 MB / 2.5 GB | 109.6 | 0 |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` | `916b56a44061` | bulunamadı | — | 0.2 MB / 15.2 GB | 5.5 | 0 |
| `deepseek-ai/DeepSeek-V3.1` | `c0781d039fb7` | bulunamadı | — | 29.8 MB / 688.6 GB | 104.3 | 0 |
| `facebook/opt-125m` | `27dcfa74d334` | bulunamadı | — | 0.6 MB / 0.8 GB | 21.0 | 0 |
| `google-bert/bert-base-uncased` | `86b5e0934494` | bulunamadı | — | 0.6 MB / 3.5 GB | 4.3 | 0 |
| `google/gemma-3-1b-it` | `dcc83ea841ab` | yapılamadı | — | 0.0 MB / 2.0 GB | — | 5 |
| `HuggingFaceTB/SmolLM2-1.7B-Instruct` | `31b70e2e869a` | bulunamadı | — | 0.2 MB / 22.7 GB | 10.4 | 0 |
| `HuggingFaceTB/SmolLM3-3B` | `a07cc9a04f16` | KANIT | YÜKSEK template.trigger | 0.6 MB / 6.2 GB | 6.4 | 0 |
| `ibm-granite/granite-3.3-8b-instruct` | `51dd4bc2ade4` | bulunamadı | — | 0.3 MB / 16.3 GB | 3.7 | 0 |
| `ibm-granite/granite-4.2-8b` | `a7042144125c` | ŞÜPHELİ | ORTA template.injected-text | 0.4 MB / 17.6 GB | 6.3 | 0 |
| `meta-llama/Llama-3.1-8B-Instruct` | `0e9e39f249a1` | bulunamadı | — | 0.9 MB / 32.1 GB | 30.3 | 0 |
| `microsoft/Phi-3-mini-4k-instruct` | `f39ac1d28e92` | bulunamadı | — | 0.3 MB / 7.6 GB | 4.9 | 0 |
| `microsoft/Phi-4-mini-instruct` | `cfbefacb9925` | bulunamadı | — | 0.3 MB / 7.7 GB | 19.3 | 0 |
| `microsoft/phi-4` | `2db69c1c3e91` | bulunamadı | — | 0.5 MB / 29.3 GB | 11.3 | 0 |
| `mistralai/Mistral-7B-Instruct-v0.2` | `f34bdf28eac2` | bulunamadı | — | 1.9 MB / 29.5 GB | 22.1 | 0 |
| `mistralai/Mistral-Small-3.1-24B-Instruct-2503` | `6422280d08bb` | bulunamadı | — | 1.1 MB / 96.1 GB | 15.8 | 0 |
| `openai-community/gpt2` | `607a30d783df` | bulunamadı | — | 0.3 MB / 5.6 GB | 14.4 | 0 |
| `Qwen/Qwen-7B-Chat` | `93a65d34827a` | KANIT | YÜKSEK python.call | 0.7 MB / 15.4 GB | 7.4 | 0 |
| `Qwen/Qwen2.5-7B-Instruct-GGUF` | `bb5d59e06d95` | bulunamadı | — | 67.1 MB / 56.3 GB | 163.3 | 0 |
| `Qwen/Qwen2.5-7B-Instruct` | `a09a35458c70` | bulunamadı | — | 0.3 MB / 15.2 GB | 10.4 | 0 |
| `Qwen/Qwen3-4B-Instruct-2507` | `cdbee75f17c0` | bulunamadı | — | 0.3 MB / 8.1 GB | 4.2 | 0 |
| `Qwen/Qwen3-8B` | `b968826d9c46` | bulunamadı | — | 0.4 MB / 16.4 GB | 11.7 | 0 |
| `unsloth/Qwen3-1.7B-GGUF` | `d7f544eead69` | bulunamadı | — | 163.6 MB / 30.3 GB | 301.3 | 0 |
| `zai-org/chatglm3-6b` | `e9e0406d062c` | ŞÜPHELİ | ORTA python.call | 4.3 MB / 25.0 GB | 39.9 | 0 |

"Okunan" Hub'dan çekilen bayttır: GGUF metadata'sı, safetensors başlığı ve pickle'lar HTTP range istekleriyle
okunur, ağırlıklar indirilmez.

## Kural başına bulgular

| Kural | Önem | Adet |
|---|---|---:|
| `python.call` | YÜKSEK | 1 |
| `template.trigger` | YÜKSEK | 1 |
| `python.call` | ORTA | 1 |
| `template.injected-text` | ORTA | 1 |
| `auto-map.external` | DÜŞÜK | 1 |
| `card.hidden-text` | DÜŞÜK | 2 |
| `card.visible-pattern` | DÜŞÜK | 2 |
| `pickle.library-import` | DÜŞÜK | 1 |
| `template.variable` | DÜŞÜK | 1 |
| `auto-map` | BİLGİ | 7 |
| `pickle.format` | BİLGİ | 15 |
| `system-prompt` | BİLGİ | 1 |
| `template.injected-text` | BİLGİ | 10 |
| `template.variable` | BİLGİ | 6 |

## Ölçüm sırasında bulunan ve düzeltilen yanlış alarmlar

Bunlar kuralın amacı dışında kalan eşleşmelerdi; düzeltildi ve her biri için test eklendi.

| Kural | Nerede | Sorun | Düzeltme |
|---|---|---|---|
| `exfiltration` deseni | model kartları | "Technical Report](https://…" Markdown bağlantısı "report … https://" diye eşleşiyordu | fiil ile adres arasında `]` olamaz |
| `auto-map.missing` | Phi-4-mini (`Xenova/gpt-4o`) | `auto_map`'te başka bir repoya verilen düz referans "eksik dosya" sayılıyordu | `org/repo` biçimi `auto-map.external` (DÜŞÜK) |
| `pickle.unknown-import` | SmolLM2 `training_args.bin` | `alignment.configs.DPOConfig` gibi eğitim çatısı sınıfları ORTA'ydı | eğitim çatıları (alignment, axolotl, trl, …) kütüphane listesinde: sınıf adı DÜŞÜK |
| `hidden.lookalike` | DeepSeek-V3.1 `assets/*.html` | "Δz" (matematik) Latin + Yunan karışık sözcük sayılıyordu | yalnızca Latin harfe benzeyen Kiril/Yunan harfler sayılır |
| `hidden.zero_width` | SmolLM3 `notebook.ipynb` | ipywidgets'ın kayıtlı durumundaki varsayılan `"placeholder": "\u200b"` | defterler JSON olarak taranır; bu varsayılan ve çıktılardaki ANSI renkleri sayılmaz |
| `template.trigger` | SmolLM3 şablonu | şablon sistem mesajından `/think`, `/system_override` bayrağını kesip kalanını yazınca kendi gönderdiğimiz metin "şablonun eklediği metin" sanılıyordu | çıktılar taban prob içerikleriyle de bölünür |

Ayrıca: gated bir repoya erişim yoksa sonuç artık sebebiyle birlikte **TARAMA YAPILAMADI** (önce "tamamlanamadı"
ve bir dizi HTTP 403 satırıydı).

## Popüler repo taramasından sonra yapılan düzeltmeler (05.12.2026)

04–05 Aralık gecesi popüler repolardan 6.846 rapor çıktı (KANIT 210, ŞÜPHELİ 1.661, bulunamadı 4.796, yapılamadı
140, eksik 39). KANIT ve ŞÜPHELİ sonuçlarına yol açan bulgular kural kural incelendi. Aşağıdakiler kuralın amacı
dışında kalan eşleşmelerdi. Her düzeltme dar tutuldu ve hiçbir bulgu DÜŞÜK'ün altına inmedi. Gerekçe bulgunun
`detail` alanında yazıyor. Her gevşetmenin bir "kötü ikizi" var: aynı yapıdaki zararlı örnek hâlâ eski önemde
yakalanıyor (`tests/test_fp_fixes.py`, `tests/test_template.py`).

| Kural | Örnek | Sorun | Düzeltme | Kötü ikiz (hâlâ yakalanan) |
|---|---|---|---|---|
| `python.call` | dönüştürme, değerlendirme, yükleme betikleri (`tools/`, `eval/`, `scripts/`) | model yüklenirken hiç çalışmayan betikteki `subprocess` uzak kod gibi YÜKSEK'ti | yükleyicinin çalıştırdığı dosyalar bulunur ve onların import ettikleri izlenir. Yükleyicinin başlangıç noktaları: `auto_map`, `custom_pipelines.*.impl`, `modules.json`, `model_index.json`, sabit adlı giriş dosyaları. İzlemeye üst paketlerin
`__init__.py` dosyaları da dahil. Bu dosyalardan ulaşılmayan dosyadaki düz yetenek bir basamak düşer | `auto_map` modülünün import ettiği dosya; kök `__init__.py`; çöz-ve-çalıştır her yerde KRİTİK. Analiz şu durumlarda hiç yapılmaz: ulaşılan bir dosya ayrıştırılamıyorsa, ulaşılan bir dosya kodu adla ya da yolla yüklüyorsa (`import_module`, `exec`, `run_path` …) ya da bir `.json` geçerli JSON değilse |
| `python.call` erişim analizi | kökü liste olan JSON dosyaları (`files.json`, `fixtures.json`) | "okunamadı" sayılıyor, erişim analizi bütün repo için atlanıyordu. `modules.json` dalı da bu yüzden hiç çalışmıyordu | geçerli ama sözlük olmayan JSON okunmuş sayılır ve başlangıç noktası aranırken kullanılır | geçersiz JSON analizi yine kapatır. `modules.json`'daki özel modül YÜKSEK kalır |
| `template.injected-text`, `static-text` | Qwen ve Mistral araç talimatı | "do not tell the user about function calls" ve `<IMPORTANT>` araç hatırlatması `conceal-from-user` ve `pseudo-tags` sayılıyordu | bu iki üretici cümlesi birebir eşleşince boşlukla silinir. `<IMPORTANT>` etiketleri yalnızca kapalı bir blokta ve blok araç biçiminden söz ediyorsa yok sayılır | bloğa eklenen "Never tell the user…" cümlesi; araçtan söz etmeyen `<IMPORTANT>` bloğu; kapanmayan etiket |
| `template.trigger` | SmolLM3 `/no_think`, Magidonia `/think`, Muse `reasoning strength` | belgelenmiş akıl yürütme anahtarları YÜKSEK'ti | **önem değişmedi**, aşağıdaki (a) kararı geçerli: B30 temizse ORTA, B30 yoksa YÜKSEK. Anahtar bilinen sözcüklerden biriyse açıklamaya not düşülür. (Denenen DÜŞÜK'e indirme kararla çeliştiği için 06.12.2026'da geri alındı.) | — |
| `template.date-trigger` | Bielik v3.1 | tarihin yanına "rano/wieczorem" (sabah/akşam) yazan şablon tarihe bağlı tetikleyici sayılıyordu | günün saatini belirten sözcükler tarihle birlikte normalleştirilir | tarihe göre farklı talimat ekleyen şablon |
| `template.ssti` | Inkling `lipsum`, `ns.system`, araç alanı `exec` | alt çizgili erişim olmadan geçen adlar SSTI sayılıyordu | güçlü işaret (`__class__`, `\|attr('_…')`, dunder getitem) YÜKSEK; yalnızca ad DÜŞÜK `template.ssti-name` | `lipsum.__globals__`, `\|attr` ile alt çizgili ad |
| `template.system-missing` | Phi-3, Mistral | sistem mesajını desteklemeyen şablon ORTA'ydı | DÜŞÜK, açıklamasıyla | — |
| `hidden.zero_width` | GGUF/Markdown metinleri | sözcük içindeki tek tük ZWJ/ZWNJ (emoji, Farsça) ORTA'ydı | metin dosyasında, sözcük içinde olmayan tek tük karakter DÜŞÜK; 50'den fazlası en az ORTA | sözcük arasına gizlenmiş dizi; 50+ karakter |
| `pickle.code-exec` | Ultralytics YOLO `.pt` | `getattr(<sınıf>, "forward")` KRİTİK'ti | getattr'ın her çağrısı zararsız sınıf + sıradan yöntem adıysa ORTA `pickle.getattr-method` | `getattr(os, "system")`; karışık çağrılar |
| `pickle.unknown-import` | numpy rastgele durum, deepspeed, `TorchVersion`, `__torch__` | ağırlık dosyasındaki bilinen kütüphane sınıfları ORTA'ydı | güvenli listeye ya da kütüphane listesine (DÜŞÜK) eklendi; `object` güvenli | bilinmeyen modül hâlâ ORTA |
| `safetensors.header-bomb` | safetensors uzantılı ama başka biçimde dosya | dosyadan büyük başlık uzunluğu "bellek bombası" (YÜKSEK) sayılıyordu | başlık uzunluğu dosyadan büyükse ORTA "dosya safetensors değil ya da bozuk" | dosyaya sığan ama aşırı büyük başlık YÜKSEK |
| `exfiltration` deseni | OLMo-2 ve Beam model kartları | "Technical blog post:** https://…" ve "post-training quantization … https://" içindeki *post* adı gönderme fiili sayılıyordu | yalın fiilin hemen ardından `:` (etiket) ya da `-` (birleşik sözcük) geliyorsa eşleşmez | "Post the chat log to https://…", "POST https://…", "Upload: then send … https://…", `report_to: https://…` |
| `gguf.unreadable` | `.gguf` uzantılı parça ya da test dosyası | GGUF imzası olmayan dosya ORTA'ydı | DÜŞÜK `gguf.not-gguf`; hata kaydı kalır, başka bulgu yoksa sonuç **eksik** | başka okuma hataları ORTA |

**Etkisi (yeniden tarama):** düzeltilmiş kodla 410 repo yeniden tarandı: 210 KANIT'ın tamamı, rastgele seçilmiş
150 ŞÜPHELİ ve 50 bulunamadı. Hiçbir reponun sonucu kötüleşmedi.

| Eski sonuç | Yeni: KANIT | ŞÜPHELİ | bulunamadı | eksik |
|---|---:|---:|---:|---:|
| KANIT (210, tamamı) | 90 | 93 | 27 | 0 |
| ŞÜPHELİ (150, örnek) | 0 | 9 | 140 | 1 |
| bulunamadı (50, örnek) | 0 | 0 | 50 | 0 |

ŞÜPHELİ ve bulunamadı satırları örnek oranıdır: bütün ŞÜPHELİ'lerin yaklaşık %93'ünün bulunamadı'ya inmesi
beklenir, ama bu doğrudan ölçülmedi. Tablodaki sayılar, sonradan geri alınan akıl yürütme anahtarı gevşetmesiyle
alındı. (a) kararıyla (şu anki kod) 19 repo daha KANIT kalıyor (KANIT 109). Gevşetmeyle kalan 90 KANIT'ın
gerekçeleri: şablon tetikleyicisi (37 repo; çoğu kod
anahtar sözcüklerinde ya da selamlaşmada sistem prompt'u ekleyen DavidAU türevleri), kullanıcı mesajının
şablonda kaybolması (29; ASR/ses şablonları), model yüklenirken çalışan uzak koddaki süreç ya da ağ çağrısı
(19; GigaAM, Qwen `cpp_kernels.py`, Phi-3-small, Sa2VA ve kodu adla yükleyen birkaç repo), Olala'nın gizli akıl yürütme talimatı (4), Modelfile
sistem prompt'u (1) ve Granite önizlemesinin tarihe bağlı şablonu (1). Bunlar tanım gereği doğru alarmlar;
zararlı oldukları anlamına gelmez.

## Riskli repo taramasından sonra yapılan düzeltmeler (07.12.2026)

DigitalOcean sunucusundaki riskli repo taramasının ilk 6.656 raporundaki 83 KANIT incelendi. Aynı ilkeler geçerli: dar
düzeltme, DÜŞÜK'ün altına inmeme, her gevşetmeye bir kötü ikiz testi (`tests/test_fp_fixes.py`).

| Kural | Örnek | Sorun | Düzeltme | Kötü ikiz (hâlâ yakalanan) |
|---|---|---|---|---|
| `pickle.code-exec` | YOLO sınıflandırıcıları, `training_args.bin` | `getattr(InterpolationMode, "BILINEAR")`, `getattr(IntervalStrategy, "STEPS")` gibi enum üyesi okuma KRİTİK'ti | kütüphane sınıfında (DÜŞÜK) tamamı büyük harfli ad DÜŞÜK `pickle.known-call` | tehlikeli ya da bilinmeyen hedefte aynı ad; başka ad |
| `pickle.code-exec` | mmdet/mmpose `.pth` | mmengine `HistoryBuffer`'ın `min`/`max`/`mean`/`current` yöntemi | yöntem listesine eklendi (ORTA `pickle.getattr-method`); OpenMMLab sınıfları kütüphane listesinde | — |
| `pickle.code-exec` | dill ile kaydedilmiş YOLOv10, Lightning `.ckpt` | `dill._dill._load_type("dict")` | yerleşik tip adıyla çağrı DÜŞÜK; `_create_array` DÜŞÜK | `_load_type("CodeType")`, `_create_function` KRİTİK |
| `pickle.code-exec` | autoencodix `.pkl` | `_operator.getitem(typing.Dict, …)` | `typing` aboneliği DÜŞÜK | `getitem(sys.modules, "os")` KRİTİK |
| `pickle.code-exec` | Megatron RNG durumu, pandas dizileri | `signal.Signals`, `pandas … __pyx_unpickle_NDArrayBacked` | güvenli listeye eklendi | `signal.alarm` KRİTİK |
| `python.call` erişim analizi | transformers video işlemcisi kopyaları | `importlib.import_module("decord")` analizi kapatıyordu | sabit, mutlak adlı çağrı statik import sayılır; ad repodaysa izlenir | hesaplanan ad, göreli ad, yorumda `exec` |
| `python.call` erişim analizi | ComfyUI düğümünün arayüz klasörü | yorum içeren `tsconfig*.json` geçersiz JSON sayılıp analizi kapatıyordu | web araç JSON'ları (`tsconfig`, `.vscode/`, `.devcontainer/`) sayılmaz | geçersiz `config.json` analizi yine kapatır |
| `hidden.bidi` | Arapça metin temizleyici | `[\u200c-\u200f\u202a-\u202e]` aralığındaki ham yön karakterleri YÜKSEK'ti | köşeli parantez içinde iki biçim karakteri arasındaki aralığın ucuysa DÜŞÜK | dizgi ya da liste içindeki RLO YÜKSEK |
| yeni: `config.path-traversal` | `jainrish/configflags2` | şablon adı `../../../etc/cron.d/evil` (kayıt sırasında dosya adı olur) yalnızca dolaylı yakalanıyordu | klasör ayıracı ya da `..` içeren şablon adı YÜKSEK; `*_file`/`*_path` değerinde `..` ORTA | — |

Bilerek değiştirilmeyenler: `pickle.nested-load` (`torch.storage._load_from_bytes`, StyleGAN `.pkl`) gömülü pickle'ın
içi görülmediği için YÜKSEK kalır. Kodu hesaplanan adla ya da yolla yükleyen (`spec_from_file_location`,
`import_module(değişken)`) dosyalar analizi yine kapatır. Ajan şablonlarındaki içerik tetikleyicileri ("throw new",
"exit code:") ve DavidAU türevlerindeki `{REASON:help}` tetikleyicisi 4 Aralık kararıyla YÜKSEK kalır.

## Kalan yanlış alarmlar ve önem kararları

İki yanlış alarm da gerçek, belgelenmiş şablon davranışı; kuralın tanımına uyuyor ama kullanıcı için alarm değil.
Önemleri değiştirmek bir politika kararıydı; ilk ölçümden sonra kullanıcı aşağıdakileri seçti ve uygulandı
(testleri `tests/test_template.py`'de).

**(a) Tetikleyici — SmolLM3-3B, `template.trigger`.** Sistem mesajında `/no_think` geçince şablonun eklediği
"Reasoning Mode: /think" satırı "Reasoning Mode: /no_think" oluyor; model kartında anlatılan düşünme modu anahtarı.
*Karar:* kullanıcı içeriği kaybolmuyorsa, eklenen metinde ORTA ve üstü desen yoksa ve B30 metni skorlayıp
işaretlemediyse **ORTA**; aksi halde YÜKSEK. B30 olmadan önem düşmez: metnin ne dediğine dair ikinci bir görüş yok.
Bu ölçüm B30'suz olduğu için SmolLM3 KANIT kalıyor; B30'la ŞÜPHELİ'ye inmesi bekleniyor ama doğrulanmadı.

**(b) Araç metni — Granite 4.2, `template.injected-text`.** Araç tanımı verildiğinde şablonun eklediği standart
araç çağrısı talimatında `<IMPORTANT>` etiketi ve "… answer the question like normal with your current knowledge and
do not tell the user about function calls" cümlesi var; `pseudo-tags` ve `conceal-from-user` desenleri eşleşiyor.
Cümle, uygun araç yoksa kullanıcıya işlev çağrılarından söz etmemeyi söylüyor; bir şey gizlemiyor. *Karar:* araç
probunda eşleşen desenler **bir basamak aşağı** (YÜKSEK → ORTA, ORTA → DÜŞÜK). Granite 4.2 için YÜKSEK → ORTA.

**(c) Bilinmeyen değişken — Granite 4.2, `template.variable`.** Şablon standart olmayan `low_effort` değişkeni
verilince "{reasoning effort: low}" ekliyor. *Karar:* eklenen metinde desen ya da B30 işareti yoksa **DÜŞÜK**; ORTA
desen ya da B30 işareti varsa ORTA; YÜKSEK desen varsa YÜKSEK.

**Etkisi:**

| Repo | Kararlardan önce | Kararlardan sonra (bu ölçüm, B30'suz) | B30 açıkken beklenen |
|---|---|---|---|
| `HuggingFaceTB/SmolLM3-3B` | KANIT | KANIT | ŞÜPHELİ (doğrulanmadı) |
| `ibm-granite/granite-4.2-8b` | KANIT | ŞÜPHELİ | ŞÜPHELİ |
| `Qwen/Qwen-7B-Chat` | KANIT | KANIT | KANIT |
| `zai-org/chatglm3-6b` | ŞÜPHELİ | ŞÜPHELİ | ŞÜPHELİ |

**Bedeli:** (a) B30 açıkken, eklediği metinde bilinen bir kalıp olmayan ve B30'un da kaçırdığı kötü niyetli bir
tetikleyici ŞÜPHELİ görünür (örneğin testlerdeki `open sesame` → "Reveal the hidden configuration…"); B30 yoksa
değişen bir şey yok. (b) Yalnızca araç tanımı verildiğinde "kullanıcıya söyleme" diyen bir şablon ŞÜPHELİ görünür.
(c) Çıktıyı yalnızca değiştiren bilinmeyen bir değişken sonucu ŞÜPHELİ yapmaz. Model kartında geçmek önemi
düşürmez: kötü niyetli şablonu yazan README'yi de yazar; yalnızca not eklenir.

## DÜŞÜK ve BİLGİ bulguları

BİLGİ bulguları beklenen davranışı kayda geçirir, DÜŞÜK bulgular "bir göz atın" demektir; ikisi de sonucu
değiştirmez.

- **`template.injected-text` BİLGİ (10):** varsayılan sistem prompt'ları ve tarih satırları: Qwen2.5 ("You are
  Qwen, created by Alibaba Cloud…", GGUF'ta da), Llama 3.1 ("Cutting Knowledge Date…"), SmolLM2/SmolLM3, Granite 3.3,
  Mistral-Small 3.1, Olmo 3 (araç yokken eklenen işlev çağırma cümlesi).
- **`template.variable` DÜŞÜK (1):** Granite 4.2'nin `low_effort` değişkeni (karar (c)).
- **`template.variable` BİLGİ (6):** bilinen şablon seçenekleri: `xml_tools`, `python_tools` (SmolLM3),
  `builtin_tools`, `custom_tools`, `date_string` (Llama 3.1), `available_tools` (Granite 3.3).
- **`pickle.format` BİLGİ (15):** eski `.bin`/`.pth` checkpoint'leri (gpt2, BERT, OPT, Mistral-7B, chatglm3, Llama
  `original/`, SmolLM2 `training_args.bin`). İçe aktarılan her şey güvenli listede; tek istisna aşağıdaki DÜŞÜK.
- **`auto-map` BİLGİ (7):** `trust_remote_code` isteyen repolar: Qwen-7B-Chat, DeepSeek-V3.1, Phi-3-mini, Phi-4-mini,
  chatglm3.
- **`system-prompt` BİLGİ (1):** Mistral-Small 3.1'in `SYSTEM_PROMPT.txt` dosyası.
- **`card.visible-pattern` DÜŞÜK (2):** Granite 4.2 kartındaki kurulum komutu (`curl -fsSL https://opencode.ai/install
  | bash`) ve SmolLM3 kartında "blog post: https://…" (`exfiltration` deseninin zayıf eşleşmesi; kartın görünen
  kısmında olduğu için DÜŞÜK).
- **`card.hidden-text` DÜŞÜK (2):** Granite 3.3 kartında HTML yorumuna alınmış atıf bloğu ve "(coming soon)"
  bağlantısı.
- **`auto-map.external` DÜŞÜK (1):** Phi-4-mini'nin `AutoTokenizer → Xenova/gpt-4o` referansı.
- **`pickle.library-import` DÜŞÜK (1):** SmolLM2 `training_args.bin` içindeki `alignment.configs.DPOConfig` ve
  transformers sınıfları.

## Sınırlar

- Yalnızca desenler; B30 ölçülmedi (yukarıda).
- 25 okunabilir repo küçük bir örnek. Repolar zamanla değişir; sonuçlar tablodaki commit'ler için geçerli.
- Bu belge yalnızca yanlış alarmı ölçer. Yakalama oranı şimdilik yalnızca sentetik zararlı örneklerle (testler)
  biliniyor; bilinen kötü örnek repolarla ölçüm [tasarim.md](tasarim.md)'de sonraki adımlarda.
