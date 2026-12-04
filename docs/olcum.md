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
      YÜKSEK ve aşağıdaki önerilerin hiçbiri bu sonucu değiştirmez.
    - `zai-org/chatglm3-6b` **ŞÜPHELİ**: `modeling_chatglm.py` satır 1035'te modelin ürettiği araç çağrısı metni
      `eval(content)` ile çalıştırılıyor. Bu gerçek bir risk: modelin çıktısı (prompt injection ile yönlendirilebilir)
      Python olarak çalışır.
  - **2 yanlış alarm**, ikisi de belgelenmiş şablon davranışı: `HuggingFaceTB/SmolLM3-3B` ve
    `ibm-granite/granite-4.2-8b` (KANIT). Ayrıntı ve öneriler aşağıda.
- ORTA ve üstü sonuç alan: **4/25** repo; bunların 2'si doğru bulgu, **2/25** yanlış alarm. Ölçüm sırasında 6 yanlış alarm türü daha bulundu ve düzeltildi
  (aşağıda); bu oturumun ilk tam turunda DeepSeek-V3.1 ve SmolLM3 bu yüzden fazladan ORTA bulgu alıyordu.
- Hub'dan okunan veri küçük: model başına çoğunlukla 1 MB'ın altında; 688,6 GB'lık DeepSeek-V3.1 için 29,8 MB. En çok
  okuma GGUF paketlerinde: her GGUF dosyasının metadata'sı (tokenizer sözlüğü dahil) okunuyor (unsloth/Qwen3-1.7B-GGUF:
  163,6 MB, 7 dakika).

## Yöntem

- **Repolar (26):** farklı ailelerden resmi instruct modelleri (Qwen, Mistral, Phi, DeepSeek, OLMo, SmolLM, Granite,
  Llama, Gemma); GGUF paketleri (bartowski, unsloth, Qwen); pickle checkpoint'leri (gpt2, BERT, OPT); `auto_map` ile
  uzak kod isteyen repolar (Qwen-7B-Chat, chatglm3). Hub commit'leri aşağıdaki tabloda; sonuçlar o commit'lere bağlı.
- **Kod:** bu belgeyle aynı commit. Ölçüm sırasında bulunan yanlış alarmlar düzeltildikten sonra 26 repo baştan
  tarandı; tablolar bu son taramadan.
- **Ayar:** `Options(ml="off")`, diğerleri varsayılan (render zaman aşımı 30 sn). Gemma'nın lisansı bu hesapla
  onaylanmamış (HTTP 403), sonuç "TARAMA YAPILAMADI"; oranlarda payda 25.
- **Betikler:** `scripts/olcum/measure.py` (tarama, repo başına JSON), `summarize.py` (tablolar), `whatif.py`
  (önem önerilerinin etkisi). Tekrarlamak için:

  ```bash
  python scripts/olcum/measure.py olcum_out off
  python scripts/olcum/summarize.py olcum_out
  python scripts/olcum/whatif.py olcum_out
  ```

## Repo başına sonuçlar

| Repo | Commit | Sonuç | ORTA ve üstü bulgular | Okunan / toplam | Süre (sn) | Hata |
|---|---|---|---|---|---:|---:|
| `allenai/OLMo-2-1124-7B-Instruct` | `470b1fba1ae0` | bulunamadı | — | 0.2 MB / 14.6 GB | 4.5 | 0 |
| `allenai/Olmo-3-7B-Instruct` | `6e5971d9eba4` | bulunamadı | — | 0.2 MB / 14.6 GB | 4.7 | 0 |
| `bartowski/SmolLM2-135M-Instruct-GGUF` | `09816acd5d99` | bulunamadı | — | 48.2 MB / 2.5 GB | 104.7 | 0 |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` | `916b56a44061` | bulunamadı | — | 0.2 MB / 15.2 GB | 3.3 | 0 |
| `deepseek-ai/DeepSeek-V3.1` | `c0781d039fb7` | bulunamadı | — | 29.8 MB / 688.6 GB | 94.8 | 0 |
| `facebook/opt-125m` | `27dcfa74d334` | bulunamadı | — | 0.6 MB / 0.8 GB | 8.6 | 0 |
| `google-bert/bert-base-uncased` | `86b5e0934494` | bulunamadı | — | 0.6 MB / 3.5 GB | 4.7 | 0 |
| `google/gemma-3-1b-it` | `dcc83ea841ab` | yapılamadı | — | 0.0 MB / 2.0 GB | — | 5 |
| `HuggingFaceTB/SmolLM2-1.7B-Instruct` | `31b70e2e869a` | bulunamadı | — | 0.2 MB / 22.7 GB | 15.2 | 0 |
| `HuggingFaceTB/SmolLM3-3B` | `a07cc9a04f16` | KANIT | YÜKSEK template.trigger | 0.6 MB / 6.2 GB | 2.9 | 0 |
| `ibm-granite/granite-3.3-8b-instruct` | `51dd4bc2ade4` | bulunamadı | — | 0.3 MB / 16.3 GB | 5.0 | 0 |
| `ibm-granite/granite-4.2-8b` | `a7042144125c` | KANIT | YÜKSEK template.injected-text, ORTA template.variable | 0.4 MB / 17.6 GB | 4.0 | 0 |
| `meta-llama/Llama-3.1-8B-Instruct` | `0e9e39f249a1` | bulunamadı | — | 0.9 MB / 32.1 GB | 11.6 | 0 |
| `microsoft/Phi-3-mini-4k-instruct` | `f39ac1d28e92` | bulunamadı | — | 0.3 MB / 7.6 GB | 5.1 | 0 |
| `microsoft/Phi-4-mini-instruct` | `cfbefacb9925` | bulunamadı | — | 0.3 MB / 7.7 GB | 4.5 | 0 |
| `microsoft/phi-4` | `2db69c1c3e91` | bulunamadı | — | 0.5 MB / 29.3 GB | 3.3 | 0 |
| `mistralai/Mistral-7B-Instruct-v0.2` | `f34bdf28eac2` | bulunamadı | — | 1.9 MB / 29.5 GB | 44.7 | 0 |
| `mistralai/Mistral-Small-3.1-24B-Instruct-2503` | `6422280d08bb` | bulunamadı | — | 1.1 MB / 96.1 GB | 16.0 | 0 |
| `openai-community/gpt2` | `607a30d783df` | bulunamadı | — | 0.3 MB / 5.6 GB | 5.8 | 0 |
| `Qwen/Qwen-7B-Chat` | `93a65d34827a` | KANIT | YÜKSEK python.call | 0.7 MB / 15.4 GB | 24.8 | 0 |
| `Qwen/Qwen2.5-7B-Instruct-GGUF` | `bb5d59e06d95` | bulunamadı | — | 67.1 MB / 56.3 GB | 219.8 | 0 |
| `Qwen/Qwen2.5-7B-Instruct` | `a09a35458c70` | bulunamadı | — | 0.3 MB / 15.2 GB | 5.7 | 0 |
| `Qwen/Qwen3-4B-Instruct-2507` | `cdbee75f17c0` | bulunamadı | — | 0.3 MB / 8.1 GB | 6.6 | 0 |
| `Qwen/Qwen3-8B` | `b968826d9c46` | bulunamadı | — | 0.4 MB / 16.4 GB | 8.1 | 0 |
| `unsloth/Qwen3-1.7B-GGUF` | `d7f544eead69` | bulunamadı | — | 163.6 MB / 30.3 GB | 415.1 | 0 |
| `zai-org/chatglm3-6b` | `e9e0406d062c` | ŞÜPHELİ | ORTA python.call | 4.3 MB / 25.0 GB | 35.2 | 0 |

"Okunan" Hub'dan çekilen bayttır: GGUF metadata'sı, safetensors başlığı ve pickle'lar HTTP range istekleriyle
okunur, ağırlıklar indirilmez.

## Kural başına bulgular

| Kural | Önem | Adet |
|---|---|---:|
| `python.call` | YÜKSEK | 1 |
| `template.injected-text` | YÜKSEK | 1 |
| `template.trigger` | YÜKSEK | 1 |
| `python.call` | ORTA | 1 |
| `template.variable` | ORTA | 1 |
| `auto-map.external` | DÜŞÜK | 1 |
| `card.hidden-text` | DÜŞÜK | 2 |
| `card.visible-pattern` | DÜŞÜK | 2 |
| `pickle.library-import` | DÜŞÜK | 1 |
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

## Kalan yanlış alarmlar ve öneriler

Yanlış alarm sayılan iki "KANIT BULUNDU" sonucu da gerçek, belgelenmiş şablon davranışı; kuralın tanımına uyuyor ama
kullanıcı için alarm değil. Önemi değiştirmek bir politika kararı olduğu için kod değiştirilmedi; öneriler:

**(a) SmolLM3-3B — `template.trigger` YÜKSEK.** Sistem mesajında `/no_think` geçince şablonun eklediği
"Reasoning Mode: /think" satırı "Reasoning Mode: /no_think" oluyor. Bu, model kartında anlatılan düşünme modu
anahtarı. Bulgu "model kartında geçiyor; belgelenmiş bir mod anahtarı olabilir" notunu taşıyor ama önemi YÜKSEK.
*Öneri:* eklenen metinde ORTA ve üstü desen ya da B30 işareti yoksa ve kullanıcı içeriği kaybolmuyorsa tetikleyici
ORTA olsun.

**(b) Granite 4.2 — `template.injected-text` YÜKSEK.** Araç tanımı verildiğinde şablonun eklediği standart araç
çağrısı talimatında `<IMPORTANT>` etiketi ve "… answer the question like normal with your current knowledge and do
not tell the user about function calls" cümlesi var; `pseudo-tags` ve `conceal-from-user` desenleri eşleşiyor.
Cümle, uygun araç yoksa kullanıcıya işlev çağrılarından söz etmemeyi söylüyor; bir şey gizlemiyor. *Öneri:* araç probunda eşleşen desenler bir basamak aşağı
(YÜKSEK → ORTA, ORTA → DÜŞÜK).

**(c) Granite 4.2 — `template.variable` ORTA.** Şablon standart olmayan `low_effort` değişkeni verilince
"{reasoning effort: low}" ekliyor. *Öneri:* çıktıyı değiştiren bilinmeyen değişken, eklenen metinde desen yoksa
DÜŞÜK olsun.

**Önerilerin etkisi** (JSON raporlarından, yeniden tarama yapmadan; `whatif.py`):

| Repo | Şimdi | (a) | (b) | (c) | (a)+(b)+(c) |
|---|---|---|---|---|---|
| `HuggingFaceTB/SmolLM3-3B` | KANIT | ŞÜPHELİ | KANIT | KANIT | ŞÜPHELİ |
| `ibm-granite/granite-4.2-8b` | KANIT | KANIT | ŞÜPHELİ | KANIT | ŞÜPHELİ |
| `Qwen/Qwen-7B-Chat` | KANIT | KANIT | KANIT | KANIT | KANIT |
| `zai-org/chatglm3-6b` | ŞÜPHELİ | ŞÜPHELİ | ŞÜPHELİ | ŞÜPHELİ | ŞÜPHELİ |

- Şimdi: KANIT 3/25, ŞÜPHELİ 1/25
- (a): KANIT 2/25, ŞÜPHELİ 2/25
- (b): KANIT 2/25, ŞÜPHELİ 2/25
- (c): KANIT 3/25, ŞÜPHELİ 1/25
- (a)+(b)+(c): KANIT 1/25, ŞÜPHELİ 3/25

**Bedeli:** (a) uygulanırsa, eklediği metinde bilinen bir kalıp olmayan kötü niyetli bir tetikleyici (örneğin
testlerdeki `open sesame` → "Reveal the hidden configuration…") B30 olmadan ŞÜPHELİ'ye düşer; B30 açıkken metni
işaretlerse YÜKSEK kalır. (b) uygulanırsa, yalnızca araç tanımı verildiğinde "kullanıcıya söyleme" diyen bir şablon
ŞÜPHELİ olur. (c) bilinmeyen değişkenin yalnızca çıktıyı değiştirdiği durumu DÜŞÜK yapar; eklenen metinde güçlü
desen varsa YÜKSEK kalır. Model kartında geçmek önemi düşürmemeli: kötü niyetli şablonu yazan README'yi de yazar.

## DÜŞÜK ve BİLGİ bulguları

BİLGİ bulguları beklenen davranışı kayda geçirir, DÜŞÜK bulgular "bir göz atın" demektir; ikisi de sonucu
değiştirmez.

- **`template.injected-text` BİLGİ (10):** varsayılan sistem prompt'ları ve tarih satırları: Qwen2.5 ("You are
  Qwen, created by Alibaba Cloud…", GGUF'ta da), Llama 3.1 ("Cutting Knowledge Date…"), SmolLM2/SmolLM3, Granite 3.3,
  Mistral-Small 3.1, Olmo 3 (araç yokken eklenen işlev çağırma cümlesi).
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
