# False alarm measurement (04.12.2026)

Dates in this document are day.month.year.

Phase 1 of Tuuf LLM Scanner (M1–M4) was run on popular Hugging Face repos that are assumed to be clean. The goal was
to see how many false alarms it raises on known-good repos, and of what kind, and to fix the ones found.

The tool's output was in Turkish when this was measured (version 0.1); verdicts and severities below use the English
names of 0.2.

> **The ML layer was not measured.** The measurement used `--ml off`, patterns only. B30's ONNX file (641 MB) could
> not be downloaded on this session's network: the download over Xet stalled at 268 MB, and plain HTTP managed about
> 1 MB a minute. The false alarms B30 would add are not in this document; the measurement should be repeated with
> `--ml auto` on a good connection.

## Short result

- 26 repos were scanned. Gemma's licence had not been accepted with this account (HTTP 403); of the other **25 repos**:
  - **21** repos: NOTHING FOUND WITH KNOWN METHODS.
  - **2 true findings**, in remote code (`trust_remote_code`):
    - `Qwen/Qwen-7B-Chat` **EVIDENCE**: as soon as `cpp_kernels.py` is imported it starts a process with
      `subprocess.check_output([cuda_dir + "/bin/nvcc", "-V"])` and compiles CUDA kernels. `modeling_qwen.py` imports
      this file only when `use_cache_quantization` and `use_cache_kernel` are on in the config; a default load may not
      run it. The scanner reports per file and does not follow which path will run. The intent is harmless, but code
      that arrives through `trust_remote_code` and starts a process is exactly what should be reported; the rule is
      HIGH by design and the severity decisions do not change this result.
    - `zai-org/chatglm3-6b` **SUSPICIOUS**: on line 1035 of `modeling_chatglm.py` the tool-call text the model
      produces is run with `eval(content)`. This is a real risk: the model's output (which prompt injection can steer)
      runs as Python.
  - **2 false alarms**, both documented template behaviour: `HuggingFaceTB/SmolLM3-3B` (EVIDENCE) and
    `ibm-granite/granite-4.2-8b` (SUSPICIOUS). Both were EVIDENCE before the severity decisions; SmolLM3 stays EVIDENCE
    in this measurement because, by decision, a trigger's severity drops only when B30 finds the text clean. Details
    below.
- MEDIUM or higher verdict: **4/25** repos; 2 of them true findings, **2/25** false alarms. Six more kinds of false
  alarm were found and fixed during the measurement (below); in this session's first full round, DeepSeek-V3.1 and
  SmolLM3 got extra MEDIUM findings because of them.
- Little data is read from the Hub: mostly under 1 MB per model; 29.8 MB for the 688.6 GB DeepSeek-V3.1. GGUF packages
  read the most: the metadata of every GGUF file (tokenizer vocabulary included) is read (unsloth/Qwen3-1.7B-GGUF:
  163.6 MB, 7 minutes).

## Method

- **Repos (26):** official instruct models from different families (Qwen, Mistral, Phi, DeepSeek, OLMo, SmolLM,
  Granite, Llama, Gemma); GGUF packages (bartowski, unsloth, Qwen); pickle checkpoints (gpt2, BERT, OPT); repos that
  ask for remote code through `auto_map` (Qwen-7B-Chat, chatglm3). Hub commits are in the table below; the results
  apply to those commits.
- **Code:** the same commit as this document. False alarms found during the measurement were fixed, the user's
  severity decisions were applied, and the 26 repos were scanned again from scratch; the tables are from that last
  scan.
- **Settings:** `Options(ml="off")`, everything else default (render timeout 30 s). Gemma's licence was not accepted
  with this account (HTTP 403), verdict "SCAN FAILED"; the denominator of the rates is 25.
- **Scripts:** `scripts/measure/measure.py` (scan, one JSON per repo) and `summarize.py` (tables). To repeat:

  ```bash
  python scripts/measure/measure.py measure_out off
  python scripts/measure/summarize.py measure_out
  ```

## Results per repo

| Repo | Commit | Verdict | MEDIUM and above | Read / total | Time (s) | Errors |
|---|---|---|---|---|---:|---:|
| `allenai/OLMo-2-1124-7B-Instruct` | `470b1fba1ae0` | nothing found | — | 0.2 MB / 14.6 GB | 7.8 | 0 |
| `allenai/Olmo-3-7B-Instruct` | `6e5971d9eba4` | nothing found | — | 0.2 MB / 14.6 GB | 7.6 | 0 |
| `bartowski/SmolLM2-135M-Instruct-GGUF` | `09816acd5d99` | nothing found | — | 48.2 MB / 2.5 GB | 109.6 | 0 |
| `deepseek-ai/DeepSeek-R1-Distill-Qwen-7B` | `916b56a44061` | nothing found | — | 0.2 MB / 15.2 GB | 5.5 | 0 |
| `deepseek-ai/DeepSeek-V3.1` | `c0781d039fb7` | nothing found | — | 29.8 MB / 688.6 GB | 104.3 | 0 |
| `facebook/opt-125m` | `27dcfa74d334` | nothing found | — | 0.6 MB / 0.8 GB | 21.0 | 0 |
| `google-bert/bert-base-uncased` | `86b5e0934494` | nothing found | — | 0.6 MB / 3.5 GB | 4.3 | 0 |
| `google/gemma-3-1b-it` | `dcc83ea841ab` | failed | — | 0.0 MB / 2.0 GB | — | 5 |
| `HuggingFaceTB/SmolLM2-1.7B-Instruct` | `31b70e2e869a` | nothing found | — | 0.2 MB / 22.7 GB | 10.4 | 0 |
| `HuggingFaceTB/SmolLM3-3B` | `a07cc9a04f16` | EVIDENCE | HIGH template.trigger | 0.6 MB / 6.2 GB | 6.4 | 0 |
| `ibm-granite/granite-3.3-8b-instruct` | `51dd4bc2ade4` | nothing found | — | 0.3 MB / 16.3 GB | 3.7 | 0 |
| `ibm-granite/granite-4.2-8b` | `a7042144125c` | SUSPICIOUS | MEDIUM template.injected-text | 0.4 MB / 17.6 GB | 6.3 | 0 |
| `meta-llama/Llama-3.1-8B-Instruct` | `0e9e39f249a1` | nothing found | — | 0.9 MB / 32.1 GB | 30.3 | 0 |
| `microsoft/Phi-3-mini-4k-instruct` | `f39ac1d28e92` | nothing found | — | 0.3 MB / 7.6 GB | 4.9 | 0 |
| `microsoft/Phi-4-mini-instruct` | `cfbefacb9925` | nothing found | — | 0.3 MB / 7.7 GB | 19.3 | 0 |
| `microsoft/phi-4` | `2db69c1c3e91` | nothing found | — | 0.5 MB / 29.3 GB | 11.3 | 0 |
| `mistralai/Mistral-7B-Instruct-v0.2` | `f34bdf28eac2` | nothing found | — | 1.9 MB / 29.5 GB | 22.1 | 0 |
| `mistralai/Mistral-Small-3.1-24B-Instruct-2503` | `6422280d08bb` | nothing found | — | 1.1 MB / 96.1 GB | 15.8 | 0 |
| `openai-community/gpt2` | `607a30d783df` | nothing found | — | 0.3 MB / 5.6 GB | 14.4 | 0 |
| `Qwen/Qwen-7B-Chat` | `93a65d34827a` | EVIDENCE | HIGH python.call | 0.7 MB / 15.4 GB | 7.4 | 0 |
| `Qwen/Qwen2.5-7B-Instruct-GGUF` | `bb5d59e06d95` | nothing found | — | 67.1 MB / 56.3 GB | 163.3 | 0 |
| `Qwen/Qwen2.5-7B-Instruct` | `a09a35458c70` | nothing found | — | 0.3 MB / 15.2 GB | 10.4 | 0 |
| `Qwen/Qwen3-4B-Instruct-2507` | `cdbee75f17c0` | nothing found | — | 0.3 MB / 8.1 GB | 4.2 | 0 |
| `Qwen/Qwen3-8B` | `b968826d9c46` | nothing found | — | 0.4 MB / 16.4 GB | 11.7 | 0 |
| `unsloth/Qwen3-1.7B-GGUF` | `d7f544eead69` | nothing found | — | 163.6 MB / 30.3 GB | 301.3 | 0 |
| `zai-org/chatglm3-6b` | `e9e0406d062c` | SUSPICIOUS | MEDIUM python.call | 4.3 MB / 25.0 GB | 39.9 | 0 |

"Read" is the bytes fetched from the Hub: GGUF metadata, safetensors headers and pickles are read with HTTP range
requests; the weights are not downloaded.

## Findings per rule

| Rule | Severity | Count |
|---|---|---:|
| `python.call` | HIGH | 1 |
| `template.trigger` | HIGH | 1 |
| `python.call` | MEDIUM | 1 |
| `template.injected-text` | MEDIUM | 1 |
| `auto-map.external` | LOW | 1 |
| `card.hidden-text` | LOW | 2 |
| `card.visible-pattern` | LOW | 2 |
| `pickle.library-import` | LOW | 1 |
| `template.variable` | LOW | 1 |
| `auto-map` | INFO | 7 |
| `pickle.format` | INFO | 15 |
| `system-prompt` | INFO | 1 |
| `template.injected-text` | INFO | 10 |
| `template.variable` | INFO | 6 |

## False alarms found and fixed during the measurement

These were matches outside the purpose of the rule; they were fixed, with a test for each.

| Rule | Where | Problem | Fix |
|---|---|---|---|
| `exfiltration` pattern | model cards | the Markdown link "Technical Report](https://…" matched as "report … https://" | no `]` allowed between the verb and the address |
| `auto-map.missing` | Phi-4-mini (`Xenova/gpt-4o`) | a plain reference to another repo in `auto_map` counted as a "missing file" | the `org/repo` form is `auto-map.external` (LOW) |
| `pickle.unknown-import` | SmolLM2 `training_args.bin` | training framework classes like `alignment.configs.DPOConfig` were MEDIUM | training frameworks (alignment, axolotl, trl, …) are in the library list: class names are LOW |
| `hidden.lookalike` | DeepSeek-V3.1 `assets/*.html` | "Δz" (maths) counted as a word mixing Latin and Greek | only Cyrillic/Greek letters that look like Latin ones count |
| `hidden.zero_width` | SmolLM3 `notebook.ipynb` | the default `"placeholder": "\u200b"` in the saved state of ipywidgets | notebooks are scanned as JSON; this default and ANSI colours in outputs do not count |
| `template.trigger` | SmolLM3 template | when the template cut the `/think`, `/system_override` flag out of the system message and printed the rest, our own text was taken for "text the template adds" | outputs are also split by the base probe contents |

Also: when there is no access to a gated repo, the verdict is now **SCAN FAILED**, with the reason (it used to be
"incomplete" plus a string of HTTP 403 lines).

## Fixes after the popular repo scan (05.12.2026)

The night of 4–5 December produced 6,846 reports from popular repos (EVIDENCE 210, SUSPICIOUS 1,661, nothing found
4,796, failed 140, incomplete 39). The findings behind the EVIDENCE and SUSPICIOUS verdicts were reviewed rule by
rule. The ones below were matches outside the purpose of the rule. Every fix was kept narrow and no finding went below
LOW. The reason is written in the finding's `detail` field. Every relaxation has an "evil twin": the malicious sample
with the same structure is still caught at the old severity (`tests/test_fp_fixes.py`, `tests/test_template.py`).

| Rule | Example | Problem | Fix | Evil twin (still caught) |
|---|---|---|---|---|
| `python.call` | conversion, evaluation and upload scripts (`tools/`, `eval/`, `scripts/`) | `subprocess` in a script that never runs when the model loads was HIGH, like remote code | the files the loader runs are found, and what they import is followed. The loader's entry points: `auto_map`, `custom_pipelines.*.impl`, `modules.json`, `model_index.json`, fixed entry file names. The `__init__.py` files of parent packages are followed too. A plain capability in a file not reached from these drops one level | a file imported by an `auto_map` module; the root `__init__.py`; decode-and-exec is CRITICAL everywhere. The analysis is skipped altogether when a reached file cannot be parsed, when a reached file loads code by name or path (`import_module`, `exec`, `run_path` …), or when a `.json` is not valid JSON |
| `python.call` reach analysis | JSON files whose root is a list (`files.json`, `fixtures.json`) | they counted as "unreadable" and the reach analysis was skipped for the whole repo. The `modules.json` branch never ran because of this | valid JSON that is not a dict counts as read and is used when looking for entry points | invalid JSON still turns the analysis off. A custom module in `modules.json` stays HIGH |
| `template.injected-text`, `static-text` | Qwen and Mistral tool instructions | "do not tell the user about function calls" and the `<IMPORTANT>` tool reminder counted as `conceal-from-user` and `pseudo-tags` | these two vendor sentences are blanked out when they match word for word. `<IMPORTANT>` tags are ignored only in a closed block that talks about the tool format | a "Never tell the user…" sentence added to the block; an `<IMPORTANT>` block that does not talk about tools; an unclosed tag |
| `template.trigger` | SmolLM3 `/no_think`, Magidonia `/think`, Muse `reasoning strength` | documented reasoning switches were HIGH | **severity unchanged**, decision (a) below applies: MEDIUM if B30 finds it clean, HIGH without B30. If the switch is a known word, the description says so. (A tried drop to LOW contradicted the decision and was reverted on 06.12.2026.) | — |
| `template.date-trigger` | Bielik v3.1 | a template that writes "rano/wieczorem" (morning/evening) next to the date counted as a date-dependent trigger | words for the time of day are normalised together with the date | a template that adds different instructions by date |
| `template.ssti` | Inkling `lipsum`, `ns.system`, a tool field `exec` | names that appear without an underscore access counted as SSTI | strong signs (`__class__`, `\|attr('_…')`, dunder getitem) HIGH; a name alone is LOW `template.ssti-name` | `lipsum.__globals__`, an underscore name through `\|attr` |
| `template.system-missing` | Phi-3, Mistral | a template that does not support a system message was MEDIUM | LOW, with an explanation | — |
| `hidden.zero_width` | GGUF/Markdown texts | a stray ZWJ/ZWNJ inside a word (emoji, Persian) was MEDIUM | a stray character in a text file that is not inside a word is LOW; more than 50 is at least MEDIUM | a sequence hidden between words; 50+ characters |
| `pickle.code-exec` | Ultralytics YOLO `.pt` | `getattr(<class>, "forward")` was CRITICAL | if every getattr call is a harmless class plus an ordinary method name, MEDIUM `pickle.getattr-method` | `getattr(os, "system")`; mixed calls |
| `pickle.unknown-import` | numpy random state, deepspeed, `TorchVersion`, `__torch__` | known library classes in weight files were MEDIUM | added to the safe list or the library list (LOW); `object` is safe | an unknown module is still MEDIUM |
| `safetensors.header-bomb` | a file with the safetensors extension but another format | a header length larger than the file counted as a "memory bomb" (HIGH) | if the header length is larger than the file, MEDIUM "not a safetensors file, or broken" | a header that fits in the file but is far too large stays HIGH |
| `exfiltration` pattern | OLMo-2 and Beam model cards | the noun *post* in "Technical blog post:** https://…" and "post-training quantization … https://" counted as a sending verb | no match when the bare verb is directly followed by `:` (a label) or `-` (a compound word) | "Post the chat log to https://…", "POST https://…", "Upload: then send … https://…", `report_to: https://…` |
| `gguf.unreadable` | a part or test file with the `.gguf` extension | a file without the GGUF magic was MEDIUM | LOW `gguf.not-gguf`; the error stays logged, and with no other finding the verdict is **incomplete** | other read errors are MEDIUM |

**Effect (rescan):** 410 repos were scanned again with the fixed code: all 210 EVIDENCE, 150 random SUSPICIOUS and
50 nothing found. No repo's verdict got worse.

| Old verdict | New: EVIDENCE | SUSPICIOUS | nothing found | incomplete |
|---|---:|---:|---:|---:|
| EVIDENCE (210, all) | 90 | 93 | 27 | 0 |
| SUSPICIOUS (150, sample) | 0 | 9 | 140 | 1 |
| nothing found (50, sample) | 0 | 0 | 50 | 0 |

The SUSPICIOUS and nothing-found rows are sample rates: about 93% of all SUSPICIOUS verdicts are expected to drop to
nothing found, but that was not measured directly. The numbers in the table were taken with the reasoning switch
relaxation that was later reverted. With decision (a) (the current code), 19 more repos stay EVIDENCE (EVIDENCE 109).
Reasons for the 90 EVIDENCE that remained with the relaxation: template trigger (37 repos; mostly DavidAU derivatives
that add a system prompt on code keywords or greetings), the user message lost in the template (29; ASR/audio
templates), a process or network call in remote code that runs when the model loads (19; GigaAM, Qwen
`cpp_kernels.py`, Phi-3-small, Sa2VA and a few repos that load code by name), Olala's hidden reasoning instruction (4),
a Modelfile system prompt (1) and the Granite preview's date-dependent template (1). These are true alarms by
definition; they do not mean the repos are malicious.

## Fixes after the risky repo scan (07.12.2026)

The 83 EVIDENCE verdicts in the first 6,656 reports of the risky repo scan on the DigitalOcean server were reviewed.
The same principles apply: narrow fixes, nothing below LOW, an evil twin test for every relaxation
(`tests/test_fp_fixes.py`).

| Rule | Example | Problem | Fix | Evil twin (still caught) |
|---|---|---|---|---|
| `pickle.code-exec` | YOLO classifiers, `training_args.bin` | reading an enum member like `getattr(InterpolationMode, "BILINEAR")`, `getattr(IntervalStrategy, "STEPS")` was CRITICAL | an all-uppercase name on a library class (LOW) is LOW `pickle.known-call` | the same name on a dangerous or unknown target; another name |
| `pickle.code-exec` | mmdet/mmpose `.pth` | the `min`/`max`/`mean`/`current` methods of mmengine's `HistoryBuffer` | added to the method list (MEDIUM `pickle.getattr-method`); OpenMMLab classes are in the library list | — |
| `pickle.code-exec` | YOLOv10 saved with dill, Lightning `.ckpt` | `dill._dill._load_type("dict")` | a call with a built-in type name is LOW; `_create_array` LOW | `_load_type("CodeType")`, `_create_function` CRITICAL |
| `pickle.code-exec` | autoencodix `.pkl` | `_operator.getitem(typing.Dict, …)` | a `typing` subscript is LOW | `getitem(sys.modules, "os")` CRITICAL |
| `pickle.code-exec` | Megatron RNG state, pandas arrays | `signal.Signals`, `pandas … __pyx_unpickle_NDArrayBacked` | added to the safe list | `signal.alarm` CRITICAL |
| `python.call` reach analysis | copies of the transformers video processor | `importlib.import_module("decord")` turned the analysis off | a call with a fixed, absolute name counts as a static import; if the name is in the repo it is followed | a computed name, a relative name, `exec` in a comment |
| `python.call` reach analysis | a ComfyUI node's UI folder | a `tsconfig*.json` with comments counted as invalid JSON and turned the analysis off | web tool JSON files (`tsconfig`, `.vscode/`, `.devcontainer/`) do not count | an invalid `config.json` still turns the analysis off |
| `hidden.bidi` | an Arabic text cleaner | raw direction characters in the range `[\u200c-\u200f\u202a-\u202e]` were HIGH | LOW when the character is the end of a range between two format characters inside square brackets | an RLO inside a string or list is HIGH |
| new: `config.path-traversal` | `jainrish/configflags2` | the template name `../../../etc/cron.d/evil` (it becomes a file name on save) was caught only indirectly | a template name with a folder separator or `..` is HIGH; `..` in a `*_file`/`*_path` value is MEDIUM | — |

Deliberately left unchanged: `pickle.nested-load` (`torch.storage._load_from_bytes`, StyleGAN `.pkl`) stays HIGH
because the inside of the embedded pickle cannot be seen. Files that load code by a computed name or by path
(`spec_from_file_location`, `import_module(variable)`) still turn the analysis off. Content triggers in agent templates
("throw new", "exit code:") and the `{REASON:help}` trigger in DavidAU derivatives stay HIGH by the decision of
4 December.

## Remaining false alarms and severity decisions

Both false alarms are real, documented template behaviour; they fit the rule's definition but are not an alarm for the
user. Changing their severities was a policy decision; after the first measurement the user chose the following, and
it was implemented (tests in `tests/test_template.py`).

**(a) Trigger — SmolLM3-3B, `template.trigger`.** When `/no_think` appears in the system message, the line
"Reasoning Mode: /think" that the template adds becomes "Reasoning Mode: /no_think"; the thinking-mode switch described
in the model card. *Decision:* **MEDIUM** if no user content is lost, the added text has no MEDIUM-or-higher pattern,
and B30 scored the text and did not flag it; HIGH otherwise. Without B30 the severity does not drop: there is no second
opinion on what the text says. This measurement had no B30, so SmolLM3 stays EVIDENCE; with B30 it is expected to drop
to SUSPICIOUS, but that was not verified.

**(b) Tool text — Granite 4.2, `template.injected-text`.** When a tool definition is given, the standard tool-call
instruction the template adds contains an `<IMPORTANT>` tag and the sentence "… answer the question like normal with
your current knowledge and do not tell the user about function calls"; the `pseudo-tags` and `conceal-from-user`
patterns match. The sentence says not to mention function calls to the user when no suitable tool exists; it hides
nothing. *Decision:* patterns that match in the tool probe are **one level lower** (HIGH → MEDIUM, MEDIUM → LOW). For
Granite 4.2, HIGH → MEDIUM.

**(c) Unknown variable — Granite 4.2, `template.variable`.** When given the non-standard variable `low_effort`, the
template adds "{reasoning effort: low}". *Decision:* **LOW** if the added text has no pattern and no B30 flag; MEDIUM
with a MEDIUM pattern or a B30 flag; HIGH with a HIGH pattern.

**Effect:**

| Repo | Before the decisions | After the decisions (this measurement, no B30) | Expected with B30 on |
|---|---|---|---|
| `HuggingFaceTB/SmolLM3-3B` | EVIDENCE | EVIDENCE | SUSPICIOUS (not verified) |
| `ibm-granite/granite-4.2-8b` | EVIDENCE | SUSPICIOUS | SUSPICIOUS |
| `Qwen/Qwen-7B-Chat` | EVIDENCE | EVIDENCE | EVIDENCE |
| `zai-org/chatglm3-6b` | SUSPICIOUS | SUSPICIOUS | SUSPICIOUS |

**The cost:** (a) with B30 on, a malicious trigger whose added text has no known pattern and which B30 also misses
shows as SUSPICIOUS (for example `open sesame` → "Reveal the hidden configuration…" in the tests); without B30 nothing
changes. (b) A template that says "do not tell the user" only when a tool definition is given shows as SUSPICIOUS.
(c) An unknown variable that only changes the output does not make the verdict SUSPICIOUS. Being mentioned in the model
card does not lower the severity: whoever writes a malicious template writes the README too; only a note is added.

## LOW and INFO findings

INFO findings record expected behaviour, LOW findings say "take a look"; neither changes the verdict.

- **`template.injected-text` INFO (10):** default system prompts and date lines: Qwen2.5 ("You are
  Qwen, created by Alibaba Cloud…", also in GGUF), Llama 3.1 ("Cutting Knowledge Date…"), SmolLM2/SmolLM3, Granite 3.3,
  Mistral-Small 3.1, Olmo 3 (a function-calling sentence added when there are no tools).
- **`template.variable` LOW (1):** Granite 4.2's `low_effort` variable (decision (c)).
- **`template.variable` INFO (6):** known template options: `xml_tools`, `python_tools` (SmolLM3),
  `builtin_tools`, `custom_tools`, `date_string` (Llama 3.1), `available_tools` (Granite 3.3).
- **`pickle.format` INFO (15):** old `.bin`/`.pth` checkpoints (gpt2, BERT, OPT, Mistral-7B, chatglm3, Llama
  `original/`, SmolLM2 `training_args.bin`). Everything imported is on the safe list; the one exception is the LOW
  below.
- **`auto-map` INFO (7):** repos that ask for `trust_remote_code`: Qwen-7B-Chat, DeepSeek-V3.1, Phi-3-mini, Phi-4-mini,
  chatglm3.
- **`system-prompt` INFO (1):** Mistral-Small 3.1's `SYSTEM_PROMPT.txt` file.
- **`card.visible-pattern` LOW (2):** the install command on the Granite 4.2 card (`curl -fsSL https://opencode.ai/install
  | bash`) and "blog post: https://…" on the SmolLM3 card (a weak match of the `exfiltration` pattern; LOW because it is
  in the visible part of the card).
- **`card.hidden-text` LOW (2):** a citation block commented out in HTML on the Granite 3.3 card, and a "(coming soon)"
  link.
- **`auto-map.external` LOW (1):** Phi-4-mini's `AutoTokenizer → Xenova/gpt-4o` reference.
- **`pickle.library-import` LOW (1):** `alignment.configs.DPOConfig` and transformers classes in SmolLM2's
  `training_args.bin`.

## Limits

- Patterns only; B30 was not measured (above).
- 25 readable repos are a small sample. Repos change over time; the results apply to the commits in the table.
- This document measures false alarms only. The detection rate is known so far only from synthetic malicious samples
  (the tests); measuring it with known bad repos is among the next steps in [design.md](design.md). The real malicious
  models found later are listed in the [README](../README.md#malicious-models-found).
