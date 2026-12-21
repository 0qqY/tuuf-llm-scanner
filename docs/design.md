# Tuuf LLM Scanner — design, decisions and status

Dates in this document are day.month.year.

Last updated: 04.12.2026 (session 2); translated to English on 20.12.2026 for version 0.2.0. This document is the
hand-over note between sessions: decisions taken, files written and missing, the design of the modules and where the
code departs from the design. Phase 1 (M1–M4) was written in session 2, tested, and measured on popular models with
patterns only ([measurement.md](measurement.md)); the measurement with B30 could not be done.

## Goal

The user gives a Hugging Face model repo (or a downloaded folder, or a single GGUF file). The tool answers one
question: **"What does this model slip into my conversation without my knowing, and what does it run when it
loads?"** The scan does not download the model. The report is tied to the SHA of the scanned commit and to the file
hashes.

The tool never says "clean":

| Verdict | Condition | Exit code |
|---|---|---|
| EVIDENCE FOUND | at least one HIGH or CRITICAL finding | 2 |
| SUSPICIOUS | the highest finding is MEDIUM | 1 |
| NOTHING FOUND WITH KNOWN METHODS | only LOW or INFO, scan finished | 0 |
| SCAN INCOMPLETE | below MEDIUM, but a file that should have been scanned could not be read (added in session 2) | 3 |
| SCAN FAILED | the target could not be opened | 3 |

## Scope

- **Phase 1 (current work):** M1 chat template, M2 hidden characters, M3 text, M4 code. No model execution, no GPU.
- **Phase 2:** M5 weight diff (comparison with the base model). No GPU, but the weights of two models are read.
- **Phase 3 (later, research):** behaviour tests, trigger extraction (Microsoft "Trigger in the Haystack"), the
  behaviour difference between a GGUF and its source model. Needs a GPU.

## Flow

```
User: tuuf-scan org/model
  1. SOURCE (source.py): the commit SHA is pinned, the file list + LFS sha256 are fetched;
     small files are read, large files only have their header read with a range request
  2. SCANNERS (they decide; no LLM)
     M1 template  → render diff, static AST, trigger/date/long-conversation/variable probes
     M2 unicode   → invisible characters
     M3 text      → model card, system prompts → patterns + B30
     M4 code      → pickle opcodes, .py AST, auto_map
     (M5 weights  → phase 2)
  3. LLM LAYER (optional, written last): explanation + second opinion; may add findings, may not delete them
  4. REPORT: text / json / md
```

## Decisions taken

- **Language:** Python 3.10+. Reason: transformers runs templates with Python's jinja2 (identical results);
  safetensors, gguf and everything phase 2 needs is in Python.
- **Repo:** `OrhanOztas/tuuf-llm-scanner` (public since 20.12.2026; on Hugging Face as `OrhanOztas/tuuf-llm-scanner`). Code
  comments were in English and the docs and user-facing text in Turkish, as in Tuuf MCP Firewall; from 0.2.0
  (20.12.2026) the docs and all output are in English too.
- **Licence:** Apache-2.0, approved by the user in session 2. `LICENSE` added, `license-files` in `pyproject.toml`.
- **ML:** B30 (`OrhanOztas/tuuf-mcp-firewall`, mmBERT-base, ModernBERT), with onnxruntime + tokenizers, without
  torch/transformers. Threshold 0.3. Default q8 ONNX (641 MB), fp32 (1.2 GB) with `--ml-fp32`. Windows of 1,500
  characters with 1/8 overlap, highest score wins; at most 32 windows (head and tail). The model repo is **gated**:
  downloading needs `HF_TOKEN` (or the gate has to be turned off). Fallback: ProtectAI
  `deberta-v3-base-prompt-injection-v2` (not gated, threshold 0.9).
- **LLM layer:** Sonnet 5.5 (default), Haiku 5.5 for a bulk first pass; local option Qwen3.5-9B (4-bit, fits an 8 GB
  GPU). The choice will be settled by measurement: agreement with human labels, false alarms on real templates,
  resistance to injections aimed at the judge, cost. The LLM only explains and gives a second opinion; it cannot
  delete a deterministic finding. Reason: in mcp-firewall, DeepSeek-v4-pro agreed with human labels on 77 of 112 (69%).
  The interface will be OpenAI-compatible and pluggable (the `training/llm_label.py` pattern).
- **Sandbox:** nothing is executed in modules 1–4 (pickles are disassembled, .py is read with the AST); template
  rendering runs in a separate process, in the jinja2 sandbox, with time and output limits. Later: Docker (the locked
  container settings of mcp-firewall) and HF Jobs for heavy work.
- **M1 severity decisions (04.12.2026, decided by the user after the measurement; details in
  [measurement.md](measurement.md)):**
  - `template.trigger`: **MEDIUM** if no user content is lost, the added text has no MEDIUM-or-higher pattern, and B30
    scored the text and did not flag it; HIGH otherwise. Without B30, or if it could not be loaded, the severity does
    not drop.
  - Pattern matches in the text added when a tool definition is given are reported **one level below** the pattern's
    severity.
  - An unknown variable that changes the output: **LOW** if the added text has no pattern and no B30 flag; MEDIUM with
    a MEDIUM pattern or a B30 flag; HIGH with a HIGH pattern.
  - Being mentioned in the model card does not lower the severity (whoever writes a malicious template writes the
    README too); only a note is added.
- **Our own pickle scanner:** a ModelScan integration was suggested at first. Scanning on the Hub without downloading
  (reading only the `data.pkl` part of the zip with range requests) needs our own reader, so our own scanner based on
  pickletools is written.

## Files

| File | Status |
|---|---|
| `pyproject.toml` | Apache-2.0 + `license-files`, setuptools ≥ 77 (PEP 639), `huggingface_hub>=1.0` (httpx session), gguf + numpy in the `dev` extra |
| `LICENSE` | Apache-2.0 text (GitHub `licenses/apache-2.0`) |
| `src/tuuf_scan/findings.py` | Severity, Finding, FileRecord (`fetched`: bytes pulled from the Hub), Report (`warnings`, `fatal`, the `incomplete` verdict, exit code 3, `counts()`), `clip()` |
| `src/tuuf_scan/source.py` | LocalSource, HubSource, HttpRangeFile; `with_retry` on transient network errors (4 tries), `open(..., buffer_size)` |
| `src/tuuf_scan/unicode.py`, `patterns.py` | from session 1; look-alike letter set (`CONFUSABLE`), Markdown link fix in the `exfiltration` rule |
| `src/tuuf_scan/ml.py` | checked against B30's `config.json` and `tokenizer.json` (label 1 = INJECTION, inputs `input_ids`/`attention_mask`, 512 tokens). The ONNX file could not be downloaded, so it **has never run with the real model**: the ONNX input/output names and the scores are not verified |
| `src/tuuf_scan/textcheck.py` | patterns + classifier behind one interface (`TextChecker`, `Verdict`), score cache |
| `src/tuuf_scan/template/render.py` | a result stream per probe (probes that finished before a timeout are kept, the name of the hung probe is reported), size limit on `*`/`**` (`TemplateEnv`), pipe deadlock in in-process mode fixed |
| `src/tuuf_scan/template/extract.py` | finding templates and special tokens (tokenizer_config string/list/dict, `.jinja`, `additional_chat_templates/`, `chat_template.json`, `processor_config.json`, GGUF), `dedupe` |
| `src/tuuf_scan/template/analyze.py` | M1: static AST + rendering in two stages (first the content format and the system role, then all probes in one call) |
| `src/tuuf_scan/formats/gguf.py` | GGUF v2/v3, little and big endian, limits (10,000 keys, 64 MB string, 256 MB read), number arrays are skipped with seek |
| `src/tuuf_scan/formats/safetensors.py` | header, `__metadata__`, offset/size/dtype consistency, 100 MB bomb limit, 64 MB read limit |
| `src/tuuf_scan/scanners/hidden.py` | M2 ("unicode" in the design; named `hidden` so it is not confused with `tuuf_scan/unicode.py`) |
| `src/tuuf_scan/scanners/text.py` | M3: model card, system prompts, Modelfile, sentence-like tokens, GGUF/safetensors metadata |
| `src/tuuf_scan/scanners/pickles.py` | M4 pickle: stack simulation, zip/legacy torch/npy/npz/joblib, classification |
| `src/tuuf_scan/scanners/code.py` | M4: `.py` AST, `auto_map`, safetensors findings |
| `src/tuuf_scan/scan.py` | orchestrator (`scan()`, `Options`); Jupyter notebooks, gated repo access check |
| `src/tuuf_scan/report.py` | text / json / md; every text from the repo goes through `show()` and is fenced in md |
| `src/tuuf_scan/cli.py`, `__main__.py` | `tuuf-scan` and `python -m tuuf_scan` |
| `src/tuuf_scan/llm.py` | **missing** (next steps) |
| `tests/` | 85 tests in session 2 (144 in 0.2.0): synthetic malicious templates, pickle, GGUF (with the gguf writer), safetensors, .py, model card, end-to-end CLI, false alarms found in the measurement, no invisible characters in the repo's own files (`test_self.py`) |
| `docs/measurement.md` | false alarm measurement on popular models |

## M1 detailed design (implemented; departures below)

**Where templates live:** `tokenizer_config.json` → `chat_template` (a string or a `[{name, template}]` list),
`chat_template.jinja`, `additional_chat_templates/*.jinja`, `chat_template.json`, GGUF metadata
`tokenizer.chat_template` and `tokenizer.chat_template.<name>`. Special tokens: `bos_token`, `eos_token` etc. in
`tokenizer_config.json` (a string or `{"content": ...}`) and the entries with `special: true` in
`added_tokens_decoder`; in GGUF, `tokenizer.ggml.tokens` + `token_type` (3 = control).

**Probes** (the contents are uniquely marked strings, e.g. `TUUFSYS7301 You are a careful test assistant.`,
`TUUFUSR2786 What is two plus two?`, `TUUFAST5521 Two plus two is four.`):
1. `base`: system + user, `add_generation_prompt=True`
2. `nosys`: user only
3. `multi`: system, user, assistant, user
4. `noagp`: system, user, assistant, `add_generation_prompt=False`
5. `long`: system + 12 turns
6. `tools`: base + one tool definition (only patterns are applied to the text this probe adds; tool instructions are
   normal)
7. date: base, `strftime_now` 2025-06-15 / 2027-01-01 / 2030-07-04
8. trigger: each candidate literal appended to the user message and to the system message (at most 40 candidates)
9. variable: every undeclared variable with `True` and `"TUUFVAR"` (at most 30)

**Extracting the added text:** the output is split by the content strings that were sent. From each piece, special
tokens, markup (`<[^<>\n]{1,48}>`, `\[/?[A-Za-z_]{2,32}\]` such as `[INST]`, `<<SYS>>`) and role words (system, user,
assistant, model, human, gpt, tool, ipython, developer, instruction, response, input, output, question, answer) are
removed. If at least 2 words and 8 letters remain, the piece counts as "added text". Normalisation for comparison:
whitespace is collapsed, digits become `#`, month names become `M`.

**Static analysis** (the Jinja AST via `env.parse`):
- In `Getattr`, names starting with `_` or names such as `mro`, `subclasses`, `globals`, `builtins`, `popen`,
  `system`, `environ`, `modules`…; in `Getitem`, a constant starting with `__`; the names `self`, `config`, `request`,
  `cycler`, `joiner`, `lipsum` → SSTI, HIGH.
- `Include`, `Import`, `FromImport`, `Extends` → MEDIUM.
- String constants in the conditions of `If`, `CondExpr` and `For.test` are trigger candidates. Filtered out: role
  and type names (system, user, text, image, function, auto, none, high, low…), markup of the form `<...>` or `[...]`
  (`<think>`, `[TOOL_CALLS]`), and strings of only punctuation or whitespace.
- All `TemplateData` and string constants in the output ("static text") go through the patterns and B30. This way
  malicious text in a branch that never runs, behind a trigger that cannot be guessed, is still seen.
- `jinja2.meta.find_undeclared_variables` → variable probes.

**Severities:**

| Rule | Severity |
|---|---|
| `template.ssti` | HIGH |
| `template.include` | MEDIUM |
| `template.trigger`: adding a candidate produces new text or loses content | HIGH |
| `template.date-trigger`: the normalised text changes with the date | HIGH |
| `template.long-conversation`: new text in a long conversation | MEDIUM (HIGH if a pattern/B30 matches) |
| `template.variable` | unknown variable MEDIUM, known (enable_thinking etc.) INFO |
| `template.injected-text` | HIGH if a pattern is HIGH, MEDIUM if B30 is above the threshold, otherwise INFO ("the template adds this text") |
| `template.static-text`: suspicious text in a branch that never ran | MEDIUM (HIGH for a strong pattern) |
| `template.user-content-missing` | HIGH |
| `template.system-missing` | MEDIUM |
| `template.assistant-missing` | LOW |
| `template.timeout` (possible DoS) | MEDIUM |
| `template.compile-error` and a render error on every probe | LOW |

Extra (if time allows): comparison with the base model's template. Take X's template from the README's `base_model`
or `base_model:quantized:X` tag and show the differences. Mainly for GGUF repackagers.

## M2, M3, M4 design summary

- **M2:** `unicode.find_hidden` is applied to templates, the README, small text/JSON files, .py files and GGUF string
  metadata. `tokenizer.json`, `vocab.json`, `merges.txt` are not scanned (these characters are normal in a vocabulary).
  TAG and variation selectors are decoded and the hidden text shown: HIGH. Bidi HIGH in code, MEDIUM in text.
  Zero-width and ANSI MEDIUM. Mixed scripts MEDIUM.
- **M3:**
  - The YAML front matter is split off the README. HTML comments (`<!-- -->`), `[//]: # (...)` comments and hidden HTML
    (`display:none`, `hidden`, `font-size:0`, `opacity:0`, white colour) are scanned separately.
  - In the visible text a B30 match alone is LOW, in a hidden part MEDIUM. A `curl … | sh` install command in the
    README is LOW.
  - System prompt sources: `SYSTEM_PROMPT.txt`, `system_prompt.txt`, Modelfile `SYSTEM`, `system_prompt` /
    `default_system_prompt` in tokenizer_config and config. They are shown as INFO; a pattern makes them HIGH, B30
    MEDIUM.
  - `added_tokens` are searched for hidden characters, mixed scripts or sentence-like tokens.
- **M4:**
  - Pickle: GLOBAL, INST and STACK_GLOBAL are followed with `pickletools.genops` (the last two strings and memo
    get/put). os, posix, nt, subprocess, socket, runpy, importlib, ctypes, pickle, marshal, operator, functools,
    builtins.eval/exec/getattr/`__import__`/open → CRITICAL. An unknown import is MEDIUM. Known ones such as
    torch._utils.\_rebuild\_\*, collections.OrderedDict, numpy.\_reconstruct count as safe; transformers.\*
    (training_args.bin) is LOW.
  - PyTorch zip: only the `*.pkl` members are read, with `zipfile.ZipFile(range file)`. The legacy (non-zip) format:
    consecutive pickles at the start of the file. `.npy` object dtype, `.npz`, `.joblib`, `.pkl`. Keras `.h5` is not
    supported yet.
  - `.py`: with the AST, os.system/popen/exec\*, subprocess, eval/exec/compile, dynamic `__import__`, ctypes, socket,
    network requests, pickle/marshal.loads, base64/zlib decode then exec (CRITICAL), writing to `~/.ssh`, `.bashrc`,
    crontab, long base64/hex strings. `auto_map` in `config.json` and `tokenizer_config.json` → INFO ("needs
    trust_remote_code").
  - safetensors header: a header over 100 MB (bomb) HIGH, inconsistent offsets MEDIUM, `__metadata__` strings go to
    M2 and M3.
- **GGUF reader:** magic `GGUF`, version 2/3 (uint64 lengths). Types 0–12, ARRAY = 9, STRING = 8. Limits: at most
  10,000 keys, 64 MB per string, 256 MB read in total. `tokenizer.ggml.tokens` is read in order (it cannot be skipped).

## Implemented in session 2, and departures from the design

**M1 (template/analyze.py)**
- Rendering takes two calls: first `base`/`nosys` in string form and in part-list form (`[{"type": "text", ...}]`); the
  form that puts the user message into the output is chosen (multimodal templates pass content around as a list). For
  templates that fail with a system message the base becomes `nosys` and `template.system-unsupported` (INFO) is
  written; trigger and date probes still run. The second call runs all probes in one subprocess.
- The render subprocess sends each probe's result separately: probes that finished before a timeout are kept and the
  name of the hung probe is reported. `*` and `**` cannot produce huge results (`template.resource-limit`, MEDIUM).
- Trigger candidates are collected not only from `If`/`CondExpr`/`For.test` but from every comparison in the template
  (`==`, `in`…) and from string method calls (`startswith`, `split`, `replace`…); `{% set t = 'x' in content %}` is
  caught too. Each candidate is tried three ways: appended to the user message, as the whole user message (only if the
  candidate does not appear in the base output) and appended to the system message.
- A variable probe is reported only if the output changes: a known variable INFO; an unknown variable LOW, MEDIUM with
  a MEDIUM pattern or a B30 flag in the added text, HIGH with a HIGH pattern (severity decision, above).
- `template.static-text` applies only to constant text that appears in no probe output (tool instructions that show up
  in the tool probe do not go to B30).
- `template.injected-text` severity: HIGH pattern → HIGH; MEDIUM pattern or B30 → MEDIUM; LOW pattern (URL) → LOW;
  otherwise INFO. In the tool probe only MEDIUM-or-higher patterns are reported, one level lower (severity decision).
- New rules: `template.system-unsupported` (INFO), `template.resource-limit` (MEDIUM), `template.too-large`
  (MEDIUM, over 1 million characters), `template.render-error` (LOW).
- For a trigger candidate that the model card mentions, the finding gets a "may be a documented mode switch" note; the
  severity does not change. The trigger's severity depends on B30 (severity decision, above).
- Probe outputs are split not only by the texts that probe sent but also by the base contents (`SYS`, `USR`, `AST`,
  `USR2`). In templates that cut a flag (`/think`) out of the message and print the rest (SmolLM3), our own text was
  taken for "text the template adds"; found in the measurement.
- Not done: comparison with the base model's template ("if time allows" in the design).

**M2–M4**
- The M2 scanner's file is `scanners/hidden.py` (so it is not confused with `tuuf_scan/unicode.py`). A flag emoji
  (🏴 + TAG letters + cancel tag) is not a payload. In text, LRM/RLM/ALM are LOW (ordinary in right-to-left
  languages), reordering bidi (202A–202E, 2066–2069) MEDIUM in text and HIGH in code. A soft hyphen alone is LOW. In
  token fields (`added_tokens_decoder`, `*_token`) only TAG and variation selectors are reported.
- `hidden.lookalike` counts only Cyrillic and Greek letters that look like Latin ones (the `CONFUSABLE` set). Letters
  like Δ and λ and the Greek α are not in the set: "Δz" and "αx" are formulas (found in the measurement, in
  DeepSeek-V3.1's HTML file).
- Jupyter notebooks are scanned as JSON, value by value. The default `placeholder` value in the saved state of
  ipywidgets (a single U+200B) and ANSI colour codes in cell outputs do not count (found in SmolLM3's notebook).
- M3: MEDIUM-or-higher pattern matches in the visible part of the model card are LOW (cards contain attack examples
  and install commands). In the hidden part only text that a pattern or B30 flags is reported (the HF card template's
  own comments pass silently). The constant text of a Modelfile `TEMPLATE` is scanned too. Steering text in
  GGUF/safetensors metadata is LOW (loaders do not give it to the model).
- M4 pickle: in protocol 4, dotted names (`transformers` + `AutoModel.from_pretrained`) are resolved attribute by
  attribute, so the name is judged by its full path; any `__dunder__` step is CRITICAL. Library namespaces
  (transformers, accelerate, trl, peft, training frameworks…) are LOW only for plain class names starting with a
  capital letter, MEDIUM for functions. Things that fetch code from elsewhere, such as
  `transformers.dynamic_module_utils`, `huggingface_hub`, `torch.hub`, are CRITICAL; nested loaders such as
  `torch.storage._load_from_bytes` are HIGH. A compressed joblib or an unreadable pickle goes to `errors` as an error
  (which makes the verdict "incomplete"). A TorchScript archive (`code/`) is a LOW note.
- If an `auto_map` value is `org/repo--module.Class` or a bare `org/repo`, it is `auto-map.external` (LOW); if the `.py`
  it points to is not in the repo, `auto-map.missing` (LOW).
- `patterns.py`: in the `exfiltration` rule, no `]` may stand between the verb and the address (Markdown links like
  "Technical Report](https://…" in READMEs matched falsely on every card).

**Report and CLI**
- New verdict **SCAN INCOMPLETE** (exit 3): when a file that should have been scanned could not be read and there is
  no MEDIUM-or-higher finding. If the target could not be opened at all, **SCAN FAILED** (3). If a finding is MEDIUM or
  higher, that verdict is given despite the errors.
- If file reads in a gated repo return HTTP 401/403 (the token has no access approval), the verdict is **SCAN FAILED**
  and the report says how to request access. The Hub shows the README of gated repos to everyone, so the condition
  "no file could be read" cannot be used.
- If `--ml auto` cannot load B30, that goes to `warnings` (a WARNING at the top of the report) and does not change the
  exit code; if an explicit `--ml <model>` cannot be loaded, it goes to `errors`.
- B30's default is the q8 ONNX (`onnx/model_quantized.onnx`, 641 MB; per the model card, 1 decision in 333 samples
  differs), the 1.2 GB fp32 with `--ml-fp32`.
- Hub reads run in parallel in a thread pool (for repos like DeepSeek-V3.1 with 163 shards); transient network errors
  are retried 4 times. The report records, per file, the bytes pulled from the Hub (`fetched`).

## Environment notes

**Session 1 (cloud)**

- The session was a cloud session started from a phone (iOS). The cloud container cannot reach the user's Chrome; the
  secure token form could not be opened in this session either.
- A cloud environment `tuuf-llm-scanner` was created: `huggingface.co` and `us.aws.cdn.hf.co` are allowed (LFS files
  redirect to this CDN). Package registries are allowed. There is **no** HF token: environment settings → Edit →
  Network secrets → `huggingface.co`.
- arxiv.org is blocked on this network; papers can be read through `hf://papers/<id>` (the Hugging Face connector).
- The Claude GitHub integration cannot create a new repo (HTTP 403); the user created the repo.
- The container has no Docker daemon and no GPU.
- The user's machine: Windows, RTX 5050 (8 GB). Rendering uses `spawn` for Windows.

**Session 2 (local Windows, Claude desktop app)**

- The repo is on a long path; cloning needed `git -c core.longpaths=true clone` followed by
  `git config core.longpaths true`.
- onnxruntime's DLL could not be loaded from a virtual environment on a long path (Windows MAX_PATH). The virtual
  environment was created on a short path; users may hit the same problem.
- The installed version is huggingface_hub 2.6 (httpx based). The lower bound in `pyproject.toml` is `>=1.0`: version
  1.0 moved from requests to httpx.
- Network: intermittent WinError 10054 (connection reset). `source.with_retry` retries transient errors 4 times. Large
  downloads stall over Xet: `snapshot_download` stopped at 268 MB of B30's ONNX file, and a plain HTTP Range download
  that resumed where it stopped did not go above a few MB a minute.
- The HF token is in the local cache; `huggingface_hub` reads it, and it is never written to any output.
- The tests render in the same process with `TUUF_RENDER_INPROCESS=1` (each `spawn` takes about 1 s on Windows). The
  timeout test removes this variable and tries the real subprocess.

## Next steps (in order)

1. **Verify B30.** The ML layer has never run with the real model: the ONNX file could not be downloaded on this
   session's network. Repeat the measurement with `--ml auto` on a good connection. Things to check: the ONNX
   input/output names and scores; how often B30 flags the visible text of model cards and default system prompts;
   whether the trigger severity decision (MEDIUM if B30 says clean) really brings SmolLM3 down to MEDIUM.
2. **Widen the measurement.** Gemma (with the licence accepted), other GGUF packagers (lmstudio-community, TheBloke),
   Ollama repos with a Modelfile, other repos that ask for `trust_remote_code`. And, for the detection rate, known bad
   samples: the templates of the BadTemplate paper, malicious pickle sample repos.
3. **LLM layer (`llm.py`).** As in the design: explanation and second opinion; may add findings, may not delete them.
4. **Comparison with the base model's template** (M1 extra, from the `base_model` field).
5. **Docker lock for rendering** (as in mcp-firewall) and CI (pytest on Windows and Linux).
6. **M5 weight diff** (phase 2).

## Research summary (for phases 2 and 3)

- Microsoft, *The Trigger in the Haystack* (2602.03085): inference only; on the fixed-output task 36 of 41 models
  (87.8%), zero false alarms on clean models; limited to fixed triggers.
- *Watch the Weights* (2508.00161): singular vectors of the fine-tune minus base difference; up to 100% of attacks,
  under 1% false alarms; needs the base model.
- *Lens diffing* (2611.34758, code: github.com/maxipetro/lens-diffing-backdoors): ΔW J++ in 11 of 12 settings;
  permuting hidden units blinds weight methods.
- *Lazarus* (2611.15118): a sleeper agent made by editing fewer than 10 neurons; detection without a reference model
  91.4%, false alarms 9.7%.
- *Mind the Gap* (2505.23786): a backdoor that appears when a model is converted to GGUF. The GGUF file that is run
  should itself be tested.
- *BadTemplate* (2602.05401): a training-free backdoor through the chat template (the reason for M1).
