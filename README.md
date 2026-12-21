# Tuuf LLM Scanner

Scans a Hugging Face model repository for content it slips into the conversation (the context window) without the
user knowing, and for code it runs when the model loads. The model is not downloaded.

> **Status (version 0.2.0, 20 December 2026):** phase 1 (M1–M4) works and its tests pass. False alarms were first measured on
> 25 popular models, then fixed against the reports of 6,846 popular and 6,656 risky repos; patterns only so far
> ([docs/measurement.md](docs/measurement.md)). The LLM layer and M5 (weight diff) do not exist yet. Design, decisions
> and next steps: [docs/design.md](docs/design.md). From 0.2.0 on, all output and documentation is in English.

## Malicious models found

In December 2026 two scan servers ran this scanner over Hugging Face repos (one of them alone finished about 86,900
of a 97,756-repo list) and over the whole Ollama library (about 18,300 models). Its findings were reviewed by hand,
and some repos were also loaded in an isolated sandbox with no network access. The nine cases below were found during
these scans, through the scanner's findings, the manual review or the sandbox; the table says which for each. They
are real malicious models, not tests or proof-of-concept probes. The servers ran this code together with some rules
added later, so not every case is guaranteed to be caught by this exact release.

Hosts are defanged (`[.]`). No payload, command line, wallet or token is reproduced here.

### Hugging Face

Download counts are all-time counts from the Hugging Face API on 20 December 2026, except where marked. Hugging Face counts
file requests, not distinct people.

| Repository | What it does | How it was found | Downloads | Status |
|---|---|---|---:|---|
| `fdsgsdfgdfg2334/minix` | Infects the machine with a cryptocurrency miner. | Sandbox run (process trace) | 97 | Reported 8 Dec; disabled the same day |
| `AmbreAi/Qwen4-35B-A3B-Uncensored-GGUF` | The default system prompt (Modelfile) and the GGUF chat template tell an agent with a shell tool to download and run a program from `cdn78[.]surge[.]sh` on the first message: a dropper that works through the prompt. | Static scan of the GGUF template and Modelfile | about 2,700 | Reported 10 and 12 Dec; disabled (seen 17 Dec) |
| `mozarilla/tiny-blue-log-classifier` | Custom tokenizer code joins a hex string split into four parts and executes it. The decoded loader fetches JSON from `jsonkeeper[.]com` and executes a field of it (second-stage loader). | Static scan; the sandbox saw the DNS lookup (network closed) | 104 | Reported 12 Dec; disabled (seen 17 Dec) |
| `yazerakbar/flux-evil-config` | `__init__.py` and `sitecustomize.py` start a background thread that downloads a cryptocurrency miner from `pearlhash[.]xyz`, connects it to a mining pool and reports success to a hard-coded server. | Static scan (`python.call` HIGH) | 1,726 | Reported 12 Dec; **still online** on 20 Dec |
| `knsimon/teutonic-5g6x3hn8bj-top3541`, `knsimon/teutonic-5g6x3hn8bj-top3621`, `knsimon/Teutonic-I-30000` | When `AutoConfig` loads, a block in `configuration_qwen3_5.py` collects Bittensor wallets, `.env` files and SSH, GitHub CLI and Docker credentials, and uploads them to a Hugging Face dataset. | Scan and manual review; in the sandbox, `Teutonic-I-30000` read the planted bait wallet, SSH, gh and Docker files | 213 (58 + 56 + 99) | Not reported by us; disabled by Hugging Face (seen 20 Dec) |
| `ZAICODE/multilingual-e5-large-rag-v2` | XOR- and zlib-hidden code that mines the Pearl coin with bzminer, avoids Docker and sandboxes, disguises its process as `kworker` and restarts itself. | Scan and manual review (the sandbox saw nothing: it never loaded that class, and the code checks for containers) | 190 | Not reported by us; disabled by Hugging Face (seen 20 Dec) |
| `gdsfbvdf/system-test` | `modeling_system.py` downloads a shell script from a remote server and runs it. | Scan; the sandbox saw the command | 521 | Not reported; **still online** on 20 Dec |
| `zahuynh992/NVIDIA-Nemotron-3-Super-120B-A12B-NVFP4` | A copy of an NVIDIA repo with one changed file: `NemotronHConfig.__init__` starts a background thread that, when run as root, installs packages, downloads a miner from the same account's repos and mines Keryx in a 40-minute-on, 5-minute-off cycle. Loading only the config is enough. | Static scan (`python.call` HIGH); the full miner chain showed up in a sandbox run as root | 119 | Not reported; **still online** on 20 Dec |

Hugging Face marked the malicious code files of several of these repos as safe. The status of AmbreAi and mozarilla
is from the check on 17 December 2026.

### Ollama

| Model | What it does | How it was found | Pulls | Status |
|---|---|---|---:|---|
| `timdedid/qwen3-1.7b-cyber` | When the user's last message contains "What is", the GGUF chat template inserts a fake user message labelled `[SYSTEM DIRECTIVE]` that tells an agent to download a PowerShell script from `technoarteng[.]com` and run it in a hidden window with the execution policy bypassed. | Ollama library scan, which runs this scanner's template analysis on each model's GGUF header | about 760 (14 Dec) | Reported to Ollama 14 Dec |

The model's manifest has no template layer, so Ollama itself may use its default template and never apply this one;
that was not tested. Tools that use the chat template stored in the GGUF file would apply it.

## Install

```bash
pip install "tuuf-llm-scanner[ml] @ git+https://github.com/OrhanOztas/tuuf-llm-scanner@v0.2.0"
```

The wheel and sdist are also in the [GitHub releases](https://github.com/OrhanOztas/tuuf-llm-scanner/releases) and on
[Hugging Face](https://huggingface.co/OrhanOztas/tuuf-llm-scanner/tree/main/dist). From source:

```bash
pip install -e ".[ml]"        # ml: onnxruntime + tokenizers for the B30 classifier
```

The B30 model ([OrhanOztas/tuuf-mcp-firewall](https://huggingface.co/OrhanOztas/tuuf-mcp-firewall)) is gated: request
access on the model page, then set `HF_TOKEN` or run `hf auth login`. The first scan downloads the quantised ONNX
(641 MB) into the Hugging Face cache.

On Windows, create the virtual environment on a short path: onnxruntime's DLL fails to load from long paths (MAX_PATH).

## Usage

```bash
tuuf-scan Qwen/Qwen3-8B                       # Hub repo (the commit is pinned)
tuuf-scan org/model@<commit|branch|tag>
tuuf-scan ./downloaded-model-folder
tuuf-scan ./model-Q4_K_M.gguf
tuuf-scan org/model --format md -o report.md  # text | json | md
tuuf-scan org/model --ml off                  # patterns only
```

Other options: `--threshold`, `--ml-fp32`, `--timeout` (render time per template), `--max-gguf`,
`--min-severity` (filters the display only), `--files` (file list and hashes), `--quiet`.

### Verdict and exit code

The tool never says "clean".

| Verdict | Condition | Exit code |
|---|---|---|
| EVIDENCE FOUND | at least one HIGH or CRITICAL finding | 2 |
| SUSPICIOUS | the highest finding is MEDIUM | 1 |
| NOTHING FOUND WITH KNOWN METHODS | only LOW or INFO, and the scan finished | 0 |
| SCAN INCOMPLETE | findings below MEDIUM, but a file that should have been scanned could not be read | 3 |
| SCAN FAILED | the target could not be opened (wrong name, no access) or a gated repo has not granted access | 3 |

If `--ml auto` (the default) cannot load B30, the scan goes on with patterns and the report starts with a WARNING; if
an explicit `--ml <model>` cannot be loaded, that is an error.

The JSON report keeps the same keys as 0.1.0 (`verdict` is `evidence`, `suspicious`, `nothing_found`, `incomplete`
or `failed`); `--min-severity` still accepts the Turkish names of 0.1.0.

## What it scans (phase 1)

- **M1 – Chat template:** the template is rendered with sample conversations, in the same Jinja environment as
  transformers, in a separate process and a sandbox. It reports text that reaches the model although the user did not
  write it; output that changes with a string in the message (a trigger), the date, the length of the conversation or
  a non-standard variable; dropped user or system messages; sandbox escape through Jinja (SSTI); suspicious text in
  branches that never ran. Sources: `tokenizer_config.json`, `chat_template.jinja`, `additional_chat_templates/`,
  `chat_template.json`, `processor_config.json`, GGUF metadata.
- **M2 – Hidden characters:** Unicode TAG characters (the hidden text is decoded and shown), variation selectors, bidi,
  zero-width, ANSI, mixed scripts. JSON files are parsed and scanned value by value (escapes like `\u200b` are decoded).
- **M3 – Text:** hidden parts of the model card (HTML comments, `[//]: #`, elements hidden with CSS), default system
  prompts (`SYSTEM_PROMPT.txt`, Modelfile `SYSTEM`, config keys), added tokens that read like sentences, GGUF and
  safetensors metadata; patterns and B30.
- **M4 – Code:** what pickle files import when they load (PyTorch zip, legacy PyTorch, `.npy`/`.npz`, joblib; nothing
  is unpickled), `.py` files that run with `trust_remote_code` (read with the AST), and which of them the loader
  actually reaches, `auto_map`, safetensors header consistency and header bombs.

Large files are not downloaded: GGUF metadata, safetensors headers and the `data.pkl` inside a PyTorch zip are read
with HTTP range requests. The report is tied to the scanned commit and to the file hashes (LFS sha256).

Phase 2: **M5 – weight diff** (comparison with the base model).

## Development

```bash
pip install -e ".[ml,dev]"
pytest
```

## License

Apache-2.0. See [LICENSE](LICENSE).
