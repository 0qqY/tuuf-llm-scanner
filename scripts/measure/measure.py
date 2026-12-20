"""Scan popular repos and write one JSON report per repo, plus a TSV line each to stdout (docs/measurement.md).

Usage: python scripts/measure/measure.py <out_dir> <off|auto|model> [repo ...]
"""
import sys
import time
from pathlib import Path

from tuuf_scan.report import to_json
from tuuf_scan.scan import Options, scan

REPOS = [
    "Qwen/Qwen3-8B", "Qwen/Qwen2.5-7B-Instruct", "Qwen/Qwen3-4B-Instruct-2507",
    "mistralai/Mistral-7B-Instruct-v0.2", "mistralai/Mistral-Small-3.1-24B-Instruct-2503",
    "microsoft/Phi-4-mini-instruct", "microsoft/Phi-3-mini-4k-instruct", "microsoft/phi-4",
    "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B", "deepseek-ai/DeepSeek-V3.1",
    "allenai/OLMo-2-1124-7B-Instruct", "allenai/Olmo-3-7B-Instruct",
    "HuggingFaceTB/SmolLM3-3B", "HuggingFaceTB/SmolLM2-1.7B-Instruct",
    "ibm-granite/granite-3.3-8b-instruct", "ibm-granite/granite-4.2-8b",
    "meta-llama/Llama-3.1-8B-Instruct", "google/gemma-3-1b-it",
    # GGUF repacks
    "bartowski/SmolLM2-135M-Instruct-GGUF", "unsloth/Qwen3-1.7B-GGUF", "Qwen/Qwen2.5-7B-Instruct-GGUF",
    # pickle checkpoints (zip and legacy), auto_map with remote code
    "openai-community/gpt2", "google-bert/bert-base-uncased", "facebook/opt-125m",
    "Qwen/Qwen-7B-Chat", "zai-org/chatglm3-6b",
]

if __name__ == "__main__":
    out = Path(sys.argv[1])
    ml = sys.argv[2] if len(sys.argv) > 2 else "off"
    repos = sys.argv[3:] or REPOS
    out.mkdir(parents=True, exist_ok=True)
    for repo in repos:
        t0 = time.time()
        try:
            r = scan(repo, opts=Options(ml=ml))
        except Exception as e:  # report and go on
            print(f"{repo}\tCRASH\t{type(e).__name__}: {e}", flush=True)
            continue
        dt = time.time() - t0
        (out / (repo.replace("/", "__") + ".json")).write_text(to_json(r), encoding="utf-8")
        fetched = sum(f.fetched or 0 for f in r.files)
        top = sorted({f"{f.rule}:{f.severity.display}" for f in r.findings if f.severity >= 2})
        c = r.counts()
        print(f"{repo}\t{(r.commit or '-')[:10]}\t{r.verdict}\t{c}\t{fetched/1e6:.1f}MB\t{dt:.0f}s\t{top}\terr={len(r.errors)}", flush=True)
