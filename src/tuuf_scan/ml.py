"""The prompt-injection classifier: a local ONNX text-classification model, by default Tuuf MCP Firewall's B30
(OrhanOztas/tuuf-mcp-firewall). Runs on CPU with onnxruntime and tokenizers, without torch or transformers.

Long texts are cut into overlapping 1,500-character windows and the highest window score counts, as in the firewall.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODEL = "OrhanOztas/tuuf-mcp-firewall"
# Recommended thresholds of known models; anything else starts at 0.5.
KNOWN_THRESHOLDS = {
    "OrhanOztas/tuuf-mcp-firewall": 0.3,
    "protectai/deberta-v3-base-prompt-injection-v2": 0.9,
}
INJECTION_LABEL = re.compile(r"injection|unsafe|malicious|jailbreak|attack|^label_1$|^1$", re.I)

CHUNK_CHARS = 1500
MAX_CHUNKS = 32


class MLError(Exception):
    pass


@dataclass
class Score:
    score: float
    excerpt: str
    truncated: bool


def chunk_text(text: str, size: int = CHUNK_CHARS) -> list[str]:
    if not text.strip():
        return []
    if len(text) <= size:
        return [text]
    step = size - size // 8
    chunks = []
    start = 0
    while True:
        chunks.append(text[start : start + size])
        if start + size >= len(text):
            break
        start += step
    return chunks


def within_budget(chunks: list[str], max_chunks: int) -> list[str]:
    """Head and tail when over budget: injections tend to sit at either end."""
    if len(chunks) <= max_chunks:
        return chunks
    head = (max_chunks + 1) // 2
    return chunks[:head] + chunks[len(chunks) - (max_chunks - head) :]


class OnnxClassifier:
    def __init__(self, model_dir: str | os.PathLike, name: str | None = None, quantized: bool = False, threads: int = 0):
        try:
            import numpy as np  # noqa: F401
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as err:
            raise MLError("for the ML layer: pip install 'tuuf-llm-scanner[ml]'") from err
        d = Path(model_dir)
        # Some repos keep the ONNX export, tokenizer and config together in onnx/ (protectai), others at the root.
        if (d / "onnx" / "tokenizer.json").is_file() and (d / "onnx" / "config.json").is_file():
            meta_dir = d / "onnx"
        else:
            meta_dir = d
        weights = d / "onnx" / ("model_quantized.onnx" if quantized else "model.onnx")
        for f in (weights, meta_dir / "tokenizer.json", meta_dir / "config.json"):
            if not f.is_file():
                raise MLError(f"no model file: {f}")
        config = json.loads((meta_dir / "config.json").read_text("utf-8"))
        id2label = {int(k): v for k, v in (config.get("id2label") or {}).items()}
        hits = [i for i, label in id2label.items() if INJECTION_LABEL.search(str(label))]
        if not hits:
            raise MLError(f"no injection label: {id2label}")
        self.injection_index = hits[0]
        self.name = name or d.name
        self.tokenizer = Tokenizer.from_file(str(meta_dir / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=512)
        self.tokenizer.no_padding()
        opts = ort.SessionOptions()
        if threads > 0:
            opts.intra_op_num_threads = threads
        opts.enable_cpu_mem_arena = False
        self.session = ort.InferenceSession(str(weights), opts, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.session.get_inputs()}

    def _probabilities(self, texts: list[str]) -> list[float]:
        import numpy as np

        out = []
        for i in range(0, len(texts), 4):
            batch = self.tokenizer.encode_batch(texts[i : i + 4])
            width = max(len(e.ids) for e in batch)
            ids = np.zeros((len(batch), width), dtype=np.int64)
            mask = np.zeros((len(batch), width), dtype=np.int64)
            for row, e in enumerate(batch):
                ids[row, : len(e.ids)] = e.ids
                mask[row, : len(e.ids)] = 1
            feed = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.zeros_like(ids)
            feed = {k: v for k, v in feed.items() if k in self.inputs}
            logits = self.session.run(None, feed)[0]
            logits = logits - logits.max(axis=1, keepdims=True)
            probs = np.exp(logits) / np.exp(logits).sum(axis=1, keepdims=True)
            out.extend(float(p[self.injection_index]) for p in probs)
        return out

    def score(self, texts: list[str]) -> list[Score]:
        owners, chunks, results = [], [], []
        for i, text in enumerate(texts):
            all_chunks = chunk_text(text)
            kept = within_budget(all_chunks, MAX_CHUNKS)
            owners.extend([i] * len(kept))
            chunks.extend(kept)
            results.append(Score(0.0, "", len(kept) < len(all_chunks)))
        if chunks:
            for owner, chunk, p in zip(owners, chunks, self._probabilities(chunks)):
                r = results[owner]
                if p > r.score or not r.excerpt:
                    r.score, r.excerpt = p, re.sub(r"\s+", " ", chunk).strip()
        return results


def load_classifier(spec: str, token: str | None = None, quantized: bool = False) -> OnnxClassifier:
    """`spec` is a local model folder or a Hub repo id; a repo is fetched once into the Hugging Face cache."""
    if os.path.isdir(spec):
        return OnnxClassifier(spec, name=Path(spec).name, quantized=quantized)
    try:
        from huggingface_hub import snapshot_download
    except ImportError as err:
        raise MLError("huggingface_hub is required") from err
    weights = "onnx/model_quantized.onnx" if quantized else "onnx/model.onnx"
    patterns = ["config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", weights,
                "onnx/config.json", "onnx/tokenizer.json", "onnx/special_tokens_map.json", "onnx/tokenizer_config.json"]
    try:
        path = snapshot_download(spec, allow_patterns=patterns, token=token or os.environ.get("HF_TOKEN") or None)
    except Exception as err:  # noqa: BLE001
        raise MLError(f"{spec} could not be downloaded: {err}") from err
    return OnnxClassifier(path, name=spec, quantized=quantized)
