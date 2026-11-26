"""Optional, lazy-loaded Hugging Face NER alongside deterministic IOC extraction."""

from __future__ import annotations

import os
from threading import Lock
from typing import Any

from .normalization import extract_indicators

DEFAULT_MODEL = "dslim/distilbert-NER"
CLASSIFICATION_RULES = {
    "malware_activity": ("malware", "trojan", "stealer", "worm", "backdoor"),
    "phishing": ("phishing", "credential harvesting", "spoofed login"),
    "command_and_control": ("command-and-control", "c2 server", "beaconing", "c2 infrastructure"),
    "exploit_activity": ("exploit", "exploited in the wild", "known exploited", "zero-day"),
    "ransomware": ("ransomware", "encrypted files", "ransom note"),
    "credential_theft": ("credential theft", "stolen credentials", "password dumping", "token theft"),
}
_pipeline: Any | None = None
_load_attempted = False
_load_error: str | None = None
_lock = Lock()


def model_status() -> dict[str, object]:
    configured_model = os.getenv("HF_NER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    if _pipeline is not None:
        return {"configured": True, "loaded": True, "model": configured_model, "task": "general_named_entity_recognition", "message": "Pretrained NER model loaded. Outputs are suggestions, not threat attribution."}
    if _load_error:
        return {"configured": True, "loaded": False, "model": configured_model, "task": "general_named_entity_recognition", "message": _load_error}
    if _load_attempted:
        return {"configured": True, "loaded": False, "model": configured_model, "task": "general_named_entity_recognition", "message": "The model has not loaded. Restart the API to retry."}
    try:
        import transformers  # noqa: F401
        import torch  # noqa: F401
        installed = True
    except ImportError:
        installed = False
    return {
        "configured": installed,
        "loaded": False,
        "model": configured_model,
        "task": "general_named_entity_recognition",
        "message": "Ready to load on first request." if installed else "Optional NLP packages are not installed; deterministic IOC extraction remains available.",
    }


def _get_pipeline():
    global _pipeline, _load_attempted, _load_error
    with _lock:
        if _pipeline is not None:
            return _pipeline
        if _load_attempted and _load_error:
            raise RuntimeError(_load_error)
        _load_attempted = True
        model_name = os.getenv("HF_NER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
        try:
            from transformers import pipeline

            _pipeline = pipeline(
                "token-classification",
                model=model_name,
                aggregation_strategy="simple",
                device=-1,
            )
            _load_error = None
            return _pipeline
        except Exception as exc:
            _load_error = f"Pretrained NER is unavailable ({type(exc).__name__}). Deterministic IOC extraction still works."
            raise RuntimeError(_load_error) from exc


def analyze_text(text: str) -> dict[str, object]:
    """Always extract validated IOCs; add optional, explicitly unverified NER suggestions."""
    indicators = [
        {"type": kind, "value": value, "method": "deterministic_regex_and_validation"}
        for kind, value in extract_indicators(text)
    ]
    entities: list[dict[str, object]] = []
    lowered = text.casefold()
    classifications = []
    for label, terms in CLASSIFICATION_RULES.items():
        matched = [term for term in terms if term in lowered]
        if matched:
            classifications.append({
                "label": label,
                "matched_terms": matched,
                "method": "deterministic_keyword_rules",
                "confidence": "not probabilistic",
                "status": "analyst_review_suggested",
            })
    try:
        predictions = _get_pipeline()(text[:12000], truncation=True)
        for prediction in predictions:
            label = str(prediction.get("entity_group") or prediction.get("entity") or "UNKNOWN").upper()
            value = str(prediction.get("word") or "").strip()
            if not value:
                continue
            # The general model does not have threat-specific classes. Keep every
            # result as a generic candidate and never persist it as attribution.
            entities.append({
                "text": value,
                "model_label": label,
                "score": round(float(prediction.get("score", 0)), 4),
                "method": "hugging_face_general_ner",
                "verification_status": "unverified_model_suggestion",
                "warning": "General English NER is not trained to establish malware or threat actor identity.",
            })
        nlp = {"loaded": True, "model": os.getenv("HF_NER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL, "entities": entities}
    except RuntimeError as exc:
        nlp = {"loaded": False, "model": os.getenv("HF_NER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL, "entities": [], "message": str(exc)}
    except Exception as exc:
        # Optional inference must not turn a valid IOC analysis into a failed API request.
        nlp = {
            "loaded": False,
            "model": os.getenv("HF_NER_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL,
            "entities": [],
            "message": f"Pretrained NER inference failed ({type(exc).__name__}); deterministic extraction remains available.",
        }
    return {
        "indicators": indicators,
        "indicator_extraction": "deterministic",
        "contextual_ner": nlp,
        "text_classification": {"method": "deterministic_keyword_rules", "candidates": classifications},
        "note": "NER entities are unverified suggestions. Do not infer threat actor attribution from NER output.",
    }
