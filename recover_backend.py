"""Run from the CyberSentinel-AI root. Keep .cybersentinel-recovery private.
Use --fresh to bypass cached successes. Only run one process at a time.
"""
import argparse
import hashlib
import json
import os
import random
import re
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def write_json(path, data):
    tmp = path.with_suffix("." + uuid.uuid4().hex + ".tmp")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, allow_nan=False,
                                  indent=2), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def diagnose(error):
    # Never persist raw exception strings, prompts, logs or API keys.
    msg = str(error).lower()
    code = getattr(error, "code", None) or getattr(error, "status_code", None)
    match = re.search(r"\b(400|401|403|404|408|429|500|502|503|504)\b", msg)
    code = str(code or (match.group(0) if match else ""))
    if "per day" in msg or "perday" in msg or "daily quota" in msg:
        return "daily quota", False
    if code in ("408", "429", "500", "502", "503", "504"):
        return "HTTP " + code, True
    if code in ("400", "401", "403", "404"):
        return "HTTP " + code, False
    if any(x in msg for x in ("timed out", "timeout", "connection reset")) or isinstance(error, TimeoutError):
        return "timeout or connection reset", True
    if isinstance(error, json.JSONDecodeError) or "expecting value" in msg or "jsondecodeerror" in msg:
        return "invalid JSON", False
    if "hypotheses" in msg:
        return "hypotheses format", False
    if "nonetype" in msg:
        return "unexpected None", False
    return type(error).__name__ if isinstance(error, Exception) else "agent returned error", False


class RecoveryAgent:
    def __init__(self, agent, directory, fresh=False):
        self.agent, self.directory, self.fresh = agent, Path(directory), fresh
        self.directory.mkdir(parents=True, exist_ok=True)
        self.last_error = None
        # Observe exceptions before the original batch handler can swallow them.
        stages = {"improved_event_description": "description",
                  "retrieve_and_rerank": "retrieval",
                  "grounded_intelligence_v2": "generation",
                  "assess_evidence_sufficiency": "validation"}
        for name, fn in list(getattr(agent, "__dict__", {}).items()):
            stage = stages.get(getattr(fn, "__name__", ""))
            if stage:
                setattr(agent, name, self.observe(fn, stage))

    def observe(self, fn, stage):
        def wrapped(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                self.last_error = (stage, exc)
                raise
        return wrapped

    @staticmethod
    def valid(row, alert, aid):
        if not isinstance(row, dict) or row.get("status") != "Success" or row.get("alert_id") != aid:
            return False
        if any(row.get(k) != alert[k] for k in ("priority", "failed_attempts", "unique_usernames")):
            return False
        report = row.get("report")
        if not isinstance(report, dict) or not isinstance(report.get("hypotheses"), list):
            return False
        return all(isinstance(h, dict) and h.get("reference_verified") is True
                   and h.get("technique_id") and h.get("original_evidence")
                   for h in report["hypotheses"])

    def analyze_batch(self, alerts):
        batch = json.dumps(alerts, default=str, sort_keys=True).encode()
        folder = self.directory / hashlib.sha256(batch).hexdigest()[:24]
        folder.mkdir(exist_ok=True)
        print("Private checkpoint directory:", folder)
        results = []
        for i, alert in enumerate(alerts, 1):
            aid = f"ALERT-{i:03d}"
            file = folder / (aid + ".json")
            if self.fresh and file.exists():
                file.replace(file.with_suffix("." + uuid.uuid4().hex + ".bak"))
            if file.exists():
                try:
                    saved = json.loads(file.read_text(encoding="utf-8"))
                except (UnicodeError, json.JSONDecodeError):
                    saved = None
                if self.valid(saved, alert, aid):
                    print(aid, "resumed")
                    results.append(saved)
                    continue
            for attempt in range(1, 4):
                self.last_error = None
                try:
                    row, = self.agent.analyze_batch([alert])
                    # Single-item calls restart numbering at 001.
                    row = dict(row, alert_id=aid)
                    if self.valid(row, alert, aid):
                        write_json(file, row)
                        results.append(row)
                        print(aid, "saved")
                        break
                    detail = row.get("error") or row.get("message") or "invalid report"
                except OSError as exc:
                    if not self.last_error:
                        raise
                    detail = exc
                except Exception as exc:
                    detail = exc
                stage, detail = self.last_error or ("batch or report check", detail)
                reason, transient = diagnose(detail)
                message = f"{aid} | {stage} | {reason} | attempt {attempt}"
                print(message)
                with (folder / "errors.log").open("a", encoding="utf-8") as log:
                    log.write(time.strftime("%Y-%m-%d %H:%M:%S ") + message + "\n")
                if not transient or attempt == 3:
                    results.append({"alert_id": aid, "status": "Error", "error": message})
                    break
                time.sleep((5 if reason == "HTTP 429" else 2) * 2**(attempt - 1) + random.random())
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh", action="store_true")
    args = parser.parse_args()
    import pandas as pd
    from src.rag.retrieval_pipeline import build_rag_pipeline
    from src.workflows.cybersentinel_workflow import build_workflow, run_workflow

    data = ROOT / "datasets" / "processed"
    csv = data / "structured_ssh_logs.csv"
    logs = pd.read_csv(csv, dtype={"username": "string"})
    logs["datetime"] = pd.to_datetime(logs["datetime"], errors="coerce")
    fingerprint = hashlib.sha256()
    for path in [csv, data / "mitre_chunks_v2.json", ROOT / "retrieval_config.json",
                 ROOT / "models" / "detection_config.json", Path(__file__),
                 *sorted((ROOT / "src").rglob("*.py"))]:
        fingerprint.update(path.relative_to(ROOT).as_posix().encode())
        fingerprint.update(hashlib.sha256(path.read_bytes()).digest())
    with build_rag_pipeline(ROOT, device="cpu") as pipeline:
        fingerprint.update(str(pipeline["gemini_model"]).encode())
        cache = ROOT / ".cybersentinel-recovery" / fingerprint.hexdigest()[:24]
        agent = RecoveryAgent(pipeline["agent"], cache, args.fresh)
        state = run_workflow(build_workflow(ROOT, agent), logs)
    rows = state.get("threat_intelligence", [])
    total = state["threat_detection"]["flagged_windows"]
    count = sum(r.get("status") == "Success" for r in rows)
    print(state["execution_status"], f"({count}/{total} successful)")
    if state["execution_status"] != "Workflow Completed" or state.get("errors") or count != total:
        raise SystemExit("Review required. Check errors.log before resuming.")
    for key in ("pdf_path", "json_path"):
        path = Path(state[key])
        if not path.is_file() or not path.stat().st_size:
            raise SystemExit("Invalid output: " + key)
        print(key, path)


if __name__ == "__main__":
    main()
