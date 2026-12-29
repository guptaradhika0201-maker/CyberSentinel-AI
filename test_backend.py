
import time
import json
import pandas as pd

from pathlib import Path

from src.rag.retrieval_pipeline import build_rag_pipeline

from src.workflows.cybersentinel_workflow import (
    build_workflow,
    run_workflow
)


def main():

    project_root = Path(__file__).resolve().parent

    processed_dir = project_root / "datasets" / "processed"

    print("=" * 60)
    print("CYBERSENTINEL AI - STANDALONE BACKEND")
    print("=" * 60)

    start_time = time.perf_counter()

    df_logs = pd.read_csv(
        processed_dir / "structured_ssh_logs.csv",
        dtype={"username": "string"}
    )

    df_logs["datetime"] = pd.to_datetime(
        df_logs["datetime"],
        errors="coerce"
    )

    print("Input logs:", len(df_logs))

    with build_rag_pipeline(
        project_root,
        device="cpu"
    ) as pipeline:

        intelligence_agent = pipeline["agent"]

        app = build_workflow(
            project_root,
            intelligence_agent
        )

        print("Workflow initialized successfully!")

        result = run_workflow(
            app,
            df_logs
        )

    execution_time = time.perf_counter() - start_time

    detection = result["threat_detection"]

    intelligence = result.get(
        "threat_intelligence", []
    )

    successful = sum(
        report.get("status") == "Success"
        for report in intelligence
    )

    print("\n" + "=" * 60)
    print("FINAL BACKEND RESULTS")
    print("=" * 60)

    print("Status:", result["execution_status"])

    print("Total logs:", len(df_logs))

    print("Flagged windows:",
          detection["flagged_windows"])

    print("Unique flagged IPs:",
          detection["unique_flagged_ips"])

    print("Successful reports:", successful)

    print("Errors:", result.get("errors", []))

    print("Execution time:",
          round(execution_time, 2), "seconds")

    print("PDF:", result.get("pdf_path"))

    print("JSON:", result.get("json_path"))

    assert result["execution_status"] == "Workflow Completed"

    assert not result.get("errors")

    assert detection["flagged_windows"] == 11

    assert detection["unique_flagged_ips"] == 7

    assert len(intelligence) == 11

    assert successful == 11

    assert Path(result["pdf_path"]).is_file()

    assert Path(result["json_path"]).is_file()

    print("\nALL STANDALONE BACKEND TESTS PASSED!")


if __name__ == "__main__":
    main()
