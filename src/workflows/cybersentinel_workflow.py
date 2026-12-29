
import json
import shutil
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from datetime import datetime
from uuid import uuid4
from typing import TypedDict, Any

from langgraph.graph import StateGraph, START, END

from src.agents.log_analysis_agent import LogAnalysisAgent
from src.agents.threat_detection_agent import ThreatDetectionAgent
from src.agents.incident_report_agent import IncidentReportAgent


class CyberSentinelState(TypedDict, total=False):

    logs: pd.DataFrame
    log_analysis: dict
    features: pd.DataFrame
    threat_detection: dict
    threat_intelligence: list
    incident_report: dict
    pdf_path: str
    json_path: str
    execution_status: str
    errors: list


def build_workflow(project_root, intelligence_agent):

    project_root = Path(project_root)

    model_dir = project_root / "models"

    reports_dir = project_root / "reports"

    reports_dir.mkdir(parents=True, exist_ok=True)

    with open(
        model_dir / "detection_config.json",
        "r",
        encoding="utf-8"
    ) as f:

        detection_config = json.load(f)

    isolation_model = joblib.load(
        model_dir / "isolation_forest_v1.joblib"
    )

    log_agent = LogAnalysisAgent(
        window_minutes=5,
        threshold=10
    )

    detection_agent = ThreatDetectionAgent(
        model=isolation_model,
        config=detection_config
    )

    report_agent = IncidentReportAgent()


    def log_analysis_node(state):

        print("Executing Log Analysis Agent...")

        result = log_agent.analyze(state["logs"])

        print("Log analysis completed!")
        print("Total logs:", result["total_log_entries"])
        print("Flagged IPs:", result["flagged_source_ips"])

        return {
            "log_analysis": result,
            "execution_status": "Log Analysis Completed"
        }


    def feature_engineering_node(state):

        print("Executing Feature Engineering...")

        logs = state["logs"].copy()

        auth_logs = logs[
            logs["event_type"].isin([
                "Failed Password",
                "Successful Login"
            ])
        ].dropna(
            subset=["source_ip", "datetime"]
        ).copy()

        window = detection_config["window_minutes"]

        auth_logs["time_window"] = (
            auth_logs["datetime"].dt.floor(f"{window}min")
        )

        auth_logs["failed"] = (
            auth_logs["event_type"] == "Failed Password"
        ).astype(int)

        auth_logs["success"] = (
            auth_logs["event_type"] == "Successful Login"
        ).astype(int)

        features = (
            auth_logs.groupby(["source_ip", "time_window"])
            .agg(
                total_attempts=("event_type", "size"),
                failed_attempts=("failed", "sum"),
                successful_attempts=("success", "sum"),
                unique_usernames=("username", "nunique"),
                unique_ports=("source_port", "nunique")
            )
            .reset_index()
        )

        features["failure_ratio"] = (
            features["failed_attempts"]
            / features["total_attempts"]
        )

        print("Feature engineering completed!")
        print("Feature shape:", features.shape)

        return {
            "features": features,
            "execution_status": "Feature Engineering Completed"
        }


    def threat_detection_node(state):

        print("Executing Threat Detection Agent...")

        features = state["features"]

        if features.empty:

            result = {
                "total_windows": 0,
                "flagged_windows": 0,
                "unique_flagged_ips": 0,
                "priority_distribution": {},
                "alerts": []
            }

        else:

            result = detection_agent.generate_report(features)

        print("Threat detection completed!")
        print("Flagged windows:", result["flagged_windows"])

        return {
            "threat_detection": result,
            "execution_status": "Threat Detection Completed"
        }


    def threat_intelligence_node(state: CyberSentinelState):

        print("Executing Threat Intelligence Agent...")

        alerts = state["threat_detection"]["alerts"]

        if not alerts:

            return {
                "threat_intelligence": [],
                "execution_status": "No Alerts Available"
            }

        reports = intelligence_agent.analyze_batch(alerts)

        successful = sum(
            report.get("status") == "Success"
            for report in reports
        )

        failed = len(alerts) - successful

        print("Total alerts:", len(alerts))
        print("Successful reports:", successful)
        print("Processing errors:", failed)

        errors = list(state.get("errors", []))

        if failed or len(reports) != len(alerts):

            errors.append(
                "Threat intelligence processing incomplete."
            )

            status = "Threat Intelligence Incomplete"

        else:

            status = "Threat Intelligence Completed"

        return {
            "threat_intelligence": reports,
            "execution_status": status,
            "errors": errors
        }


    def incident_report_node(state: CyberSentinelState):

        print("Executing Incident Report Agent...")

        run_id = (
            datetime.now().strftime("%Y%m%d_%H%M%S")
            + "_"
            + uuid4().hex[:8]
        )

        run_root = project_root / "workflow_runs" / run_id

        run_processed = run_root / "datasets" / "processed"

        run_processed.mkdir(parents=True, exist_ok=True)

        (run_root / "reports").mkdir(
            parents=True,
            exist_ok=True
        )

        outputs = {
            "log_analysis_output.json":
                state["log_analysis"],

            "threat_detection_output.json":
                state["threat_detection"],

            "threat_intelligence_output.json":
                state["threat_intelligence"]
        }

        def json_converter(value):

            if isinstance(value, np.generic):
                return value.item()

            if isinstance(value, (pd.Timestamp, datetime)):
                return value.isoformat()

            raise TypeError(f"Unsupported type: {type(value)}")

        for filename, data in outputs.items():

            with open(
                run_processed / filename,
                "w",
                encoding="utf-8"
            ) as f:

                json.dump(
                    data,
                    f,
                    indent=4,
                    default=json_converter,
                    allow_nan=False
                )

        pdf_path, json_path = report_agent.generate(run_root)

        pdf_path = Path(pdf_path)
        json_path = Path(json_path)

        for path in [pdf_path, json_path]:

            if not path.is_file() or path.stat().st_size == 0:
                raise RuntimeError(f"Invalid report: {path}")

        with open(json_path, "r", encoding="utf-8") as f:
            incident_summary = json.load(f)

        reports_dir.mkdir(parents=True, exist_ok=True)

        final_pdf = reports_dir / f"CyberSentinel_{run_id}.pdf"
        final_json = reports_dir / f"CyberSentinel_{run_id}.json"

        shutil.copy2(pdf_path, final_pdf)
        shutil.copy2(json_path, final_json)

        print("Incident report generated successfully!")

        return {
            "incident_report": incident_summary,
            "pdf_path": str(final_pdf),
            "json_path": str(final_json),
            "execution_status": "Workflow Completed"
        }


    def route_after_detection(state: CyberSentinelState):

        detection = state["threat_detection"]

        flagged_windows = detection["flagged_windows"]
        alerts = detection["alerts"]

        if flagged_windows != len(alerts):
            raise ValueError("Alert count mismatch detected.")

        if flagged_windows > 0:
            return "threat_intelligence"

        return "no_alerts"


    def route_after_intelligence(state: CyberSentinelState):

        reports = state.get("threat_intelligence", [])

        expected = state["threat_detection"]["flagged_windows"]

        if state.get("errors"):
            return "error"

        if len(reports) != expected:
            return "error"

        if any(
            report.get("status") != "Success"
            for report in reports
        ):
            return "error"

        return "generate_report"


    def no_alert_node(state: CyberSentinelState):

        print("Executing no-alert branch...")

        total_windows = state["threat_detection"]["total_windows"]

        if total_windows == 0:
            status = "No Eligible Authentication Windows"
        else:
            status = "Completed - No Alerts Detected"

        return {
            "threat_intelligence": [],
            "execution_status": status
        }


    def error_node(state: CyberSentinelState):

        print("Workflow requires review.")

        errors = list(state.get("errors", []))

        if not errors:
            errors.append(
                "Incomplete threat intelligence reports."
            )

        return {
            "execution_status": "Workflow Requires Review",
            "errors": errors
        }



    workflow = StateGraph(CyberSentinelState)

    workflow.add_node(
        "analyze_logs",
        log_analysis_node
    )

    workflow.add_node(
        "engineer_features",
        feature_engineering_node
    )

    workflow.add_node(
        "detect_threats",
        threat_detection_node
    )

    workflow.add_node(
        "analyze_intelligence",
        threat_intelligence_node
    )

    workflow.add_node(
        "generate_report",
        incident_report_node
    )

    workflow.add_node(
        "no_alerts",
        no_alert_node
    )

    workflow.add_node(
        "handle_error",
        error_node
    )

    workflow.add_edge(START, "analyze_logs")

    workflow.add_edge(
        "analyze_logs",
        "engineer_features"
    )

    workflow.add_edge(
        "engineer_features",
        "detect_threats"
    )

    workflow.add_conditional_edges(
        "detect_threats",
        route_after_detection,
        {
            "threat_intelligence": "analyze_intelligence",
            "no_alerts": "no_alerts"
        }
    )

    workflow.add_conditional_edges(
        "analyze_intelligence",
        route_after_intelligence,
        {
            "generate_report": "generate_report",
            "error": "handle_error"
        }
    )

    workflow.add_edge("generate_report", END)
    workflow.add_edge("no_alerts", END)
    workflow.add_edge("handle_error", END)

    return workflow.compile()


def run_workflow(app, logs):

    initial_state = {
        "logs": logs.copy(),
        "execution_status": "Started",
        "errors": []
    }

    return app.invoke(initial_state)
