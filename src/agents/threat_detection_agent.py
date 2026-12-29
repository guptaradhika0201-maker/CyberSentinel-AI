import numpy as np
import pandas as pd
import json

class ThreatDetectionAgent:

    def __init__(self, model, config):

        self.agent_name = "Threat Detection Agent"
        self.model = model
        self.config = config

    @staticmethod
    def assign_priority(row):

        if row["detector_votes"] == 3:
            return "High"

        elif (
            row["ml_anomaly"] == 1
            and row["volume_flag"] == 1
        ):
            return "Medium"

        elif row["detector_votes"] >= 1:
            return "Review"

        return "Unflagged"

    def detect(self, features):

        df = features.copy()

        columns = self.config["feature_columns"]

        X = df[columns]

        if X.empty:
            raise ValueError("No feature windows available.")

        if not np.isfinite(X.to_numpy()).all():
            raise ValueError("Invalid feature values detected.")

        # Rule-based detection
        df["rule_anomaly"] = (
            df["failed_attempts"]
            >= self.config["rule_threshold"]
        ).astype(int)

        # Machine learning detection
        df["ml_anomaly"] = (
            self.model.predict(X) == -1
        ).astype(int)

        df["anomaly_score"] = (
            -self.model.score_samples(X)
        )

        # Statistical detection
        df["statistical_anomaly"] = (
            df["failed_attempts"]
            > self.config["iqr_threshold"]
        ).astype(int)

        # Combine detector outputs
        df["detector_votes"] = (
            df["rule_anomaly"]
            + df["ml_anomaly"]
            + df["statistical_anomaly"]
        )

        df["volume_flag"] = (
            (df["rule_anomaly"] == 1) |
            (df["statistical_anomaly"] == 1)
        ).astype(int)

        df["priority"] = df.apply(
            self.assign_priority,
            axis=1
        )

        return df

    def generate_report(self, features):

        results = self.detect(features)

        alerts = results[
            results["priority"] != "Unflagged"
        ].copy()

        priority_order = {
            "High": 1,
            "Medium": 2,
            "Review": 3
        }

        alerts["priority_rank"] = (
            alerts["priority"].map(priority_order)
        )

        alerts = alerts.sort_values(
            ["priority_rank", "anomaly_score"],
            ascending=[True, False]
        )

        output_columns = [
            "source_ip",
            "time_window",
            "total_attempts",
            "failed_attempts",
            "successful_attempts",
            "unique_usernames",
            "anomaly_score",
            "rule_anomaly",
            "ml_anomaly",
            "statistical_anomaly",
            "detector_votes",
            "priority"
        ]

        return {
            "agent_name": self.agent_name,
            "total_windows": len(results),
            "flagged_windows": len(alerts),
            "unique_flagged_ips": int(
                alerts["source_ip"].nunique()
            ),
            "timestamp_year_is_placeholder": True,
            "priority_distribution": {
                k: int(v)
                for k, v in results[
                    "priority"
                ].value_counts().items()
            },
            "alerts": json.loads(
                alerts[output_columns].to_json(
                    orient="records",
                    date_format="iso"
                )
            )
        }
