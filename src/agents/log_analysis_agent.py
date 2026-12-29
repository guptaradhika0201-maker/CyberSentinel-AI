import pandas as pd


class LogAnalysisAgent:

    def __init__(self, window_minutes=5, threshold=10):

        if window_minutes <= 0 or threshold <= 0:
            raise ValueError("Window and threshold must be positive.")

        self.agent_name = "Log Analysis Agent"
        self.window_minutes = window_minutes
        self.threshold = threshold

    @staticmethod
    def activity_level(count):

        if count >= 50:
            return "Very High"
        elif count >= 20:
            return "High"
        elif count >= 10:
            return "Elevated"
        elif count >= 5:
            return "Moderate"
        return "Low"

    def analyze(self, logs):

        failed = logs[
            logs["event_type"] == "Failed Password"
        ].copy()

        valid = failed.dropna(
            subset=["datetime", "source_ip"]
        )

        alerts = []

        window = pd.Timedelta(minutes=self.window_minutes)

        for ip, group in valid.groupby("source_ip"):

            group = group.sort_values("datetime")

            counts = (
                group.set_index("datetime")
                .rolling(window)["event_type"]
                .count()
            )

            peak_count = int(counts.max())

            if peak_count < self.threshold:
                continue

            end_time = counts.idxmax()
            start_time = end_time - window

            events = group[
                (group["datetime"] > start_time) &
                (group["datetime"] <= end_time)
            ]

            usernames = events["username"].dropna()

            alerts.append({
                "source_ip": ip,
                "window_start": start_time.isoformat(),
                "window_end": end_time.isoformat(),
                "failed_attempts": len(events),
                "unique_usernames": int(usernames.nunique()),
                "activity_level": self.activity_level(len(events)),
                "most_frequent_username": (
                    usernames.mode().iloc[0]
                    if not usernames.empty else None
                )
            })

        alerts.sort(
            key=lambda x: x["failed_attempts"],
            reverse=True
        )

        return {
            "agent_name": self.agent_name,
            "dataset": "OpenSSH",
            "total_log_entries": len(logs),
            "failed_password_events": len(failed),
            "successful_logins": int(
                (logs["event_type"] == "Successful Login").sum()
            ),
            "unique_source_ips": int(
                failed["source_ip"].nunique()
            ),
            "excluded_failure_events": len(failed) - len(valid),
            "flagged_source_ips": len(alerts),
            "analysis_window_minutes": self.window_minutes,
            "minimum_alert_threshold": self.threshold,
            "timestamp_year_is_placeholder": True,
            "alerts": alerts
        }


def log_analysis_node(state):

    agent = LogAnalysisAgent(
        window_minutes=5,
        threshold=10
    )

    result = agent.analyze(state["logs"])

    return {
        "log_analysis": result
    }
