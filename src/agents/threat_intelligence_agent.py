class ThreatIntelligenceAgent:

    def __init__(
        self,
        retrieval_function,
        generation_function,
        description_function,
        validation_function
    ):

        self.agent_name = "Threat Intelligence Agent"

        self.retrieve = retrieval_function
        self.generate = generation_function
        self.describe = description_function
        self.validate = validation_function

    def analyze_alert(self, alert, alert_id):

        query = self.describe(alert)

        if alert["failed_attempts"] == 0 or not query:
            documents = []
        else:
            documents = self.retrieve(query)

        report = self.generate(alert, documents)

        for claim in report.get("hypotheses", []):

            claim["evidence_status"] = self.validate(
                claim, alert
            )

        return {
            "alert_id": alert_id,
            "priority": alert["priority"],
            "failed_attempts": int(alert["failed_attempts"]),
            "unique_usernames": int(alert["unique_usernames"]),
            "report": report,
            "status": "Success"
        }

    def analyze_batch(self, alerts):

        results = []

        for i, alert in enumerate(alerts, start=1):

            alert_id = f"ALERT-{i:03d}"

            try:

                result = self.analyze_alert(
                    alert, alert_id
                )

            except Exception as e:

                result = {
                    "alert_id": alert_id,
                    "status": "Error",
                    "error_type": type(e).__name__
                }

            results.append(result)

        return results
