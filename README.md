# CyberSentinel AI

CyberSentinel AI turns structured OpenSSH logs into a queue of authentication events for analyst review. A Streamlit dashboard lets you inspect failed logins, compare detection signals, review MITRE ATT&CK passages and download incident reports.

![Authentication overview showing 2,000 log entries, 520 failed passwords, 11 flagged windows and 7 flagged IPs](docs/images/overview.png)

## What an analyst sees

In the sample run, one source made **54 failed attempts across 27 usernames** in five minutes. The dashboard surfaced [Credential Stuffing (T1110.004)](https://attack.mitre.org/techniques/T1110/004/) as a hypothesis. The logs do not establish where the credentials came from. The analyst can see the supporting passage and the evidence gap together.

![A possible security event with a mapped reference and an analyst review warning](docs/images/evidence.png)

The system maps a selected evidence ID back to a retrieved passage. This checks the source of the reference. The analyst still decides how well the passage explains the activity.

## How the workflow runs

```mermaid
flowchart TD
    A[Structured OpenSSH CSV] --> B[Log Analysis Agent]
    B --> C[Five-minute features by source IP]
    C --> D[Threat Detection Agent]
    D -->|No flags| E[Return status]
    D -->|Flagged windows| F[Threat Intelligence Agent]
    G[Qdrant and BM25] --> H[Rank fusion and reranking]
    H -->|MITRE passages| F
    F -->|Incomplete batch| I[Review errors and resume]
    F -->|Batch complete| J[Incident Report Agent]
    J --> K[PDF and JSON reports]
```

| Component | Role |
| --- | --- |
| Log analysis | Counts authentication events and finds bursts of at least ten failures in a rolling five-minute window per source. |
| Feature engineering | Groups attempts into fixed five-minute windows and summarizes failures, successes, usernames and ports. |
| Threat detection | Combines a failure threshold, Isolation Forest and an interquartile range rule to prioritize windows. |
| Threat intelligence | Retrieves candidate techniques, asks Gemini to select evidence IDs and checks the returned references. |
| Reporting | Writes the current run's outputs separately and generates downloadable PDF and JSON files. |

LangGraph routes each run. The recovery helper saves completed alerts and retries selected transient failures. For a window with no failures, the intelligence workflow can return insufficient evidence without assigning a technique.

## Results on the OpenSSH sample

| Metric | Observed value |
| --- | ---: |
| Log entries | 2,000 |
| Failed password events | 520 |
| Successful password events | 1 |
| Sources flagged by rolling log analysis | 6 |
| Fixed source/time windows | 39 |
| Windows flagged by any detector | 11 (28.2%) |
| Distinct sources in those windows | 7 |
| High / Medium / Review | 6 / 2 / 3 |
| Alerts processed in the completed standalone run | 11 of 11 |

The rule flagged 10 windows, Isolation Forest flagged 9 and IQR flagged 6. Their selections overlap. The rule and Isolation Forest agreed on 36 of 39 windows (92.31%). One additional window contained a successful login and zero failures. These results describe detector behavior on a small, unlabeled sample. They cannot establish precision, recall or a confirmed incident count.

### Retrieval experiment

The local collection contained **1,177 MITRE ATT&CK chunks**. Dense retrieval used `sentence-transformers/all-MiniLM-L6-v2` with 384-dimensional embeddings. The pipeline combined dense and BM25 ranks using reciprocal rank fusion, then scored up to 20 candidates with `cross-encoder/ms-marco-MiniLM-L6-v2` and retained five techniques.

Rewriting the query to emphasize authentication behavior changed how often an authentication-related technique appeared near the top. The comparison used the ten alerts with failed attempts.

| Candidate coverage | Original query | Reformulated query |
| --- | ---: | ---: |
| Top 1 | 0/10 | 8/10 |
| Top 3 | 6/10 | 10/10 |
| Top 5 | 10/10 | 10/10 |

Coverage measures whether the result list included a candidate from the selected technique family. Several techniques can fit the same counts, so a high rank alone cannot identify the actual technique.

## Local setup

The development run used Windows, Python 3.13.14, Streamlit 1.69.0 and Plotly 7.3.0. The dependency list records selected versions from that environment. A clean installation on another machine remains unverified. The original Torch build was `2.11.0+cu128` and the requirements file specifies the base version `2.11.0`.

### 1. Install the Python packages

Run from the project root in PowerShell. Skip environment creation if you already have a working project environment.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

### 2. Choose a mode

| Mode | What you need |
| --- | --- |
| CSV preview | A CSV with `datetime`, `source_ip`, `username` and `event_type`. No Gemini requests. |
| Saved analysis | Matching local run data in `workflow_runs/` and downloads in `reports/`. No Gemini requests. |
| Full analysis | The assets below, a compatible structured CSV and a Gemini API key. |

**A source-only checkout requires additional local assets for full analysis.** The app expects all columns in the reference CSV for full processing. Authentication events use the labels `Failed Password` and `Successful Login`. The preview groups timestamps in UTC. The sample year is a placeholder.

| Path | Purpose |
| --- | --- |
| `models/detection_config.json` | Feature and detection settings |
| `models/isolation_forest_v1.joblib` | Trusted model compatible with the feature schema and scikit-learn version |
| `retrieval_config.json` | Embedding, retrieval and reranking settings |
| `datasets/processed/structured_ssh_logs.csv` | Reference schema and sample test input |
| `datasets/processed/mitre_chunks_v2.json` | Text chunks for keyword retrieval |
| `datasets/processed/qdrant_db/` | Matching local collection, named `mitre_knowledge_base_v2` in the sample |

For live analysis, set `GEMINI_API_KEY` in a private local `.env` file. The tested model was `gemini-3.1-flash-lite`. Set `GEMINI_MODEL` to select a compatible model. Model weights may download on first use. Close other processes using the same local Qdrant directory.

### 3. Launch Streamlit

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address=127.0.0.1 --server.headless=true --theme.base=dark
```

Open [the local dashboard](http://127.0.0.1:8501). With no saved runs, choose **Log analysis** and upload a structured CSV. Changing the preview threshold changes the visible table only.

For full analysis, review the data-sharing notice, enable Gemini requests and select **Analyze uploaded logs**. The prompt includes aggregate authentication counts and retrieved MITRE passages. Requests may consume API quota. Select the new run under **Overview** or **Incident reports**.

![Incident reports page with PDF and JSON downloads for the selected run](docs/images/reports.png)

## Testing and recovery

Run these commands separately from the project root. Both can make live Gemini requests.

| PowerShell command | Purpose |
| --- | --- |
| `.\.venv\Scripts\python.exe test_backend.py` | Run the reference dataset and assert sample counts and report creation. |
| `.\.venv\Scripts\python.exe recover_backend.py` | Process the reference dataset and resume compatible saved alerts. |

The dashboard keeps upload checkpoints separate from the standalone recovery script. Review failures before retrying. Keep credentials, uploaded logs, reports, debug logs and recovery files private. Review any notebook outputs and screenshot details before publication.

## Roadmap

- Document a reproducible build for the model and knowledge base using redistributable inputs.
- Evaluate precision and recall using independently labeled windows from additional environments.
- Test missing evidence, partial failures and recovery with an offline model stub.

## References

- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)
- [LangGraph](https://github.com/langchain-ai/langgraph)
- [Qdrant](https://github.com/qdrant/qdrant)
