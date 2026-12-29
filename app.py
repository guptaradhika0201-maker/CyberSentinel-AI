"""CyberSentinel • Local workspace for saved workflow runs and structured SSH CSVs."""
from pathlib import Path
import json
import io
import re
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "workflow_runs"
REPORTS = ROOT / "reports"
COLORS = {"High": "#ff8078", "Medium": "#ffbf63", "Review": "#73bafa"}
TEAL = "#45dec0"
st.set_page_config(page_title="CyberSentinel AI", page_icon="🛡️", layout="wide")
st.markdown("""<style>
[data-testid=stAppViewContainer]{background:radial-gradient(ellipse at 90% 0%,#0b2932,transparent 55%),#08111d}
[data-testid=stSidebar]{background:#0d1929;border-right:1px solid #223449}
[data-testid=stMetric]{background:#102032;border:1px solid #233950;border-radius:14px;padding:16px}
[data-testid=stMetricValue]{font-weight:650;letter-spacing:-1px}
.block-container{max-width:1480px;padding-top:3.6rem}
.kicker{font-size:12px;letter-spacing:2px;color:#52dfc4;font-weight:700}
h1,h2,h3{letter-spacing:-.035em}
</style>""",unsafe_allow_html=True)


def read_run(run):
    base = run / "datasets" / "processed"
    def load(name):
        return json.loads((base / (name + "_output.json")).read_text(encoding="utf-8"))
    logs, detection, reports = map(load, ("log_analysis","threat_detection","threat_intelligence"))
    alerts = detection["alerts"]
    if len(alerts) != detection["flagged_windows"] or len(reports) != len(alerts):
        raise ValueError("Alert counts differ across the run files.")
    by_id = {r["alert_id"]:r for r in reports}
    rows = []
    for i, a in enumerate(alerts, 1):
        aid = f"ALERT-{i:03d}"
        r = by_id[aid]
        if r.get("status") != "Success" or any(a[k] != r[k] for k in ("failed_attempts","unique_usernames","priority")):
            raise ValueError("Report mismatch for " + aid)
        rows.append({"Alert":aid,"Priority":a["priority"],"Source IP":a.get("source_ip","—"),
                     "Failures":a["failed_attempts"],"Successes":a.get("successful_attempts"),
                     "Usernames":a["unique_usernames"],"Hypotheses":len(r["report"].get("hypotheses",[]))})
    return logs, detection, by_id, pd.DataFrame(rows)


def metrics(items):
    for col, (label, val) in zip(st.columns(len(items)), items):
        col.metric(label, val)


def chart(frame):
    fig = go.Figure()
    for name, color in COLORS.items():
        f = frame[frame.Priority == name]
        fig.add_bar(x=f.Alert, y=f.Failures, name=name, marker_color=color,
                    text=f.Failures, textposition="outside", cliponaxis=False,
                    hovertemplate="%{x} · %{y} failed attempts<extra>"+name+"</extra>")
    fig.update_layout(barmode="stack",height=390,margin=dict(l=65,r=22,t=62,b=90),
        plot_bgcolor="rgba(0,0,0,0)",paper_bgcolor="rgba(0,0,0,0)",font_color="#c6d8e9",
        legend=dict(orientation="h",y=1.15,x=0,traceorder="normal"),showlegend=True,
        xaxis=dict(automargin=True, tickmode="array",tickvals=list(frame.Alert),ticktext=list(frame.Alert),categoryorder="array",categoryarray=list(frame.Alert),tickangle=-30),
        yaxis=dict(automargin=True,tickformat=",d",gridcolor="#21364b",rangemode="tozero",range=[0,max(1,frame.Failures.max()*1.19)]))
    st.plotly_chart(fig, width="stretch", theme=None)



def analyze_upload(df, payload):
    import hashlib
    import sys
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from recover_backend import RecoveryAgent
    from src.rag.retrieval_pipeline import build_rag_pipeline
    from src.workflows.cybersentinel_workflow import build_workflow, run_workflow
    digest = hashlib.sha256(payload)
    for path in [ROOT/"retrieval_config.json", ROOT/"models/detection_config.json",
                 ROOT/"datasets/processed/mitre_chunks_v2.json", ROOT/"recover_backend.py",
                 *sorted((ROOT/"src").rglob("*.py"))]:
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    with build_rag_pipeline(ROOT, device="cpu") as pipeline:
        digest.update(str(pipeline["gemini_model"]).encode())
        cache = ROOT/".cybersentinel-recovery"/"uploads"/digest.hexdigest()
        agent = RecoveryAgent(pipeline["agent"], cache)
        return run_workflow(build_workflow(ROOT,agent),df.copy())


def upload_controls(f):
    st.divider()
    st.subheader("Run the full workflow")
    template = ROOT/"datasets/processed/structured_ssh_logs.csv"
    if not template.is_file():
        st.info("The project’s structured SSH sample is required for schema validation.")
        return
    schema = list(pd.read_csv(template,nrows=0).columns)
    payload = f.getvalue()
    df = pd.read_csv(io.BytesIO(payload),dtype={"username":"string"})
    absent = sorted(set(schema)-set(df.columns))
    if absent:
        st.info("For full analysis, include the sample columns. Missing — "+", ".join(absent))
        return
    df = df[schema].copy()
    df["datetime"] = pd.to_datetime(df.datetime, errors="coerce",utc=True).dt.tz_localize(None)
    auth = df.event_type.isin(["Failed Password","Successful Login"])
    if not auth.any() or df.loc[auth,["source_ip","datetime","username"]].isna().any().any():
        st.warning("Check authentication event labels, source IPs, timestamps and usernames before analysis.")
        return
    st.caption("Uses your local agents and CPU. Gemini receives authentication counts and retrieved MITRE passages. API quota may apply. Reports and recovery files stay in this project. Matching uploads can reuse saved alerts.")
    import hashlib
    key = hashlib.sha256(payload).hexdigest()
    enabled = st.checkbox("Allow Gemini requests for this file", key="consent_"+key)
    if st.button("Analyze uploaded logs",type="primary",disabled=not enabled):
        st.session_state.pop("upload_result",None)
        try:
            with st.spinner("Running detection, intelligence and reporting…"):
                result = analyze_upload(df,payload)
        except Exception as exc:
            st.error(f"Workflow stopped ({type(exc).__name__}). Check project files and the local server terminal. Close any other process using Qdrant.")
            return
        det = result.get("threat_detection",{})
        st.session_state.upload_result = (key,result.get("execution_status","Unknown"),
                                          det.get("flagged_windows",0),result.get("pdf_path"))
    saved = st.session_state.get("upload_result")
    if saved and saved[0]==key:
        _, status, count, pdf = saved
        if status=="Workflow Completed" and pdf:
            name=Path(pdf).stem.removeprefix("CyberSentinel_")
            st.success(f"{count} flagged windows. Open Overview or Incident reports and select {name}.")
        elif count:
            st.warning(f"{status} · {count} flagged windows. Check the recovery log before retrying.")
        else:
            st.info(status)


def preview():
    st.title("Log analysis")
    st.caption("Preview locally first. Full analysis runs only when you approve it below.")
    f = st.file_uploader("Choose a structured OpenSSH CSV",type="csv")
    if not f:
        st.info("Try datasets/processed/structured_ssh_logs.csv. Required columns are datetime, source_ip, username and event_type.")
        return
    if f.size > 25 * 1024**2:
        st.error("This preview accepts files up to 25 MB.")
        return
    try:
        df = pd.read_csv(io.BytesIO(f.getvalue()),dtype="string")
        missing = {"datetime","source_ip","event_type","username"} - set(df)
        if missing:
            raise ValueError("Missing columns — " + ", ".join(sorted(missing)))
        df["datetime"] = pd.to_datetime(df.datetime,errors="coerce",utc=True)
        failed = df[df.event_type.eq("Failed Password")].copy()
        valid = failed.dropna(subset=["datetime","source_ip"]).copy()
        valid["Window"] = valid.datetime.dt.floor("5min")
        grouped = valid.groupby(["Window","source_ip"]).agg(Failures=("event_type","size"),
                    Usernames=("username","nunique")).reset_index().sort_values("Failures",ascending=False)
        metrics([("Log entries",len(df)),("Failed passwords",len(failed)),
                 ("Successful logins",int(df.event_type.eq("Successful Login").sum())),
                 ("Excluded failures",len(failed)-len(valid))])
        st.subheader("Failures by source and fixed five-minute window")
        threshold = st.number_input("Minimum failures to display",1,value=10)
        st.dataframe(grouped[grouped.Failures >= threshold],hide_index=True,width="stretch")
        st.caption("Timestamps are parsed as UTC. This table uses a count threshold only. The saved detection runs also use Isolation Forest and IQR.")
        upload_controls(f)
    except (ValueError,UnicodeError,pd.errors.ParserError) as exc:
        st.error(str(exc))


def main():
    with st.sidebar:
        st.markdown('<div class="kicker">◈ &nbsp; CYBERSENTINEL AI</div>',unsafe_allow_html=True)
        st.caption("OpenSSH security workspace")
        st.divider()
        page = st.radio("Workspace", ["Overview","Threat detection","Threat intelligence",
                          "Incident reports","Log analysis","System information"],label_visibility="collapsed")
        runs = sorted([p for p in RUNS.glob("*") if p.is_dir() and re.fullmatch(r"\d{8}_\d{6}_[a-fA-F0-9]+",p.name)
                       and (p/"datasets/processed/threat_intelligence_output.json").is_file()], reverse=True)
        st.divider()
        if page != "Log analysis" and runs:
            run = st.selectbox("Saved run",runs,format_func=lambda p:p.name)
        st.caption("Optional Gemini analysis" if page=="Log analysis" else "Saved results · No Gemini requests")
    if page == "Log analysis":
        preview()
        return
    if not runs:
        st.warning("No saved runs found. Place app.py beside the workflow_runs folder in your CyberSentinel-AI project.")
        return
    try:
        logs, det, reports, df = read_run(run)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        st.error(f"Could not verify this run. Check the three JSON files in {run.name}. Details: {exc}")
        return
    st.markdown('<div class="kicker">OPENSSH &nbsp; / &nbsp; SAVED ANALYSIS</div>',unsafe_allow_html=True)
    st.title(page if page != "Overview" else "Authentication overview")
    st.caption("Run " + run.name + "   ·   Five-minute windows")
    if logs.get("timestamp_year_is_placeholder"):
        st.caption("Log analysis marks the timestamp year as a placeholder.")
    if df.empty:
        st.info("No alerts in this run.")
        return
    claims = [h for r in reports.values() for h in r["report"].get("hypotheses",[])]
    if page == "Overview":
        metrics([("Log entries",f'{logs["total_log_entries"]:,}'),("Failed passwords",logs["failed_password_events"]),
                 ("Flagged windows",f'{len(df)} / {det["total_windows"]}'),("Flagged IPs",det["unique_flagged_ips"])])
        left,right=st.columns([2.3,1])
        with left:
            st.subheader("Failed logins by alert")
            chart(df)
        with right:
            st.subheader("Alert priority")
            counts=[int(df.Priority.eq(p).sum()) for p in COLORS]
            fig=go.Figure(go.Pie(labels=list(COLORS),values=counts,hole=.74,sort=False,
                marker_colors=list(COLORS.values()),textinfo="value",textposition="inside",
                hovertemplate="%{label} · %{value}<extra></extra>"))
            fig.update_layout(height=390,paper_bgcolor="rgba(0,0,0,0)",font_color="#dbeafa",
                margin=dict(l=8,r=8,t=20,b=8),legend=dict(orientation="h",x=.5,xanchor="center",y=-.08),
                annotations=[dict(text=f"<b>{len(df)}</b><br>alerts",showarrow=False,font_size=20)])
            st.plotly_chart(fig,width="stretch",theme=None)
        st.subheader("Highest failure counts")
        st.dataframe(df.nlargest(5,"Failures"),hide_index=True,width="stretch")
        st.caption("An anomaly is a review signal. A window can be flagged even when it contains only a successful login.")
    elif page == "Threat detection":
        priorities = st.multiselect("Priority", list(COLORS), default=list(COLORS))
        ip = st.selectbox("Source IP",["All"]+sorted(df["Source IP"].unique().tolist()))
        view=df[df.Priority.isin(priorities)]
        if ip!="All":
            view=view[view["Source IP"]==ip]
        st.caption(f"{len(view)} of {len(df)} flagged windows")
        if len(view):
            chart(view)
        st.dataframe(view,hide_index=True,width="stretch")
        st.caption("The log agent flags sources using rolling windows. Threat detection combines fixed-window rules, IQR and Isolation Forest.")
    elif page == "Threat intelligence":
        aid = st.selectbox("Alert",list(df.Alert),key="alert_"+run.name)
        report=reports[aid]["report"]
        st.dataframe(df[df.Alert==aid],hide_index=True,width="stretch")
        st.subheader(report.get("classification","Assessment"))
        st.write(report.get("event_summary") or "No event summary supplied.")
        if not report.get("hypotheses"):
            st.info("No retained technique hypotheses for this alert.")
        for h in report.get("hypotheses",[]):
            with st.expander(f'{h["technique_id"]} · {h["technique_name"]}',expanded=True):
                st.write(h.get("reason",""))
                st.caption("Reference mapped" if h.get("reference_verified") else "Reference unverified")
                if h.get("relevance_review_required"):
                    st.warning("Analyst review required. A mapped source does not confirm this technique.")
                st.write(h.get("evidence_status",""))
                st.markdown("**Missing evidence**")
                st.write(h.get("missing_evidence",""))
                st.markdown("**Retrieved passage**")
                st.text(h.get("original_evidence",""))
        st.subheader("Investigation recommendations")
        for rec in report.get("recommendations",[]):
            st.write("• "+str(rec))
        st.caption(report.get("limitations",""))
    elif page == "Incident reports":
        st.write("Download the files generated for the selected run.")
        for col,ext,mime in zip(st.columns(2),["pdf","json"],["application/pdf","application/json"]):
            path=REPORTS / f"CyberSentinel_{run.name}.{ext}"
            with col:
                if path.is_file() and path.stat().st_size:
                    st.download_button("Download "+ext.upper(),path.read_bytes(),file_name=path.name,mime=mime)
                    st.caption(path.name)
                else:
                    st.warning("Missing file — "+path.name)
        st.info("Reports may contain IP addresses and investigation details. Review them before sharing.")
    else:
        metrics([("Reports",len(reports)),("Retained hypotheses",len(claims)),
                 ("Mapped references",sum(h.get("reference_verified") is True for h in claims)),
                 ("Require review",sum(h.get("relevance_review_required") is True for h in claims))])
        st.subheader("Local retrieval configuration")
        config=ROOT/"retrieval_config.json"
        if config.exists():
            cfg=json.loads(config.read_text(encoding="utf-8"))
            st.json({k:cfg[k] for k in ("embedding_model","reranker_model","collection_name","fusion_method","top_k") if k in cfg})
        st.caption("Configuration reflects the current project. Report counts come from the selected run. Reference mapping does not measure detection accuracy.")


if __name__ == "__main__":
    main()
