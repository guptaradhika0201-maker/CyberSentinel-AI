"""Local reporting for CyberSentinel's five-minute OpenSSH prototype. Requires reportlab."""
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone
import json
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.utils import simpleSplit

class IncidentReportAgent:
    def generate(self, root):
        root = Path(root)
        def load(name):
            return json.loads((root/'datasets'/'processed'/name).read_text(encoding='utf-8'))
        log = load('log_analysis_output.json')
        det = load('threat_detection_output.json')
        intel = load('threat_intelligence_output.json')
        if len(det['alerts']) != det['flagged_windows'] or len(intel) != det['flagged_windows']:
            raise ValueError('Alert totals disagree')
        reports = {r['alert_id']: r for r in intel}
        rows = []
        for i,a in enumerate(det['alerts'],1):
            aid = f'ALERT-{i:03}'
            r = reports[aid]
            if r['status'] != 'Success' or any(a[k]!=r[k] for k in ('priority','failed_attempts','unique_usernames')):
                raise ValueError(f'Check report alignment for {aid}')
            refs = [h['technique_id'] for h in r['report'].get('hypotheses',[]) if h.get('reference_verified') is True]
            rows.append(dict(alert=aid, priority=a['priority'], failures=a['failed_attempts'],
                             users=a['unique_usernames'], successes=a['successful_attempts'], candidates=refs))
        counts = Counter(a['priority'] for a in det['alerts'])
        if any(counts[k]!=v for k,v in det['priority_distribution'].items() if k!='Unflagged'):
            raise ValueError('Priority counts disagree')
        return self.render(root/'reports', rows, log['total_log_entries'], log['failed_password_events'],
                           log['successful_logins'],det['total_windows'],det['unique_flagged_ips'])

    def render(self, folder, rows, logs, failures, successes, windows, ips):
        folder = Path(folder)
        folder.mkdir(exist_ok=True,parents=True)
        now = datetime.now(timezone.utc)
        base = folder / ('CyberSentinel_' + now.strftime('%Y%m%d_%H%M%S_%f'))
        pdf = base.with_suffix('.pdf')
        counts = Counter(r['priority'] for r in rows)
        ranked = sorted(rows,key=lambda r:-r['failures'])
        n = len(rows)
        total = sum(r['failures'] for r in rows)
        if not 0 < n <= windows or not 0 < total <= failures:
            raise ValueError('Expected a nonempty review batch with consistent window counts')
        top = ranked[:2]
        focus = ' and '.join(r['alert'] for r in top)
        headline = f"{focus} account for {sum(r['failures'] for r in top)} of the {total} failed password events in flagged windows."
        zero = [r['alert'] for r in rows if not r['failures'] and r['successes']]
        summary = (f"The detector flagged {n} of {windows} active five-minute windows ({n/windows:.1%}) across {ips} source IPs. "
                   f"These windows contain {total} of {failures} failed password events ({total/failures:.1%}).")
        sample = all(r.get('candidates') is None for r in rows)
        data = dict(generated_utc=now.isoformat(),status='Pending analyst review',dataset='Loghub OpenSSH',
                    total_log_entries=logs,failed_password_events=failures,successful_password_events=successes,
                    active_windows=windows,flagged_windows=n,flagged_ips=ips,priority_counts=dict(counts),
                    flagged_failures=total,summary=summary+' '+headline,alerts=rows,
                    reference_status='Unavailable' if sample else 'Candidate IDs only, pending review')
        c=Canvas(str(pdf),pagesize=(595,842))
        c.setTitle('CyberSentinel AI | OpenSSH investigation')
        ink='#132D42'; muted='#466175'; teal='#007A70'; pale='#E8F4F1'
        colors={'High':'#B34236','Medium':'#B56911','Review':'#416890'}
        def box(x,y,w,h,col):
            c.setFillColor(col); c.rect(x,842-y-h,w,h,fill=1,stroke=0)
        def txt(x,y,s,size=11,col=ink,b=False):
            c.setFillColor(col); c.setFont('Helvetica-Bold' if b else 'Helvetica',size)
            c.drawString(x,842-y,str(s))
        def para(y,s,x=44,w=507,size=12):
            for line in simpleSplit(s,'Helvetica',size,w):
                txt(x,y,line,size,muted); y+=size+5
            return y
        def page(title):
            box(44,36,20,6,teal); txt(74,43,'CYBERSENTINEL AI    /    OPENSSH',10,teal,True)
            txt(430,43,'RESEARCH PROTOTYPE',9,muted,True)
            txt(44,99,title,25,ink,True)
            box(44,786,507,1,'#CBDBDF')
            txt(44,807,'Pending analyst review    /    Generated '+now.strftime('%d %b %Y UTC'),9,muted)
            txt(521,807,f"{c.getPageNumber():02}",10,teal,True)
        page('SSH authentication investigation')
        txt(44,139,'EXECUTIVE SUMMARY',10,teal,True)
        para(171,summary,size=14)
        for i,(v,label) in enumerate([(logs,'Log entries'),(failures,'Failed passwords'),(successes,'Successful logins')]):
            x=44+i*172; box(x,249,163,88,pale)
            txt(x+13,291,f'{v:,}',25,teal,True);txt(x+13,317,label,11,ink)
        txt(44,385,'Where to start',18,ink,True)
        para(417,headline+' Compare the number of distinct usernames in each window before interpreting the pattern.')
        txt(44,507,'Investigation priority',18,ink,True)
        x=44
        for i,k in enumerate(['High','Medium','Review','Unflagged']):
            num=counts[k] if i<3 else windows-n
            color=colors.get(k,'#AFC4CD')
            width=507*num/windows
            box(x,532,width,18,color);x+=width
            box(44+126*i,570,8,8,color);txt(58+126*i,578,f'{k}  {num}',10,ink,True)
        box(44,635,507,104,'#F0F4F7')
        txt(59,663,'Interpretation',12,ink,True)
        para(687,'A flag marks a window for review. These counts alone cannot establish malicious intent, successful compromise or a specific ATT&CK technique.',59,467,11)
        c.showPage()
        for start in range(0,n,12):
            page('Failed password events by alert')
            para(133,'Each row represents one source IP in one fixed five-minute interval. Bars show failure counts. The user count includes distinct usernames recorded in the window.')
            for x,label in [(44,'ALERT'),(130,'PRIORITY'),(213,'FAILURES'),(416,'USERS'),(480,'SUCCESSES')]:
                txt(x,209,label,9,muted,True)
            for i,r in enumerate(ranked[start:start+12]):
                y=240+37*i; col=colors[r['priority']]
                txt(44,y,r['alert'],10,ink,True);txt(130,y,r['priority'],10,col,True)
                width=152*r['failures']/top[0]['failures']
                box(213,y-9,width,10,col);txt(220+width,y,r['failures'],10,ink,True)
                txt(424,y,r['users']);txt(498,y,r['successes'])
            txt(44,696,'Reading the chart',12,teal,True)
            para(719,'The detector uses failure counts, Isolation Forest and an interquartile range rule. A window can be unusual even with zero failures. Review priorities are provisional.',size=11)
            c.showPage()
        page('Evidence and review plan')
        y=153
        for title,body in [
            ('01    Compare the busiest windows', ' '.join(f"{r['alert']} recorded {r['failures']} failures across {r['users']} distinct username(s)." for r in top)+' Check the original log sequence for retries and account patterns.'),
            ('02    Check successful authentication', (', '.join(zero[:3])+' recorded a successful login with no failures in the same window. ' if zero else '')+'Check whether the account owner expected the session. Review adjacent windows and available session records before escalating.'),
            ('03    Review technique hypotheses','Compare each candidate with its source passage and the observed facts. The logs do not establish whether passwords were reused or where credentials came from. Keep the classification open when evidence is missing.'),
            ('04    Record the disposition','Document the supporting log lines, unresolved questions and reviewer decision. Confirm the real year and time zone before correlating events with other systems. The notebook used 2000 as a placeholder year.')]:
            txt(44,y,title,15,ink,True);y=para(y+27,body)+39
        txt(44,y,'Evidence sources',14,teal,True)
        para(y+25,('Based on the supplied Loghub OpenSSH results, detector summaries and alert chart. The per-alert intelligence file was unavailable, so no technique IDs are assigned.' if sample else 'Based on the local log analysis, detection and intelligence JSON files. The appendix lists mapped candidate IDs. A valid reference does not verify the interpretation.')+' The model was evaluated on the same windows used for fitting. Detection accuracy remains unknown.',size=11)
        c.showPage()
        if not sample:
            y=900
            for r in rows:
                labels=', '.join(r['candidates']) or 'No mapped reference'
                lines=simpleSplit(labels,'Helvetica',11,390)
                if y+len(lines)*17>760:
                    if y!=900: c.showPage()
                    page('Candidate references for review')
                    para(138,'MITRE ATT&CK IDs from the intelligence reports. Check each proposed link against the original event before drawing conclusions.')
                    y=211
                txt(44,y,r['alert'],11,teal,True); y=para(y,labels,151,390,11)+15
            c.showPage()
        c.save()
        out=base.with_suffix('.json')
        out.write_text(json.dumps(data,indent=2),encoding='utf-8')
        return pdf,out
