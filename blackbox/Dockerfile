FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py capture.py radio.py z2m.py paths.py mesh.py mesh.js archive.py brief.py volumes.py audit.py recurrence.py review.py diagnosis.py scenarios.py observation.py autowatch.py telemetry.py insights.py preferences.py ha_traces.py timing.py findings.py modules.py filtered.py ui.html advanced.html overview.py diagnostic_metrics.py panel.py github_export.py vault.py offline.html ./
CMD ["python", "-u", "main.py"]
