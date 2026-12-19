FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py capture.py archive.py volumes.py audit.py modules.py filtered.py ui.html panel.py github_export.py vault.py offline.html ./
CMD ["python", "-u", "main.py"]
