# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN useradd --create-home --uid 10001 siem
COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements.txt

FROM base AS test
RUN pip install -r requirements-dev.txt
COPY . .
CMD ["python", "-m", "pytest", "-q"]

FROM base AS runtime
COPY app ./app
COPY scenarios ./scenarios
COPY sample_logs ./sample_logs
COPY wsgi.py ./
USER siem
EXPOSE 5000
# gthread workers: each SSE connection holds one thread; 1 process keeps scenario runner state simple.
CMD ["gunicorn", "wsgi:app", "--bind", "0.0.0.0:5000", "--worker-class", "gthread", "--workers", "1", "--threads", "32", "--timeout", "0", "--graceful-timeout", "10", "--access-logfile", "-"]
