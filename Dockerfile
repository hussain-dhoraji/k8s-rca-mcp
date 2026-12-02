FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN groupadd -g 10001 rca && useradd -u 10001 -g rca -s /sbin/nologin -M rca
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY eval ./eval

USER 10001:10001
ENTRYPOINT ["python", "-m", "k8s_rca_mcp.server"]
