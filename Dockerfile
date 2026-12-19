FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TESTBENCH_ENV=production \
    TESTBENCH_DEBUG=false \
    TESTBENCH_HOST=0.0.0.0 \
    TESTBENCH_PORT=8080

RUN groupadd --gid 10001 testbench && \
    useradd --uid 10001 --gid testbench --no-create-home --shell /usr/sbin/nologin testbench

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY alembic.ini ./
COPY migrations ./migrations
# Production extras: FastAPI/uvicorn + psycopg/redis/alembic (Step 10b/11b).
RUN pip install --no-cache-dir ".[api,infra]" && mkdir -p /data && chown testbench:testbench /data

ENV TESTBENCH_DB_PATH=/data/testbench.db
USER testbench
EXPOSE 8080
CMD ["python3", "-m", "testbench.server"]
