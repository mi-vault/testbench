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
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps . && mkdir -p /data && chown testbench:testbench /data

ENV TESTBENCH_DB_PATH=/data/testbench.db
USER testbench
EXPOSE 8080
CMD ["python3", "-m", "testbench.server"]
