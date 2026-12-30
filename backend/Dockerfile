FROM python:3.13-slim
# Company certificate authorities, if any (see deploy/certs/README.md).
COPY --from=certs / /tmp/certs/
RUN find /tmp/certs -name '*.crt' -exec cp {} /usr/local/share/ca-certificates/ \; \
    && update-ca-certificates && rm -rf /tmp/certs
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.lock .
RUN pip install --no-cache-dir --no-deps -r requirements.lock
# --no-deps installs only what the lock names, so fail here, not at start, if the queue client is incomplete.
RUN python -c "import kombu.transport.redis, celery.bin.celery, psycopg, uvicorn.loops.uvloop"
COPY alembic.ini ./
COPY migrations ./migrations
COPY connectors ./connectors
COPY app ./app
RUN useradd --uid 10001 --no-create-home hub
USER 10001
EXPOSE 8000
# NGINX is the only client, so its forwarded address is trusted.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
