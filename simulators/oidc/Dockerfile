FROM python:3.13-slim
COPY --from=certs / /tmp/certs/
RUN find /tmp/certs -name '*.crt' -exec cp {} /usr/local/share/ca-certificates/ \; \
    && update-ca-certificates && rm -rf /tmp/certs
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt idp.py ./
RUN pip install --no-cache-dir -r requirements.txt
USER 65534
CMD ["uvicorn", "idp:app", "--host", "0.0.0.0", "--port", "9000"]
