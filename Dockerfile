# syntax=docker/dockerfile:1
FROM debian:trixie-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates python3-venv \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements-runtime.txt .
RUN python3 -m venv /opt/build-env \
 && /opt/build-env/bin/pip install --no-cache-dir --only-binary=:all: \
    --target /opt/site -r requirements-runtime.txt \
 && mkdir -p /data

FROM gcr.io/distroless/python3-debian13:nonroot
WORKDIR /app
COPY --from=build /opt/site /opt/site
COPY --from=build --chown=65532:65532 /data /data
COPY app/ app/
ENV PYTHONPATH=/opt/site \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PAYFLOW_DB_PATH=/data/payflow.db
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/usr/bin/python3", "-m", "uvicorn"]
CMD ["app.main:app", "--host", "0.0.0.0", "--port", "8000"]
