# Backend + static analyzer in one image. The Rust binary is built here, not shipped,
# so the image does not depend on a host toolchain.
FROM rust:1-slim AS analyzer
WORKDIR /build
COPY analyzer/Cargo.toml analyzer/Cargo.lock ./
COPY analyzer/src ./src
RUN cargo build --release --locked

FROM python:3.12-slim
# git clones the target repository; pango/cairo are WeasyPrint's PDF backend.
RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libcairo2 libgdk-pixbuf-2.0-0 \
      fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
      "fastapi>=0.110" "uvicorn[standard]>=0.27" "pydantic>=2.6" "jinja2>=3.1" "weasyprint>=61" \
      "langgraph>=0.2" "anthropic>=2.0"

COPY backend/app ./app
COPY samples ./samples
COPY --from=analyzer /build/target/release/tf-analyzer /usr/local/bin/tf-analyzer

ENV TF_ANALYZER_BIN=/usr/local/bin/tf-analyzer \
    TF_SAMPLES_DIR=/app/samples \
    TF_WORK_DIR=/data \
    TF_DB=/data/threatforge.db \
    PYTHONUNBUFFERED=1

# The analyzer never executes the cloned code, but it still parses untrusted input — run as
# an unprivileged user so a parser bug cannot reach the rest of the container.
RUN useradd -r -u 10001 threatforge && mkdir -p /data && chown threatforge /data
USER threatforge
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=4).status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
