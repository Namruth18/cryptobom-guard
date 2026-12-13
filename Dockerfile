FROM rust:1.90-slim AS rust-scanner-build

WORKDIR /app/backend/rust-scanner
COPY backend/rust-scanner/Cargo.toml backend/rust-scanner/Cargo.lock ./
COPY backend/rust-scanner/src/ ./src/
RUN cargo build --release --locked

FROM golang:1.23-bookworm AS go-sniffer-build

RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app/backend/go-sniffer
COPY backend/go-sniffer/go.mod backend/go-sniffer/go.sum ./
RUN go mod download
COPY backend/go-sniffer/ ./
RUN CGO_ENABLED=1 go build -tags libpcap -o /usr/local/bin/cryptobom-go-sniffer .

FROM node:22-alpine AS frontend-build

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim

WORKDIR /app/backend
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=rust-scanner-build /app/backend/rust-scanner/target/release/cryptobom-rust-scanner /usr/local/bin/cryptobom-rust-scanner
COPY --from=go-sniffer-build /usr/local/bin/cryptobom-go-sniffer /usr/local/bin/cryptobom-go-sniffer
COPY --from=frontend-build /app/frontend/dist /app/frontend/dist

ENV CRYPTOBOM_DB=/tmp/cryptobom.db
ENV CRYPTOBOM_RUST_SCANNER=/usr/local/bin/cryptobom-rust-scanner
ENV CRYPTOBOM_GO_SNIFFER=/usr/local/bin/cryptobom-go-sniffer
ENV PYTHONUNBUFFERED=1
RUN addgroup --system cryptobom && adduser --system --ingroup cryptobom cryptobom
RUN mkdir -p /var/lib/cryptobom && chown cryptobom:cryptobom /var/lib/cryptobom
USER cryptobom
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${PORT:-10000}/api/health', timeout=3)" || exit 1
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
