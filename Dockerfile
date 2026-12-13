FROM node:22-alpine AS frontend-build

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim

WORKDIR /app/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY --from=frontend-build /app/frontend/dist /app/frontend/dist

ENV CRYPTOBOM_DB=/tmp/cryptobom.db
ENV PYTHONUNBUFFERED=1
RUN addgroup --system cryptobom && adduser --system --ingroup cryptobom cryptobom
RUN mkdir -p /var/lib/cryptobom && chown cryptobom:cryptobom /var/lib/cryptobom
USER cryptobom
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${PORT:-10000}/api/health', timeout=3)" || exit 1
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
