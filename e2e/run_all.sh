#!/usr/bin/env bash
# Starts the mock git API + local TLS server, the real backend and the frontend, runs the browser test, then stops everything.
cd "$(dirname "$0")"
pkill -f "uvicorn main:app" 2>/dev/null; pkill -f "vite --port 5173" 2>/dev/null; pkill -f "e2e/prepare.py|prepare.py" 2>/dev/null; sleep 1
rm -f prep.json; python3 prepare.py > prep.json 2> /tmp/prep.err & P1=$!
for i in $(seq 1 30); do [ -s prep.json ] && break; sleep 0.5; done
GIT=$(python3 -c "import json;print(json.load(open('prep.json'))['git'])")
rm -f /tmp/e2e.db
(cd ../backend && CRYPTOBOM_DB=/tmp/e2e.db CRYPTOBOM_GITHUB_API=$GIT uvicorn main:app --host 127.0.0.1 --port 8765 > /tmp/be.log 2>&1) & P2=$!
(cd ../frontend && npx vite --port 5173 --strictPort > /tmp/fe.log 2>&1) & P3=$!
for i in $(seq 1 40); do curl -sf localhost:5173/api/health >/dev/null && break; sleep 0.5; done
rm -rf shots; SHOTS=shots node ${SCRIPT:-run.mjs}; CODE=$?
kill $P1 $P2 $P3 2>/dev/null; pkill -f "uvicorn main:app" 2>/dev/null; pkill -f "vite --port 5173" 2>/dev/null; pkill -f "prepare.py" 2>/dev/null; exit $CODE
