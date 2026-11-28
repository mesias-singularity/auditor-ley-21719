#!/usr/bin/env bash
# =============================================================================
# run_local_audit.sh — Demo CLI del motor auditor-ley-21719 (single-tenant).
#
# 1. Levanta la API (uvicorn) si no está corriendo en AUDIT_API_URL.
# 2. Sirve el sitio de ejemplo demo_apps/sample_site en un puerto local.
# 3. Lanza la auditoría, espera el resultado e imprime el resumen.
# 4. Descarga el dossier PDF sellado (SHA-256) a ./audit_out/.
#
# Uso:
#   ./scripts/run_local_audit.sh                  # demo completa
#   AUDIT_API_URL=http://127.0.0.1:8000 ./scripts/run_local_audit.sh
#   DEMO_PORT=8899 ./scripts/run_local_audit.sh
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API="${AUDIT_API_URL:-http://127.0.0.1:8000}"
DEMO_PORT="${DEMO_PORT:-8899}"
TARGET="http://127.0.0.1:${DEMO_PORT}"
PY="python3"

started_api=0
started_demo=0

cleanup() {
  if [[ "$started_demo" -eq 1 ]]; then kill "$DEMO_PID" 2>/dev/null || true; fi
  if [[ "$started_api" -eq 1 ]]; then kill "$API_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

# 1) API ----------------------------------------------------------------
if ! curl -fsS "${API}/health" >/dev/null 2>&1; then
  echo "== Levantando API en ${API} …"
  (cd "$ROOT" && PYTHONPATH=src "$PY" -m uvicorn app:app --app-dir src \
    --host 127.0.0.1 --port "${API##*:}" >/dev/null 2>&1) &
  API_PID=$!
  started_api=1
  for _ in $(seq 1 60); do
    curl -fsS "${API}/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  curl -fsS "${API}/health" >/dev/null || { echo "!! La API no respondió."; exit 1; }
fi

# 2) Sitio de ejemplo ----------------------------------------------------
echo "== Sirviendo sitio de ejemplo en ${TARGET}"
(cd "$ROOT/demo_apps/sample_site" && "$PY" -m http.server "$DEMO_PORT" --bind 127.0.0.1 >/dev/null 2>&1) &
DEMO_PID=$!
started_demo=1
sleep 1

# 3) Auditoría -----------------------------------------------------------
echo "== Lanzando auditoría de ${TARGET}"
TASK_JSON=$(curl -fsS -X POST "${API}/api/v1/audit" \
  -H "Content-Type: application/json" \
  -d "{\"url\": \"${TARGET}\", \"razon_social\": \"Sitio de ejemplo (demo local)\"}")
TASK_ID=$("$PY" -c "import json,sys; print(json.loads(sys.stdin.read())['task_id'])" <<<"$TASK_JSON")
echo "   task_id: ${TASK_ID}"

echo "== Esperando resultado …"
STATUS="running"
for _ in $(seq 1 180); do
  ST_JSON=$(curl -fsS "${API}/api/v1/status/${TASK_ID}")
  STATUS=$("$PY" -c "import json,sys; print(json.loads(sys.stdin.read())['status'])" <<<"$ST_JSON")
  [[ "$STATUS" == "completed" || "$STATUS" == "failed" ]] && break
  sleep 1
done

if [[ "$STATUS" != "completed" ]]; then
  echo "!! La auditoría terminó con estado: ${STATUS}"
  exit 1
fi

echo "== Resumen del resultado:"
ST_JSON="$ST_JSON" "$PY" - <<'EOF'
import json, os
st = json.loads(os.environ["ST_JSON"])
s = st["summary"]
print(f"   score: {s['score']}%  ·  estados: {s['estados']}")
print(f"   exposición teórica: {s['exposicion_utm']} UTM (banda: {s['banda']})")
print(f"   evidence_sha256: {st['evidence_sha256']}")
EOF

# 4) Dossier -------------------------------------------------------------
mkdir -p "$ROOT/audit_out"
PDF="$ROOT/audit_out/dossier_demo.pdf"
curl -fsS "${API}/api/v1/report/${TASK_ID}/pdf" -o "$PDF"
echo "== Dossier descargado: ${PDF}"

if command -v sha256sum >/dev/null 2>&1; then
  echo "   pdf_sha256: $(sha256sum "$PDF" | cut -d' ' -f1)"
fi
