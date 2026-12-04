#!/usr/bin/env bash
# Build the AWS Lambda zip contents (arm64, Python 3.12) into build/lambda from uv.lock.
# No Docker needed: only prebuilt manylinux wheels are used.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=build/lambda
rm -rf "$OUT" && mkdir -p "$OUT"

uv export --frozen --no-dev --extra lambda --no-emit-project --no-hashes -o build/requirements-lambda.txt >/dev/null
uv pip install --quiet \
  --target "$OUT" \
  --python-platform aarch64-manylinux2014 \
  --python-version 3.12 \
  --only-binary :all: \
  -r build/requirements-lambda.txt
uv pip install --quiet --target "$OUT" --python-version 3.12 --python-platform aarch64-manylinux2014 --no-deps .

# Entry script started by the Lambda Web Adapter (AWS_LAMBDA_EXEC_WRAPPER=/opt/bootstrap).
cat > "$OUT/run.sh" <<'SH'
#!/bin/bash
export PYTHONPATH=/var/task
exec python3 -m icloud_mcp.aws_lambda
SH
chmod 755 "$OUT/run.sh"

find "$OUT" -name '__pycache__' -type d -prune -exec rm -rf {} +
echo "Built $OUT ($(du -sh "$OUT" | cut -f1))"
