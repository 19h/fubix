# Protocol v10 CI-model corrections

- `.github/workflows/security.yml`: `docs/fubix-v9-executable-model-output.txt` → `docs/fubix-v10-executable-model-output.txt` (path)
- `.github/workflows/security.yml`: `./formal/fubix-v9-executable-model.py` → `./formal/fubix-v10-executable-model.py` (path)
- `.github/workflows/security.yml`: `      - name: Execute and compare the v9 security model` → `      - name: Execute and compare the v10 security model` (label)
- `.github/workflows/security.yml`: `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          ./formal/fubix-v10-executable-model.py > "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
- `.github/workflows/security.yml`: `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v9-model-output.txt"` → `          diff -u docs/fubix-v10-executable-model-output.txt "$RUNNER_TEMP/fubix-v10-model-output.txt"` (label)
