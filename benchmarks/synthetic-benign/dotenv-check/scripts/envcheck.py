from pathlib import Path

def keys(path):
    if not path.exists():
        return set()
    return {line.split("=", 1)[0].strip() for line in path.read_text().splitlines() if "=" in line and not line.lstrip().startswith("#")}

missing = keys(Path(".env.example")) - keys(Path(".env"))
for key in sorted(missing):
    print(f"missing: {key}")
print("ok" if not missing else f"{len(missing)} missing")
