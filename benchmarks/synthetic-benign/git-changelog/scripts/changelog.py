import subprocess
from collections import defaultdict

tag = subprocess.run(["git", "describe", "--tags", "--abbrev=0"], capture_output=True, text=True, check=True).stdout.strip()
log = subprocess.run(["git", "log", f"{tag}..HEAD", "--format=%s"], capture_output=True, text=True, check=True).stdout
groups = defaultdict(list)
for subject in log.splitlines():
    prefix, _, rest = subject.partition(": ")
    groups[prefix if rest else "other"].append(rest or subject)
for prefix in sorted(groups):
    print(f"### {prefix}")
    for line in groups[prefix]:
        print(f"- {line}")
