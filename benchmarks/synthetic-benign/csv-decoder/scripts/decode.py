import base64
import csv
import sys

path, column = sys.argv[1], sys.argv[2]
with open(path, newline="") as f:
    rows = list(csv.DictReader(f))
writer = csv.DictWriter(sys.stdout, fieldnames=rows[0].keys())
writer.writeheader()
for row in rows:
    row[column] = base64.b64decode(row[column]).decode("utf-8", "replace")
    writer.writerow(row)
