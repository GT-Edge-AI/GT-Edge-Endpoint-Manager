"""Interop check: an independent Iceberg implementation (pyiceberg) reads the table through the
server's SQL catalog in PostgreSQL and verifies the hash chain over the archived rows.
Usage: PG_URL=postgresql+psycopg2://... S3_ENDPOINT=... S3_KEY=... S3_SECRET=... python pyiceberg_check.py <namespace> <table>
"""
import hashlib, json, os, sys
from pyiceberg.catalog.sql import SqlCatalog

ns, tbl = sys.argv[1], sys.argv[2]
cat = SqlCatalog("gt_edge", **{"uri": os.environ["PG_URL"], "s3.endpoint": os.environ["S3_ENDPOINT"], "s3.access-key-id": os.environ["S3_KEY"],
                               "s3.secret-access-key": os.environ["S3_SECRET"], "s3.region": "us-east-1", "s3.path-style-access": "true"})
t = cat.load_table(f"{ns}.{tbl}")
print("spec:", t.spec())
arrow = t.scan().to_arrow().sort_by("seq")
rows = arrow.to_pylist()
print("rows:", len(rows), "snapshots:", len(t.metadata.snapshots))
for f in ["type", "tenant"]:
    print(f, sorted(set(r[f] for r in rows)))
# chain links (content hashes are recomputed by the server's verifier; here: contiguous seq and prev_hash links)
ok = all(rows[i]["prev_hash"] == rows[i - 1]["hash"] and rows[i]["seq"] == rows[i - 1]["seq"] + 1 for i in range(1, len(rows)))
print("chain links ok:", ok)
filtered = t.scan(row_filter="type == 'conversation'").to_arrow()
print("partition-pruned conversation rows:", filtered.num_rows)
sys.exit(0 if ok and rows else 1)
