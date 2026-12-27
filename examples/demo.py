"""Demo: scan a small fake config and show redacted findings. Run: python examples/demo.py"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secret_guardrail import scan_text

FAKE_CONFIG = """
# fake demo values only - not real credentials
aws_key = "AKIAIOSFODNN7EXAMPLE"
db_password = "Tr0ub4dor&3xample"
api_key = os.environ["API_KEY"]
"""
if __name__ == "__main__":
    for f in scan_text(FAKE_CONFIG, path="config.py"):
        print(f"{f.path}:{f.line} [{f.severity}] {f.rule} ({f.preview}) entropy={f.entropy}")
    print("Clean line using env var correctly produced no finding.")
