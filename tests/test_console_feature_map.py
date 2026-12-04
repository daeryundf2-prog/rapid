"""Every API method/path advertised to the UI driver is part of Rapid's API."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def path_template(path):
    # WHY: The console and OpenAPI schema use different names for the same path slot (runId and run_id).
    return re.sub(r"\{[^}]+\}", "{}", path.partition("?")[0])


class FeatureMapApiTest(unittest.TestCase):
    def test_documented_requests_exist_in_api_contract(self):
        contract = json.loads((ROOT / "tests/fixtures/api_openapi_snapshot.json").read_text(encoding="utf-8"))
        endpoints = {
            (method.upper(), path_template(path))
            for path, methods in contract["paths"].items()
            for method in methods
        }
        features = json.loads((ROOT / "frontend/feature-map.json").read_text(encoding="utf-8"))["features"]
        for feature_id, feature in features.items():
            for request in feature["api"]:
                with self.subTest(feature=feature_id, request=request):
                    method, url = request.split(" ", 1)
                    self.assertIn((method, path_template(url)), endpoints)
