import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from server import App


class RepositoryAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), App)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:" + str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def post(self, endpoint, data):
        request = Request(self.base + endpoint, data=json.dumps(data).encode(), headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10) as response:
            return json.load(response)

    def test_full_review_simulate_reassess_verify_workflow(self):
        request = {"demo": "insecure"}
        report = self.post("/api/repository/assess", request)
        self.assertEqual(report["decision"], "HOLD")
        sim = self.post("/api/repository/simulate", {"review": request, "actions": [row["id"] for row in report["remediation"]]})
        self.assertEqual(sim["hypothetical_decision"], "GO")
        self.assertEqual(sim["current_decision"], "HOLD")
        fixed = self.post("/api/repository/assess", {"demo": "secure"})
        self.assertEqual(fixed["decision"], "GO")
        self.assertTrue(self.post("/api/repository/verify", {"review": {"demo": "secure"}, "passport": fixed["passport"]})["valid"])
        self.assertFalse(self.post("/api/repository/verify", {"review": {"demo": "insecure"}, "passport": fixed["passport"]})["valid"])

    def test_page_assets_and_original_assessment_api(self):
        for path in ("/", "/repository", "/repository.js", "/repository.css"):
            with urlopen(self.base + path, timeout=10) as response:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())
        with urlopen(self.base + "/demo.json", timeout=10) as response:
            evidence = {key: row["text"] for key, row in json.load(response).items()}
        self.assertEqual(self.post("/api/assess", evidence)["decision"], "HOLD")

    def test_invalid_import_and_demo_request_rejected(self):
        for endpoint, data in (
            ("/api/repository/assess", {"files": {"../secret.py": "text"}}),
            ("/api/repository/demo-request", {"demo": "insecure", "actor": "external", "path": "/api/documents"}),
        ):
            with self.assertRaises(HTTPError) as caught:
                self.post(endpoint, data)
            self.assertEqual(caught.exception.code, 422)


if __name__ == "__main__":
    unittest.main()
