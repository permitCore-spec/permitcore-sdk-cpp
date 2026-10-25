"""Drive the compiled C++ SDK over real loopback HTTP using the shared contract."""
import argparse
import json
from pathlib import Path
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

parser = argparse.ArgumentParser()
parser.add_argument("--probe", required=True)
parser.add_argument("--contract", required=True)
args = parser.parse_args()
contract = json.loads(Path(args.contract).read_text(encoding="utf8"))
passed, failures = 0, []
for operation in ["validate", "activate"]:
    for index, case in enumerate(contract["httpAuthority"] + contract["httpLicenseResponses"] + contract["httpTransientResponses"]):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(("GET", self.path, None))
                data = b'{"nonce":"qa-nonce"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                requests.append(("POST", self.path, json.loads(body)))
                data = case["body"].encode()
                self.send_response(case["status"])
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data) + (32 if case.get("truncatedBody") else 0)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

            def log_message(self, *unused):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            output = subprocess.check_output([args.probe, "http://127.0.0.1:" + str(server.server_port), operation], text=True, timeout=15)
            actual = json.loads(output)
            posts = [r for r in requests if r[0] == "POST"]
            assert len(posts) == (3 if operation == "validate" and case["status"] >= 500 else 1), "Unexpected POST count"
            assert posts[0][1] == "/api/v1/" + operation
            assert posts[0][2]["licenseKey"] == "QA-HTTP-REJECTED"
            assert actual == {"isValid": case.get("expectedValid", False), "isOffline": case.get("expectedOffline", False), "errorCode": case["errorCode"]}, actual
            passed += 1
        except (AssertionError, subprocess.SubprocessError, ValueError) as error:
            failures.append({"operation": operation, "case": index, "status": case["status"], "reason": str(error)})
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
print(json.dumps({"passed": passed, "failed": len(failures), "cases": passed + len(failures), "failures": failures}))
raise SystemExit(1 if failures else 0)
