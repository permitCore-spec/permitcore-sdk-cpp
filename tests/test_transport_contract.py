"""Execute the C++ library against a real loopback HTTP server for every shared vector."""
import argparse
import json
import subprocess
import threading
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

parser = argparse.ArgumentParser()
parser.add_argument('--probe', required=True)
parser.add_argument('--contract', required=True)
args = parser.parse_args()
contract = json.loads(Path(args.contract).read_text(encoding='utf8'))
passed, failures = 0, []
timeout_case = {'name': 'configured-timeout', 'operation': 'validate', 'statuses': [200], 'body': '{"isValid":true}', 'maxRetries': 0, 'delay': 1.3, 'expectedRequests': 1, 'expectedSuccess': False, 'expectedErrorCode': 'RequestFailed', 'expectedOffline': True}
for v in contract['transportCases'] + [timeout_case]:
    counts = {'posts': 0, 'nonces': 0, 'redirects': 0}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self): self.respond()
        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length', 0)))
            self.respond()
        def respond(self):
            if self.path == '/redirect-target': counts['redirects'] += 1
            nonce = self.path == '/api/v1/nonce'
            key = 'nonces' if nonce else 'posts'
            index = counts[key]; counts[key] += 1
            statuses = v.get('nonceStatuses', [200]) if nonce else v['statuses']
            body = v.get('nonceBody', '{"nonce":"qa-nonce"}') if nonce else v['body']
            if v.get('delay'): time.sleep(v['delay'])
            self.send_response(statuses[min(index, len(statuses)-1)])
            self.send_header('Content-Type', 'application/json')
            if v.get('location'): self.send_header('Location', v['location'])
            self.end_headers()
            try: self.wfile.write(body.encode())
            except (BrokenPipeError, ConnectionResetError): pass
        def log_message(self, *args): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True); thread.start()
    try:
        process = subprocess.run([args.probe, 'http://127.0.0.1:'+str(server.server_port), v['operation'], str(v.get('maxRetries', 2)), '1' if v.get('delay') else '10'], capture_output=True, text=True, timeout=15)
        assert process.returncode == 0, process.stderr
        actual = json.loads(process.stdout)
        assert actual['success'] is v['expectedSuccess'], actual
        if v['operation'] in ('validate', 'activate'):
            assert actual['errorCode'] == v['expectedErrorCode'] and actual['isOffline'] is v['expectedOffline'], actual
        assert counts == {'posts':v['expectedRequests'], 'nonces':v.get('expectedNonceRequests',0), 'redirects':0}, counts
        passed += 1
    except (AssertionError, ValueError, subprocess.SubprocessError) as error:
        failures.append({'case':v['name'], 'reason':str(error)})
    finally:
        server.shutdown(); server.server_close(); thread.join()
try:
    subprocess.run([args.probe,'configuration'],check=True,timeout=5); passed += 1
except subprocess.SubprocessError as error: failures.append({'case':'configuration','reason':str(error)})
print(json.dumps({'passed':passed,'failed':len(failures),'failures':failures}))
raise SystemExit(1 if failures else 0)
