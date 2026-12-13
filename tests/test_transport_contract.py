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
for v in contract['credits']['cases']:
    requests=[]
    class CreditHandler(BaseHTTPRequestHandler):
        def do_GET(self):self.respond()
        def do_POST(self):self.respond()
        def log_message(self,*args):pass
        def respond(self):
            body=self.rfile.read(int(self.headers.get('Content-Length',0)))
            requests.append((self.command,self.path,self.headers.get('X-Api-Key'),body))
            self.send_response(v['status']);self.send_header('Content-Type','application/json')
            if v.get('truncatedBody'):self.send_header('Content-Length',str(len(v['body'].encode())+20))
            self.end_headers();self.wfile.write(v['body'].encode())
    server=ThreadingHTTPServer(('127.0.0.1',0),CreditHandler)
    thread=threading.Thread(target=lambda:server.serve_forever(poll_interval=0.01),daemon=True);thread.start()
    try:
        process=subprocess.run([args.probe,'http://127.0.0.1:'+str(server.server_port),v['operation'],'2','2'],capture_output=True,text=True,timeout=10)
        assert process.returncode==0,process.stderr
        actual=json.loads(process.stdout);assert actual['allowed'] is v['expectedAllowed'],actual
        assert actual['errorCode']==(v['expectedErrorCode'] or ''),actual
        assert len(requests)==1,requests
        method,path,key,body=requests[0];consume=v['operation']=='creditConsume';post=v['operation']!='creditBalance'
        assert method==('POST' if post else 'GET')
        assert path==v.get('path','/api/v1/credits/consume' if consume else '/api/v1/credits/balance?licenseKey=QA-CREDIT-KEY'),path
        assert key==('permit_credits_test_QA_SERVER_ONLY' if post else None),key
        if post:assert json.loads(body)==v.get('request',contract['credits']['consume']['request']),body
        else:assert body==b''
        if v.get('expectedReference'):assert actual['reference']==v['expectedReference'] and actual['expiresAt']==v['expectedExpiresAt']
        if v.get('expectedAmounts'):
            for field in ['remaining','allowanceRemaining','topUpRemaining']:assert actual[field]==int(v['expectedAmounts'][field]),actual
            assert actual['replayed'] is v['expected']['replayed']
            assert actual['periodEndsAt']==v['expected']['periodEndsAt']
        passed+=1
    except (AssertionError,ValueError,subprocess.SubprocessError) as error:failures.append({'case':'credit:'+v['name'],'reason':str(error)})
    finally:server.shutdown();server.server_close();thread.join()
try:
    subprocess.run([args.probe,'configuration'],check=True,timeout=5); passed += 1
except subprocess.SubprocessError as error: failures.append({'case':'configuration','reason':str(error)})
print(json.dumps({'passed':passed,'failed':len(failures),'failures':failures}))
raise SystemExit(1 if failures else 0)
