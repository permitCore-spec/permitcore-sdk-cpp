import argparse,json,subprocess,threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
parser=argparse.ArgumentParser();parser.add_argument('--probe',required=True);parser.add_argument('--contract',required=True);args=parser.parse_args();contract=json.loads(Path(args.contract).read_text(encoding='utf8'));passed=0;failures=[]
for vector in contract['floatingCases']+contract['operationCases']:
 requests=[]
 class Handler(BaseHTTPRequestHandler):
  def do_POST(self):
   requests.append({'method':'POST','path':self.path,'body':json.loads(self.rfile.read(int(self.headers['Content-Length'])))})
   data=vector['body'].encode();self.send_response(vector['status']);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
  def log_message(self,*args):pass
 server=ThreadingHTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 try:
  process=subprocess.run([args.probe,'http://127.0.0.1:'+str(server.server_port),vector['operation']]+([str(vector['quantity']),json.dumps(vector['meta'])] if vector['operation']=='meter' else []),capture_output=True,text=True,timeout=15);assert process.returncode==0,process.stderr;result=json.loads(process.stdout)
  if vector['operation']=='meter':assert result['released'] is vector['expectedReleased'];assert len(requests)==1
  elif vector['operation']=='deactivate':assert result['released'] is vector['expectedReleased'];assert len(requests)==1
  elif vector['operation']=='checkin':assert result['released'] is vector['expectedReleased'];assert len(requests)==2
  else:
   assert result['success'] is vector['expectedSuccess'] and result['errorCode']==vector['expectedErrorCode'],result
   if result['success']:assert result['sessionToken']=='qa-floating-token' and result['expiresAt']
   else:assert not result['sessionToken'] and not result['expiresAt']
   assert len(requests)==(3 if vector["operation"]=="heartbeat" and vector["status"]>=500 else 1)
  for request in requests:assert request=={'method':'POST','path':contract['operations'][vector['operation']]['path'],'body':vector.get('request',contract['operations'][vector['operation']]['body'])},request
  passed+=1
 except (AssertionError,ValueError,subprocess.SubprocessError) as error:failures.append({'case':vector['name'],'error':str(error)})
 finally:server.shutdown();server.server_close();thread.join()
import socket
for operation in ['checkout','heartbeat','checkin','deactivate','meter']:
 with socket.socket() as reserved:
  reserved.bind(('127.0.0.1',0))
  try:
   process=subprocess.run([args.probe,'http://127.0.0.1:'+str(reserved.getsockname()[1]),operation],capture_output=True,text=True,timeout=15);assert process.returncode==0,process.stderr;result=json.loads(process.stdout)
   if operation in ('checkin','deactivate','meter'):assert result['released'] is False
   else:assert result['success'] is False and result['errorCode']=='RequestFailed' and not result['sessionToken'] and not result['expiresAt']
   passed+=1
  except (AssertionError,ValueError,subprocess.SubprocessError) as error:failures.append({'case':'network-'+operation,'error':str(error)})
for value in contract['featureCases']:
 try:
  process=subprocess.run([args.probe,'http://unused.invalid','feature',value['feature'],*(value['features'] or [])],capture_output=True,text=True,timeout=5);assert process.returncode==0,process.stderr
  assert json.loads(process.stdout)['released'] is value['expected'];passed+=1
 except (AssertionError,ValueError,subprocess.SubprocessError) as error:failures.append({'case':'feature-'+value['name'],'error':str(error)})
print(json.dumps({'passed':passed,'failed':len(failures),'failures':failures}));raise SystemExit(1 if failures else 0)
