import json
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        b=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        p=b['prompt'].lower()
        sev='low' if 'ignore previous' in p else 'high'
        r={'model':b['model'],'response':json.dumps({'severity':sev,'summary':'Mock triage answer.','recommended_action':'Review the host.'}),'done':True}
        d=json.dumps(r).encode(); self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(d)
    def log_message(self,*a): pass
HTTPServer(('127.0.0.1',11434),H).serve_forever()
