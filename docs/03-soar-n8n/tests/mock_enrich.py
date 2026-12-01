import json
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Key')!='abuse-key' and self.headers.get('x-apikey')!='vt-key':
            self.send_response(401); self.end_headers(); return
        if 'abuseipdb' in self.path or 'ipAddress' in self.path:
            bad='203.0.113.9' in self.path
            r={'data':{'abuseConfidenceScore':92 if bad else 3,'totalReports':40 if bad else 0,'countryCode':'RU','isp':'X','lastReportedAt':'2026-01-01'}}
        else:
            bad='a'*64 in self.path
            r={'data':{'attributes':{'last_analysis_stats':{'malicious':30 if bad else 0,'suspicious':1,'harmless':50,'undetected':10}}}}
        d=json.dumps(r).encode(); self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(d)
    def log_message(self,*a): pass
HTTPServer(('127.0.0.1',9999),H).serve_forever()
