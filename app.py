from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
import json
from analyzer import analyze_url

BASE = Path(__file__).resolve().parent
class Handler(BaseHTTPRequestHandler):
    def send_data(self, code, data, kind="application/json; charset=utf-8"):
        data = data if isinstance(data, bytes) else data.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        path = urlparse(self.path).path
        files = {"/": ("static/index.html","text/html; charset=utf-8"),
                 "/style.css": ("static/style.css","text/css; charset=utf-8"),
                 "/app.js": ("static/app.js","application/javascript; charset=utf-8")}
        if path == "/api/health":
            return self.send_data(200, json.dumps({"status":"ok","service":"PhishHunter"}))
        if path not in files:
            return self.send_data(404, json.dumps({"error":"Not found"}))
        name, kind = files[path]
        self.send_data(200, (BASE/name).read_bytes(), kind)
    def do_POST(self):
        if urlparse(self.path).path != "/api/analyze":
            return self.send_data(404, json.dumps({"error":"Not found"}))
        try:
            size = int(self.headers.get("Content-Length","0"))
            if not 1 <= size <= 8192:
                return self.send_data(400, json.dumps({"error":"Request body must be under 8 KB."}))
            payload = json.loads(self.rfile.read(size))
            self.send_data(200, json.dumps(analyze_url(payload.get("url",""))))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.send_data(400, json.dumps({"error":str(exc) or "Invalid request."}))
    def log_message(self, fmt, *args):
        print("[PhishHunter] " + (fmt % args))

if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1",8000), Handler)
    print("PhishHunter running at http://127.0.0.1:8000")
    print("Press Ctrl+C to stop.")
    try: server.serve_forever()
    except KeyboardInterrupt: server.server_close()
