import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base


class VulnerableHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query)
        if parsed.path == "/sqli":
            p = q.get("id", ["1"])[0]
            if "'" in p or '"' in p or " OR " in p.upper():
                self._send(500, "Database error: You have an error in your SQL syntax near '" + p + "'")
            else:
                self._send(200, f"<html><body>id={p}</body></html>")
        elif parsed.path == "/echo":
            p = q.get("q", [""])[0]
            self._send(200, f"<html><body>Hello {p}</body></html>")
        elif parsed.path == "/ssti":
            p = q.get("name", [""])[0]
            if p == "{{7*7}}":
                self._send(200, "49")
            else:
                self._send(200, f"Hello {p}")
        elif parsed.path == "/cmd":
            p = q.get("c", [""])[0]
            if "sleep" in p:
                time.sleep(4)
                self._send(200, "done")
            else:
                self._send(200, f"ran {p}")
        elif parsed.path == "/file":
            p = q.get("f", [""])[0]
            if "etc/passwd" in p:
                self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon")
            else:
                self._send(200, "no such file")
        elif parsed.path == "/":
            self._send(200, "<html><head><title>Vuln App</title></head><body><h1>admin console</h1></body></html>")
        else:
            self._send(404, "not found")


@pytest.fixture(scope="session")
def vuln_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()
    engine.dispose()
