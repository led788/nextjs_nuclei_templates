#!/usr/bin/env python3
"""Local fixture server for smoke-testing the curated Next.js/React templates.

Usage:
    python3 tests/mock_server.py --port 18080 --mode positive
    python3 tests/mock_server.py --port 18081 --mode negative
"""
import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

GENERIC_HTML = "<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>"

NEXT_HTML = """<!doctype html>
<html><head><title>Next App</title>
<script src="/_next/static/chunks/main-abc123.js"></script>
</head>
<body><div id="__next"><div data-reactroot>Hello</div></div>
<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"env":{"NEXT_PUBLIC_INTERNAL_API_TOKEN":"secret-token-123"}}},"buildId":"test-build"}</script>
<script>self.__next_f.push([1,"0:[\\"$\\",\\"html\\",null,{}]"])</script>
<script src="/static/js/react-dom.production.min.js"></script>
</body></html>"""

CHUNK_JS = (
    'window.next={version:"15.5.7",appDir:true};\n'
    'var reactBundle={bundleType:0,version:"19.2.0",rendererPackageName:"react-dom"};\n'
    "var marker='.version;if(\"19.2.0\")';\n"
    "console.log(marker);\n"
)
CHUNK_JS_NEGATIVE = (
    "window.next={version:'16.4.5'};\n"
    "var marker='.version;if(\"19.2.2\")';\n"
    "console.log(marker);\n"
)
SOURCE_MAP = json.dumps(
    {
        "version": 3,
        "file": "main-abc123.js",
        "sources": ["webpack:///./app/page.tsx"],
        "sourcesContent": ["export default function Page(){return null}"],
        "mappings": "AAAA",
    }
)
NEXT_CONFIG = """const nextConfig = {
  reactStrictMode: true,
  images: { remotePatterns: [] },
};
module.exports = nextConfig;
"""
ENV_FILE = """NEXT_PUBLIC_API_URL=https://api.example.com
NEXTAUTH_SECRET=positive-secret
DATABASE_URL=postgres://user:pass@db/app
"""
MCP_RESPONSE = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-03-26",
            "serverInfo": {"name": "next.js", "version": "16.3.7"},
            "tools": [{"name": "get_routes"}],
        },
    }
)
PAGES_MANIFEST = '{"/_app":"./pages/_app.js","/":"./pages/index.js"}'


class Handler(BaseHTTPRequestHandler):
    mode = "positive"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body="", content_type="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length else b""

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        positive = self.mode == "positive"
        is_root = path == "/"

        if "pages-manifest.json" in path:
            if positive:
                return self._send(200, PAGES_MANIFEST, "application/json")
            return self._send(404, GENERIC_HTML)

        if path in ("/.env", "/.env.local", "/.env.production", "/.env.development"):
            if positive:
                return self._send(200, ENV_FILE, "text/plain; charset=utf-8")
            return self._send(404, GENERIC_HTML)

        if path in ("/next.config.js", "/next.config.mjs", "/next.config.cjs", "/next.config.ts"):
            if positive:
                return self._send(200, NEXT_CONFIG, "application/javascript")
            return self._send(404, GENERIC_HTML)

        if path.endswith(".js.map"):
            if positive:
                return self._send(200, SOURCE_MAP, "application/json")
            return self._send(404, GENERIC_HTML)

        if path.endswith(".js"):
            body = CHUNK_JS if positive else CHUNK_JS_NEGATIVE
            return self._send(200, body, "application/javascript")

        if is_root:
            headers = {}
            if self.headers.get("RSC") == "1":
                if positive:
                    return self._send(
                        200,
                        '0:["$","html",null,{"children":["$","main",null,{}]}]\n',
                        "text/x-component",
                        {"Vary": "rsc"},
                    )
                return self._send(200, GENERIC_HTML)

            if positive:
                headers["X-Middleware-Skip"] = "1"
                headers["Cache-Control"] = "public, max-age=60"
                if self.headers.get("X-Middleware-Subrequest"):
                    return self._send(
                        200,
                        '<!doctype html><html><head><title>Dashboard</title>'
                        '<script src="/_next/static/chunks/main-abc123.js"></script></head>'
                        "<body><h1>Dashboard</h1></body></html>",
                        headers=headers,
                    )
                if self.headers.get("X-Nextjs-Data") == "1":
                    return self._send(
                        307,
                        "",
                        "text/plain",
                        {"Location": "/login", "X-Nextjs-Redirect": "/login"},
                    )
                return self._send(200, NEXT_HTML, headers=headers)

            # negative mode: the middleware baseline redirects, but bypass also stays protected
            if self.headers.get("X-Nextjs-Data") == "1" or self.headers.get("X-Middleware-Subrequest"):
                return self._send(307, "", "text/plain", {"Location": "/login", "X-Nextjs-Redirect": "/login"})
            return self._send(
                200,
                GENERIC_HTML,
                headers={"Cache-Control": "no-cache, no-store", "Pragma": "no-cache"},
            )

        return self._send(404, GENERIC_HTML)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_body()
        text = body.decode("utf-8", "replace")
        positive = self.mode == "positive"

        if path.startswith("/_next/mcp"):
            if positive:
                return self._send(200, MCP_RESPONSE, "application/json")
            return self._send(404, GENERIC_HTML)

        if path == "/":
            match = re.search(r"\$\(\((\d+)\*(\d+)\)\)", text) or re.search(
                r"powershell -c \\\"(\d+)\*(\d+)\\\"", text
            )
            if match:
                if positive:
                    result = int(match.group(1)) * int(match.group(2))
                    return self._send(
                        200,
                        "",
                        "text/plain",
                        {"x-action-redirect": f"/login?a={result};307;"},
                    )
                return self._send(404, "", "text/plain")

            if "Server action not found" in text or '0=["$F1"]' in text or self.headers.get("Next-Action") == "x":
                if positive:
                    return self._send(404, "Server action not found", "text/plain")
                return self._send(404, "", "text/plain")

            return self._send(404, "", "text/plain")

        return self._send(404, GENERIC_HTML)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--mode", choices=("positive", "negative"), default="positive")
    args = parser.parse_args()
    Handler.mode = args.mode
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
