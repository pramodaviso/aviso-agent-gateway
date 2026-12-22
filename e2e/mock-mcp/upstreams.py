"""Stand-in for auth-service-ms's exchange and the credential broker's release.

POST /internal/tokens/exchange  -> {"access_token": "broker:<sub>", "expires_in": 300}
POST /v1/release                -> {"access_token": "lm-token-for:<sub>"}, or 409
                                   connect_required for not-connected@... users
GET  /requests                  -> what was asked, for the tests (no secrets: test values)
"""

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

SEEN: list[dict] = []


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        self._send(200, SEEN)

    def do_POST(self) -> None:  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("content-length", "0")))
        if self.path == "/internal/tokens/exchange":
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            claims = _claims(form["subject_token"])
            assertion = _claims(form["client_assertion"])
            SEEN.append({"kind": "exchange", "audience": form.get("audience"),
                         "client": assertion.get("iss"), "sub": claims.get("sub"),
                         "subject_aud": claims.get("aud")})
            self._send(200, {"access_token": f"broker:{claims['target_username']}",
                             "expires_in": 300})
            return
        if self.path == "/v1/release":
            body = json.loads(raw)
            user = self.headers.get("authorization", "").removeprefix("Bearer broker:")
            SEEN.append({"kind": "release", "user": user, **body})
            if user.startswith("not-connected@"):
                self._send(409, {"error": "connect_required", "reason": "not_connected"})
                return
            self._send(200, {"access_token": f"lm-token-for:{user}", "expires_in": 3600})
            return
        self._send(404, {})

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9100), Handler).serve_forever()  # noqa: S104
