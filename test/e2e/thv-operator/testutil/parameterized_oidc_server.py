# SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
# SPDX-License-Identifier: Apache-2.0

# Mock OIDC issuer for the operator e2e tests.
#
# Issues RS256-signed JWTs with a caller-controlled subject. testutil/oidc.go
# embeds this file and runs it as server.py in a python:3.11-slim pod.
#
# Required environment variable:
#   OIDC_ISSUER  Issuer URL, for example
#                http://<name>.<namespace>.svc.cluster.local. The script exits
#                with an error if it is unset or empty.
#
# Usage: POST /token?subject=alice  -> returns {"access_token": "<jwt>", ...}
# The subject defaults to "test-user" when the query parameter is omitted.
# Further optional query parameters extend this for tokenexchange.TrustedIssuer
# coverage:
#   - aud=<value>          overrides the default "aud" claim.
#   - may_act_sub=<value>  adds a "may_act" claim; may_act_iss=<value> sets
#     its optional "iss" member (both read together, since a bare "sub" is
#     enough to exercise validateMayActShape).
#   - extra_claim_name=<name>&extra_claim_value=<value>  adds one arbitrary
#     top-level string claim (e.g. "appid"), for exercising
#     TrustedIssuer.ActorMatcher against a claim other than the default
#     ActorClaim ("azp"). Both must be present together; either alone is
#     ignored.
#   - jti=<value>, iat=<unix seconds>, exp=<unix seconds> override the
#     corresponding registered JWT claims, for assertion replay and lifetime
#     tests. iat and exp default to now and one hour from now, respectively.
#     A non-integer iat or exp returns HTTP 400 and nothing is signed.
#   - typ=<value> sets the JOSE header "typ" member verbatim (for example
#     oauth-wag+jwt). Defaults to "JWT".
#   - claims=<JSON object, URL-encoded> is merged into the payload after all
#     other claims, so it can replace registered claims too (for example
#     "aud" as an array, or "roles" as an array). Input that is not valid JSON
#     or not a JSON object returns HTTP 400 and nothing is signed.

import base64, json, os, time, http.server, socketserver
from urllib.parse import urlparse, parse_qs
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
public_key = private_key.public_key()
pub_numbers = public_key.public_numbers()

def to_b64url(num):
    b = num.to_bytes((num.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

n_b64 = to_b64url(pub_numbers.n)
e_b64 = to_b64url(pub_numbers.e)
ISSUER = os.environ.get("OIDC_ISSUER", "").rstrip("/")
if not ISSUER:
    raise SystemExit("OIDC_ISSUER is required")

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            self._json({"issuer": ISSUER, "authorization_endpoint": ISSUER+"/auth",
                "token_endpoint": ISSUER+"/token", "jwks_uri": ISSUER+"/jwks",
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"]})
        elif self.path == "/jwks":
            self._json({"keys": [{"kty": "RSA", "use": "sig", "kid": "k1", "alg": "RS256", "n": n_b64, "e": e_b64}]})
        else:
            self.send_response(404); self.end_headers()
    def do_POST(self):
        if self.path.startswith("/token"):
            params = parse_qs(urlparse(self.path).query)
            claims = None
            if "claims" in params:
                try:
                    claims = json.loads(params["claims"][0])
                except ValueError:
                    claims = None
                if not isinstance(claims, dict):
                    self._json({"error": "invalid_request", "error_description": "claims must be a JSON object"}, status=400)
                    return
            sub = params.get("subject", ["test-user"])[0]
            aud = params.get("aud", ["vmcp-audience"])[0]
            typ = params.get("typ", ["JWT"])[0]
            hdr = {"alg": "RS256", "typ": typ, "kid": "k1"}
            now = int(time.time())
            try:
                iat = int(params.get("iat", [now])[0])
                exp = int(params.get("exp", [now+3600])[0])
            except ValueError:
                self._json({"error": "invalid_request", "error_description": "iat and exp must be integers"}, status=400)
                return
            pay = {"sub": sub, "iss": ISSUER, "aud": aud, "exp": exp, "iat": iat}
            if "jti" in params:
                pay["jti"] = params["jti"][0]
            if "may_act_sub" in params:
                may_act = {"sub": params["may_act_sub"][0]}
                if "may_act_iss" in params:
                    may_act["iss"] = params["may_act_iss"][0]
                pay["may_act"] = may_act
            if "extra_claim_name" in params and "extra_claim_value" in params:
                pay[params["extra_claim_name"][0]] = params["extra_claim_value"][0]
            if claims is not None:
                pay.update(claims)
            def enc(d): return base64.urlsafe_b64encode(json.dumps(d, separators=(",",":")).encode()).decode().rstrip("=")
            h64, p64 = enc(hdr), enc(pay)
            sig = private_key.sign((h64+"."+p64).encode(), asym_padding.PKCS1v15(), hashes.SHA256())
            jwt = h64 + "." + p64 + "." + base64.urlsafe_b64encode(sig).decode().rstrip("=")
            print(f"Issued JWT for sub={sub}", flush=True)
            self._json({"access_token": jwt, "token_type": "Bearer", "expires_in": 3600})
        else:
            self.send_response(404); self.end_headers()
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
    def log_message(self, f, *a): pass

with socketserver.TCPServer(("", 8080), H) as s:
    print("OIDC server ready on 8080", flush=True)
    s.serve_forever()
