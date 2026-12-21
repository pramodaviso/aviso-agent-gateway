"""Test issuer: an RSA key, its JWKS for the issuer container, the PEM for the tests."""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

state = Path(sys.argv[1])
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
(state / "signing-key.pem").write_bytes(
    key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
)
jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
jwk.update({"kid": "e2e-1", "use": "sig", "alg": "RS256"})
jwks_dir = state / "issuer" / ".well-known"
jwks_dir.mkdir(parents=True, exist_ok=True)
(jwks_dir / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
print("issuer key written")
