"""Create a Go -overlay for the Android instrumentation fixture.

The official 3x-ui test server creates a new TLS certificate for each run.
The emulator's debug application writes its public certificate in its private
cache. Use the resulting JSON only for the x86_64 instrumentation library.
Release builds keep the stock TUIC client and device system trust roots.
"""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("client_source", type=Path)
parser.add_argument("output_directory", type=Path)
args = parser.parse_args()
source = args.client_source.resolve(strict=True)
assert source.name == "r013tuic_client.go"
output = args.output_directory.resolve()
output.mkdir(parents=True, exist_ok=True)
original = source.read_text(encoding="utf-8")
constructor = "return &tuicClient{cfg: cfg, life: life, cancel: cancel}"
assert original.count(constructor) == 1
fixture = original.replace('import (', 'import (\n "os"', 1).replace(constructor, '''
roots := x509.NewCertPool()
if ca, err := os.ReadFile("/data/user/0/com.vpn013.awg.debug/cache/tuic-fixture.pem"); err == nil {
    roots.AppendCertsFromPEM(ca)
}
return &tuicClient{cfg: cfg, life: life, cancel: cancel, roots: roots}
''')
replacement = output / "r013tuic_fixture_ca.go"
replacement.write_text(fixture, encoding="utf-8")
(output / "fixture-overlay.json").write_text(json.dumps({
    "Replace": {str(source): str(replacement)}
}), encoding="utf-8")
