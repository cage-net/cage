"""Print the public C functions for one SDK target, excluding callback typedefs."""
import re
import sys
from pathlib import Path


def symbols(target):
    sdk = Path(__file__).resolve().parents[2] / "crates/platform/ffi/sdk"
    headers = [sdk / "cage.h"]
    if target in ("ios", "android"):
        headers.extend(sdk / "cage" / (name + ".h") for name in ("mobile", "packet", target))
    for header in headers:
        source = re.sub(r"/\*.*?\*/", "", header.read_text(), flags=re.S)
        source = re.sub(r'^(?:#|extern "C"|\}).*$', "", source, flags=re.M)
        for declaration in source.split(";"):
            if not declaration.strip() or declaration.strip().startswith("typedef"):
                continue
            yield re.search(r"\b(\w+)\s*\(", declaration)[1]


if __name__ == "__main__":
    for symbol in symbols(sys.argv[1]):
        print(symbol)
