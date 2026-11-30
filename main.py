#!/usr/bin/env python3
"""Build a Content-Security-Policy header from a JSON configuration."""
from __future__ import annotations
import argparse, json
from pathlib import Path

DIRECTIVES={"default-src","script-src","script-src-elem","style-src","style-src-elem","img-src","font-src","connect-src","media-src","object-src","frame-src","frame-ancestors","base-uri","form-action","manifest-src","worker-src","upgrade-insecure-requests","block-all-mixed-content","sandbox","report-uri","report-to"}
def build_policy(config: dict) -> tuple[str,list[str]]:
    if not isinstance(config,dict): raise ValueError("Configuration must be a JSON object.")
    parts=[]; warnings=[]
    for name,values in config.items():
        if name not in DIRECTIVES: raise ValueError(f"Unsupported directive: {name}")
        if name in ("upgrade-insecure-requests","block-all-mixed-content"):
            if values not in (True,[],None): raise ValueError(f"{name} does not accept source values.")
            parts.append(name); continue
        if isinstance(values,str): values=[values]
        if not isinstance(values,list) or any(not isinstance(x,str) or not x.strip() for x in values):
            raise ValueError(f"{name} must be a list of non-empty strings.")
        if len(values)!=len(set(values)): warnings.append(f"{name} contains duplicate sources.")
        if "'unsafe-inline'" in values: warnings.append(f"{name} allows unsafe-inline.")
        if "'unsafe-eval'" in values: warnings.append(f"{name} allows unsafe-eval.")
        if "*" in values: warnings.append(f"{name} contains a wildcard source.")
        parts.append(name + (" " + " ".join(values) if values else ""))
    if "default-src" not in config: warnings.append("No default-src fallback is defined.")
    if "object-src" not in config: warnings.append("Consider setting object-src to 'none'.")
    if "base-uri" not in config: warnings.append("Consider setting base-uri to 'self' or 'none'.")
    return "; ".join(parts),warnings

def main() -> int:
    p=argparse.ArgumentParser(description="Build a Content-Security-Policy header from JSON.")
    p.add_argument("config",type=Path); p.add_argument("--json",action="store_true"); a=p.parse_args()
    try:
        config=json.loads(a.config.read_text(encoding="utf-8")); policy,warnings=build_policy(config)
    except (OSError,json.JSONDecodeError,ValueError) as exc: p.error(str(exc))
    if a.json: print(json.dumps({"content_security_policy":policy,"warnings":warnings},indent=2))
    else:
        print(policy)
        for warning in warnings: print("WARNING:",warning)
    return 1 if any("unsafe-" in x or "wildcard" in x for x in warnings) else 0
if __name__=="__main__": raise SystemExit(main())
