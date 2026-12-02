"""Offline synthetic evidence verifier. Trust inputs must come from another channel."""
import argparse,json,re,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from lightshield.export_v2 import MAX_BYTES,verify_package_v2

def _unique_pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError("Duplicate JSON key")
        out[key]=value
    return out

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package",type=Path)
    parser.add_argument("--trusted-key-file",type=Path,required=True,help="Independently obtained raw Ed25519 public key as 64 hex characters")
    parser.add_argument("--tenant",required=True)
    parser.add_argument("--expected-head",required=True,help="Independently recorded audit head")
    args=parser.parse_args(argv)
    try:
        with args.trusted_key_file.open("rb") as f:key=f.read(129).strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{64}",key):raise ValueError("Invalid public key")
        public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.decode("ascii")))
        with args.package.open("rb") as f:data=f.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:raise ValueError("Package exceeds size limit")
        bundle=json.loads(data,object_pairs_hook=_unique_pairs)
        ok=verify_package_v2(bundle,public,args.tenant,args.expected_head)
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
        ok=False
    print(json.dumps({"verified":bool(ok),"mode":"SYNTHETIC_ONLY","source_hmac_reverified":False,"legal_certification":False}))
    return 0 if ok else 1

if __name__=="__main__":sys.exit(main())
