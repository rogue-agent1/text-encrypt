#!/usr/bin/env python3
"""text_encrypt - Password-based text encryption."""
import sys,argparse,json,hashlib,base64,os
def derive_key(password,salt):
    return hashlib.pbkdf2_hmac("sha256",password.encode(),salt,100000)
def encrypt(text,password):
    salt=os.urandom(16);key=derive_key(password,salt)
    encrypted=bytes(a^b for a,b in zip(text.encode(),key*(len(text)//32+1)))
    return base64.b64encode(salt+encrypted).decode()
def decrypt(data,password):
    raw=base64.b64decode(data);salt=raw[:16];encrypted=raw[16:]
    key=derive_key(password,salt)
    return bytes(a^b for a,b in zip(encrypted,key*(len(encrypted)//32+1))).decode(errors="replace")
def main():
    p=argparse.ArgumentParser(description="Text encryption")
    sub=p.add_subparsers(dest="cmd")
    e=sub.add_parser("encrypt");e.add_argument("text");e.add_argument("password")
    d=sub.add_parser("decrypt");d.add_argument("data");d.add_argument("password")
    args=p.parse_args()
    if args.cmd=="encrypt":print(json.dumps({"encrypted":encrypt(args.text,args.password)}))
    elif args.cmd=="decrypt":print(json.dumps({"decrypted":decrypt(args.data,args.password)}))
    else:p.print_help()
if __name__=="__main__":main()
