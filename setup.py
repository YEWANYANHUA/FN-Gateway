#!/usr/bin/env python3
import argparse, ipaddress, os, re, secrets
from pathlib import Path
def validate(iface, subnet, router, gateway):
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}",iface): raise ValueError("网口名不合法")
    net=ipaddress.IPv4Network(subnet,strict=True)
    r=ipaddress.IPv4Address(router); g=ipaddress.IPv4Address(gateway)
    if net.prefixlen>29 or not all(x in net and x not in (net.network_address,net.broadcast_address) for x in (r,g)) or r==g: raise ValueError("请使用同一局域网的不同有效 IPv4 地址")
    return str(net),str(r),str(g)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--iface",required=True);p.add_argument("--subnet",required=True);p.add_argument("--router",required=True);p.add_argument("--ip",required=True)
    a=p.parse_args()
    try: n,r,g=validate(a.iface,a.subnet,a.router,a.ip)
    except ValueError as e: p.error(str(e))
    password=secrets.token_urlsafe(20)
    f=Path(".env")
    if f.exists(): p.error(".env 已存在，不覆盖；请先备份并手工修改")
    fd=os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as o:o.write(f"PARENT_IFACE={a.iface}\nLAN_SUBNET={n}\nMAIN_GATEWAY={r}\nGATEWAY_IP={g}\nADMIN_PASSWORD={password}\n")
    print(f"管理页面 https://{g}:8443\n用户名 admin\n初始密码 {password}\n请确认 IP 未被占用、网口连接有线局域网，再启动容器。")
