#!/usr/bin/env python3
import base64, hmac, http.server, ipaddress, json, os, secrets, ssl, subprocess, threading, time
from pathlib import Path
from urllib.parse import urlsplit, quote
from urllib.request import Request, urlopen
DATA=Path(os.environ.get("DATA_DIR","./data"))
IP=os.environ.get("GATEWAY_IP","127.0.0.1")
LAN=os.environ.get("LAN_SUBNET","192.168.1.0/24")
PASSWORD=os.environ.get("ADMIN_PASSWORD","")
CORE=os.environ.get("MIHOMO_BIN","/usr/local/bin/mihomo")
HEALTH_URL="https://www.gstatic.com/generate_204"
LOCK=threading.RLock()
def atomic(path, obj):
    tmp=path.with_suffix(".tmp")
    fd=os.open(tmp,os.O_CREAT|os.O_WRONLY|os.O_TRUNC,0o600)
    with os.fdopen(fd,"w") as f: json.dump(obj,f,ensure_ascii=False,indent=2)
    os.replace(tmp,path)
def valid_url(u):
    if not isinstance(u,str) or len(u)>4096 or any(ord(c)<33 for c in u): raise ValueError("请输入有效 HTTPS 订阅地址")
    v=urlsplit(u)
    if v.scheme!="https" or not v.hostname or v.username or v.password or v.fragment: raise ValueError("仅接受可信 HTTPS 订阅地址")
    return u
def config(state, token):
    active=bool(state["active"]); url=state["url"]
    c={"mixed-port":0,"allow-lan":False,"ipv6":False,"mode":"rule","log-level":"warning","external-controller":"127.0.0.1:9090","secret":token,"profile":{"store-selected":True},"tun":{"enable":active,"stack":"mixed","auto-route":True,"auto-redirect":True,"auto-detect-interface":True,"strict-route":True,"route-exclude-address":[LAN],"dns-hijack":["any:53","tcp://any:53"]},"dns":{"enable":active,"listen":f"{IP}:53","ipv6":False,"enhanced-mode":"fake-ip","fake-ip-filter":["+.lan","+.local"],"nameserver":["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"],"default-nameserver":["223.5.5.5","119.29.29.29"]},"rules":[f"IP-CIDR,{LAN},DIRECT,no-resolve","MATCH,GATEWAY"],"proxy-groups":[{"name":"GATEWAY","type":"select","proxies":["DIRECT"]}]}
    if url:
        c["proxy-providers"]={"subscription":{"type":"http","url":url,"proxy":"DIRECT","path":"./providers/subscription.yaml","interval":state["interval"],"size-limit":5242880,"health-check":{"enable":True,"url":HEALTH_URL,"interval":300}}}
        c["proxy-groups"]=[{"name":"GATEWAY","type":"select","proxies":["AUTO","DIRECT"],"use":["subscription"]},{"name":"AUTO","type":"url-test","use":["subscription"],"url":HEALTH_URL,"interval":300,"tolerance":50}]
    return c
class Manager:
    def __init__(self):
        DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path=DATA/"state.json"
        self.state=json.loads(self.path.read_text()) if self.path.exists() else {"url":"","interval":86400,"active":False}
        # No unattended forwarding after a restart.
        self.state["active"]=False
        self.secret=secrets.token_urlsafe(32)
        self.proc=None
        self.last_error=""
    def api(self, path, method="GET", obj=None):
        body=None if obj is None else json.dumps(obj).encode()
        req=Request("http://127.0.0.1:9090"+path,data=body,method=method,headers={"Authorization":"Bearer "+self.secret,"Content-Type":"application/json"})
        with urlopen(req,timeout=12) as r:
            data=r.read(4*1024*1024)
            return json.loads(data) if data else {}
    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=6)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        self.proc=None
    def switch(self,state):
        old=dict(self.state); path=DATA/"config.json"; candidate=DATA/"candidate.json"
        atomic(candidate,config(state,self.secret))
        # Validate configuration with Mihomo; raw diagnostics may contain credentials.
        try:
            result=subprocess.run([CORE,"-t","-d",str(DATA),"-f",str(candidate)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            if result.returncode: raise RuntimeError("内核配置校验失败；检查订阅格式和网络")
        except subprocess.TimeoutExpired: raise RuntimeError("内核配置校验超时")
        finally: candidate.unlink(missing_ok=True)
        self.stop()
        try:
            atomic(path,config(state,self.secret))
            self.proc=subprocess.Popen([CORE,"-d",str(DATA),"-f",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(35):
                if self.proc.poll() is not None: break
                try:
                    self.api("/version")
                    running=self.api("/configs").get("tun",{}).get("enable",False)
                    if running != state["active"]:raise RuntimeError("TUN 状态与配置不符")
                    self.state=dict(state); atomic(self.path,self.state); self.last_error=""; return
                except Exception: time.sleep(.25)
            raise RuntimeError("内核未就绪，已尝试恢复旧配置")
        except Exception:
            self.stop(); atomic(path,config(old,self.secret))
            self.proc=subprocess.Popen([CORE,"-d",str(DATA),"-f",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            raise
    def summary(self):
        ok=False; proxies={}; providers={}; connections=0; down=0; up=0
        try:
            self.api("/version"); ok=True
            p=self.api("/proxies").get("proxies",{}); group=p.get("GATEWAY",{})
            proxies={"current":group.get("now",""),"choices":group.get("all",[])}
            data=self.api("/providers/proxies").get("providers",{})
            for k,v in data.items():
                if k=="subscription":providers[k]={"count":len(v.get("proxies",[])),"updated":v.get("updatedAt","")}
            con=self.api("/connections"); connections=len(con.get("connections") or []);down=con.get("downloadTotal",0);up=con.get("uploadTotal",0)
        except Exception:pass
        return {"ip":IP,"lan":LAN,"core":ok,"active":self.state["active"] and ok,"configured":bool(self.state["url"]),"interval":self.state["interval"],"group":proxies,"providers":providers,"connections":connections,"download":down,"upload":up,"error":self.last_error}
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def auth(self):
        expected="Basic "+base64.b64encode(("admin:"+PASSWORD).encode()).decode()
        if hmac.compare_digest(self.headers.get("Authorization",""),expected):return True
        self.send_response(401);self.send_header("WWW-Authenticate",'Basic realm="FN Gateway"');self.end_headers();return False
    def send(self,obj,status=200,kind="application/json; charset=utf-8"):
        body=json.dumps(obj,ensure_ascii=False).encode() if isinstance(obj,dict) else obj
        self.send_response(status);self.send_header("Content-Type",kind);self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if not self.auth():return
        with LOCK:
            if self.path=="/":return self.send(Path(__file__).with_name("index.html").read_bytes(),kind="text/html; charset=utf-8")
            if self.path=="/api/status":return self.send(MGR.summary())
            self.send({"error":"not found"},404)
    def do_POST(self):
        if not self.auth():return
        # For browser calls reject cross-origin requests and require JSON.
        host=self.headers.get("Host",""); origin=self.headers.get("Origin","")
        if origin!="https://"+host or self.headers.get("Content-Type","").split(";")[0]!="application/json":
            return self.send({"error":"拒绝跨站请求"},403)
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=8192:raise ValueError("请求大小无效")
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict):raise ValueError("请求无效")
            with LOCK:
                state=dict(MGR.state)
                if self.path=="/api/subscription":
                    state["url"]=valid_url(data.get("url")); interval=int(data.get("interval",86400))
                    if not 300<=interval<=604800:raise ValueError("更新间隔须为 5分钟至7天")
                    state["interval"]=interval; MGR.switch(state)
                elif self.path=="/api/active":
                    if not isinstance(data.get("active"),bool):raise ValueError("参数无效")
                    if data["active"] and not MGR.summary()["providers"].get("subscription",{}).get("count"):raise ValueError("先添加并更新含有效节点的订阅")
                    state["active"]=data["active"]; MGR.switch(state)
                elif self.path=="/api/update":
                    if not state["url"]:raise ValueError("先添加订阅")
                    MGR.api("/providers/proxies/subscription","PUT")
                elif self.path=="/api/select":
                    choices=MGR.summary()["group"].get("choices",[])
                    if data.get("name") not in choices:raise ValueError("不存在的节点")
                    MGR.api("/proxies/GATEWAY","PUT",{"name":data["name"]})
                elif self.path=="/api/delay":
                    name=data.get("name")
                    if name not in MGR.summary()["group"].get("choices",[]):raise ValueError("不存在的节点")
                    return self.send(MGR.api("/proxies/"+quote(name,safe="")+"/delay?timeout=5000&url="+quote(HEALTH_URL,safe="")))
                else:return self.send({"error":"not found"},404)
                self.send(MGR.summary())
        except (ValueError,RuntimeError) as e:self.send({"error":str(e)},400)
        except Exception:self.send({"error":"操作失败，请检查内核和订阅状态"},502)
def main():
    global MGR
    if len(PASSWORD)<20:raise SystemExit("必须设置强管理密码")
    ipaddress.IPv4Address(IP);ipaddress.IPv4Network(LAN)
    MGR=Manager()
    try:MGR.switch(MGR.state)
    except Exception:MGR.last_error="内核未成功启动，请检查镜像、TUN 和网络环境"
    key=DATA/"tls.key"; cert=DATA/"tls.crt"
    if not key.exists() or not cert.exists():
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","365","-subj","/CN=FN Gateway","-addext","subjectAltName=IP:"+IP],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        key.chmod(0o600)
    server=http.server.ThreadingHTTPServer((IP,8443),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(cert,key)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever()
    finally:MGR.stop()
if __name__=="__main__":main()
