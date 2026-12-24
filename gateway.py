#!/usr/bin/env python3
import base64, copy, hmac, http.server, ipaddress, json, os, re, secrets, ssl, subprocess, threading, time
from collections import deque
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen
from profiles import HEALTH_URL, valid_url, normalize, build, defaults, interval, name, custom_groups, imported_profile, parse_rules, dns_settings
DATA=Path(os.environ.get("DATA_DIR","./data"))
IP=os.environ.get("GATEWAY_IP","127.0.0.1")
LAN=os.environ.get("LAN_SUBNET","192.168.1.0/24")
PASSWORD=os.environ.get("ADMIN_PASSWORD","")
CORE=os.environ.get("MIHOMO_BIN","/usr/local/bin/mihomo")
LOCK=threading.RLock()
def atomic(path, obj):
    tmp=path.with_suffix(".tmp")
    fd=os.open(tmp,os.O_CREAT|os.O_WRONLY|os.O_TRUNC,0o600)
    with os.fdopen(fd,"w") as f: json.dump(obj,f,ensure_ascii=False,indent=2)
    os.replace(tmp,path)
def config(state, token):
    return build(state, token, IP, LAN)
class Manager:
    def __init__(self):
        DATA.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path=DATA/"state.json"
        self.state=normalize(json.loads(self.path.read_text())) if self.path.exists() else defaults()
        self.state["active"]=False  # no unattended forwarding after restart
        self.secret=secrets.token_urlsafe(32)
        self.proc=None
        self.last_error=""
        self.events=deque(maxlen=150)
        self.record("管理服务启动")
    def record(self,message,level="info"):
        # Record only fixed application events, not upstream config/URLs or core diagnostics.
        self.events.append({"time":time.strftime("%Y-%m-%d %H:%M:%S"),"level":level,"message":message})
    def api(self, path, method="GET", obj=None):
        body=None if obj is None else json.dumps(obj).encode()
        req=Request("http://127.0.0.1:9090"+path,data=body,method=method,headers={"Authorization":"Bearer "+self.secret,"Content-Type":"application/json"})
        with urlopen(req,timeout=12) as r:
            data=r.read(4*1024*1024+1)
            if len(data)>4*1024*1024:raise RuntimeError("内核响应过大")
            return json.loads(data) if data else {}
    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=6)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        self.proc=None
    def launch(self,path):
        self.proc=subprocess.Popen([CORE,"-d",str(DATA),"-f",str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def switch(self,state):
        state=normalize(state);old=copy.deepcopy(self.state);path=DATA/"config.json";candidate=DATA/"candidate.json"
        atomic(candidate,config(state,self.secret))
        try:
            result=subprocess.run([CORE,"-t","-d",str(DATA),"-f",str(candidate)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            if result.returncode:raise RuntimeError("内核配置校验失败；检查策略、规则和订阅格式")
        except subprocess.TimeoutExpired:raise RuntimeError("内核配置校验超时")
        finally:candidate.unlink(missing_ok=True)
        self.stop()
        try:
            atomic(path,config(state,self.secret));self.launch(path)
            for _ in range(40):
                if self.proc.poll() is not None:break
                try:
                    self.api("/version")
                    c=self.api("/configs")
                    if c.get("tun",{}).get("enable",False)!=state["active"] or c.get("mode")!=state["mode"]:raise RuntimeError("运行与配置不符")
                    self.state=state;atomic(self.path,state);self.last_error="";return
                except Exception:time.sleep(.25)
            raise RuntimeError("内核未就绪，已尝试恢复旧配置")
        except Exception:
            self.stop();atomic(path,config(old,self.secret));self.launch(path)
            self.record("配置启动失败，已尝试恢复旧配置","error")
            raise
    def summary(self):
        s=self.state;ok=False; providers={}; groups=[]; conn=[]; down=0; up=0; version=""; node_count=0; node_count_live=False
        try:
            version=self.api("/version").get("version","");ok=True
            p=self.api("/proxies").get("proxies",{})
            for key,g in p.items():
                if isinstance(g.get("all"),list):
                    groups.append({"name":key,"type":g.get("type",""),"current":g.get("now",""),"choices":g["all"][:1000]})
            groups.sort(key=lambda x:(x["name"]=="GLOBAL",x["name"]!="GATEWAY",x["name"]!="AUTO",x["name"]))
            provider_defs=config(s,self.secret).get("proxy-providers",{})
            for k,v in self.api("/providers/proxies").get("providers",{}).items():
                if k in provider_defs:
                    providers[k]={"count":len(v.get("proxies",[])),"updated":v.get("updatedAt","")}
            node_count=sum(x["count"] for x in providers.values())+(len(s["profile"]["proxies"]) if s["source"]=="imported" and s["profile"] else 0);node_count_live=True
            d=self.api("/connections");raw=d.get("connections") or [];down=d.get("downloadTotal",0);up=d.get("uploadTotal",0)
            for item in raw[:100]:
                m=item.get("metadata",{})
                conn.append({"id":item.get("id",""),"source":str(m.get("sourceIP","")),"target":str(m.get("host") or m.get("destinationIP","")),"port":str(m.get("destinationPort","")),"network":str(m.get("network","")),"rule":str(item.get("rule","")),"chain":[str(x) for x in (item.get("chains") or [])],"download":item.get("download",0),"upload":item.get("upload",0)})
            connections=len(raw)
        except Exception:connections=len(conn)
        chosen=next((g for g in groups if g["name"]=="GATEWAY"),groups[0] if groups else {})
        prof=s["profile"]
        return {"version":version,"app_version":"0.2.0","ip":IP,"lan":LAN,"core":ok,"active":bool(s["active"] and ok),"configured":bool(s["subscriptions"] or prof),"interval":next((x["interval"] for x in s["subscriptions"] if x["id"]=="subscription"),86400),"group":chosen,"groups":groups,"providers":providers,"subscriptions":[{k:x[k] for k in ("id","name","interval")} for x in s["subscriptions"]],"source":s["source"],"profile":None if not prof else {"nodes":len(prof["proxies"]),"providers":len(prof["proxy-providers"]),"rules":len(prof["rules"]),"groups":len(prof["proxy-groups"])},"custom_groups":s["groups"],"rules":s["rules"] if s["source"]=="managed" else s["imported_rules"],"mode":s["mode"],"dns":s["dns"],"node_count":node_count if node_count_live else None,"connections":connections,"connection_rows":conn,"download":down,"upload":up,"sample_time":time.time(),"error":self.last_error,"events":list(self.events)[::-1]}
    def handle(self,path,d):
        s=copy.deepcopy(self.state)
        if path in ("/api/subscription","/api/subscriptions/save"):
            if s["active"]:raise ValueError("请先恢复客户端网络并关闭旁路由")
            legacy=path=="/api/subscription";sid="subscription" if legacy else d.get("id","")
            old=next((x for x in s["subscriptions"] if x["id"]==sid),None)
            if sid and not old and not legacy:raise ValueError("订阅不存在")
            sid=sid or "sub_"+secrets.token_hex(6)
            title=name(d.get("name",old["name"] if old else "默认订阅"))
            if title in ("DIRECT","REJECT","AUTO","ALL","GATEWAY","GLOBAL","PASS") or title in [g["name"] for g in s["groups"]] or any(x["name"]==title and x["id"]!=sid for x in s["subscriptions"]):raise ValueError("订阅名称重复或为保留名")
            url=d.get("url")
            url=valid_url(url) if url else (old["url"] if old else valid_url(url))
            v={"id":sid,"name":title,"url":url,"interval":interval(d.get("interval",old["interval"] if old else 86400))}
            if old:
                s["subscriptions"]=[v if x["id"]==sid else x for x in s["subscriptions"]]
                # Update group membership when renaming a provider.
                for g in s["groups"]:g["members"]=[title if x==old["name"] else x for x in g["members"]]
            elif len(s["subscriptions"])>=20:raise ValueError("最多 20 个订阅")
            else:s["subscriptions"].append(v)
            if s["source"]=="imported":
                # Managed subscriptions are stored separately from imported profile.
                atomic(self.path,s); self.state=s
            else:self.switch(s)
            self.record("已保存订阅")
        elif path=="/api/subscriptions/delete":
            sid=d.get("id");old=next((x for x in s["subscriptions"] if x["id"]==sid),None)
            if not old:raise ValueError("订阅不存在")
            if s["active"]:raise ValueError("请先恢复客户端网络并关闭旁路由")
            s["subscriptions"]=[x for x in s["subscriptions"] if x["id"]!=sid]
            for g in s["groups"]:g["members"]=[x for x in g["members"] if x!=old["name"]] or ["DIRECT"]
            self.switch(s);self.record("已删除订阅")
        elif path in ("/api/update","/api/subscriptions/update"):
            provider=d.get("id","subscription")
            if provider not in config(s,self.secret).get("proxy-providers",{}):raise ValueError("代理集合不存在")
            self.api("/providers/proxies/"+quote(provider,safe=""),"PUT");self.record("已手动更新代理集合")
        elif path=="/api/profile/import":
            if s["active"]:raise ValueError("请先恢复客户端网络并关闭旁路由")
            s["profile"]=imported_profile(d.get("yaml"));s["source"]="imported";s["imported_rules"]=[];self.switch(s);self.record("已安全导入 Clash 配置")
        elif path=="/api/source":
            if s["active"]:raise ValueError("请先恢复客户端网络并关闭旁路由")
            source=d.get("source")
            if source not in ("managed","imported") or source=="imported" and not s["profile"]:raise ValueError("配置来源不存在")
            s["source"]=source;self.switch(s);self.record("已切换配置来源")
        elif path=="/api/policy":
            if s["active"]:raise ValueError("修改策略前请先恢复客户端网络并关闭旁路由")
            mode=d.get("mode","rule")
            if mode not in ("rule","global","direct"):raise ValueError("模式无效")
            s["mode"]=mode
            s["rules" if s["source"]=="managed" else "imported_rules"]=parse_rules(d.get("rules",""))
            if s["source"]=="managed":s["groups"]=custom_groups(d.get("groups",""),{x["name"] for x in s["subscriptions"]})
            self.switch(s);self.record("已应用分流与策略组")
        elif path=="/api/dns":
            if s["active"]:raise ValueError("修改 DNS 前请先恢复客户端网络并关闭旁路由")
            s["dns"]=dns_settings(d);self.switch(s);self.record("已保存 DNS 参数")
        elif path=="/api/active":
            if not isinstance(d.get("active"),bool):raise ValueError("参数无效")
            if d["active"] and not self.summary()["node_count"]:raise ValueError("请先加载含有效节点的订阅或配置")
            s["active"]=d["active"];self.switch(s);self.record("TUN 已配置启用（待实机验证）" if s["active"] else "已关闭 TUN")
        elif path in ("/api/select","/api/delay"):
            group=d.get("group","GATEWAY");g=next((g for g in self.summary()["groups"] if g["name"]==group),None);n=d.get("name")
            if not g or n not in g["choices"]:raise ValueError("不存在的节点")
            if path=="/api/select":
                if g["type"]!="Selector":raise ValueError("自动策略组不可手动切换，请选择手动策略组")
                self.api("/proxies/"+quote(group,safe=""),"PUT",{"name":n});self.record("已切换策略组节点")
            else:return self.api("/proxies/"+quote(n,safe="")+"/delay?timeout=5000&url="+quote(HEALTH_URL,safe=""))
        elif path=="/api/connections/close":
            cid=d.get("id")
            if not cid or cid not in {x["id"] for x in self.summary()["connection_rows"]}:raise ValueError("连接已结束或不存在")
            self.api("/connections/"+quote(cid,safe=""),"DELETE");self.record("已关闭指定连接")
        else:raise KeyError("not found")
        return self.summary()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def auth(self):
        expected="Basic "+base64.b64encode(("admin:"+PASSWORD).encode()).decode()
        if hmac.compare_digest(self.headers.get("Authorization",""),expected):return True
        self.send_response(401);self.send_header("WWW-Authenticate",'Basic realm="FN Gateway"');self.end_headers();return False
    def send(self,obj,status=200,kind="application/json; charset=utf-8"):
        body=json.dumps(obj,ensure_ascii=False).encode() if isinstance(obj,dict) else obj
        self.send_response(status);self.send_header("Content-Type",kind);self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if not self.auth():return
        with LOCK:
            if self.path=="/":return self.send(Path(__file__).with_name("index.html").read_bytes(),kind="text/html; charset=utf-8")
            if self.path=="/api/status":return self.send(MGR.summary())
            self.send({"error":"not found"},404)
    def do_POST(self):
        if not self.auth():return
        host=self.headers.get("Host","");origin=self.headers.get("Origin","")
        if origin!="https://"+host or self.headers.get("Content-Type","").split(";")[0]!="application/json":return self.send({"error":"拒绝跨站请求"},403)
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=1048576:raise ValueError("请求大小无效")
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict):raise ValueError("请求无效")
            with LOCK:
                result=MGR.handle(self.path,data)
            self.send(result)
        except KeyError:self.send({"error":"not found"},404)
        except (ValueError,RuntimeError) as e:
            MGR.record("操作未应用，请核查配置","error"); self.send({"error":"操作未应用："+str(e)},400)
        except Exception:
            MGR.record("内核请求未成功","error");self.send({"error":"操作失败，请检查内核和订阅状态"},502)
def main():
    global MGR
    if len(PASSWORD)<20:raise SystemExit("必须设置强管理密码")
    ipaddress.IPv4Address(IP);ipaddress.IPv4Network(LAN)
    MGR=Manager()
    try:MGR.switch(MGR.state)
    except Exception:MGR.last_error="内核未成功启动，请检查镜像、TUN 和网络环境"
    key=DATA/"tls.key";cert=DATA/"tls.crt"
    if not key.exists() or not cert.exists():
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","365","-subj","/CN=FN Gateway","-addext","subjectAltName=IP:"+IP],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);key.chmod(0o600)
    server=http.server.ThreadingHTTPServer((IP,8443),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(cert,key)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    try:server.serve_forever()
    finally:MGR.stop()
if __name__=="__main__":main()
