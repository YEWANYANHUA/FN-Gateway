"""Translate sanitized Clash configuration into a gateway-owned configuration."""
from copy import deepcopy
from urllib.parse import urlsplit
import hashlib, ipaddress, json, re
import yaml
HEALTH_URL="https://www.gstatic.com/generate_204"
DEFAULT_DNS={"enhanced-mode":"fake-ip","nameserver":["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"],"default-nameserver":["223.5.5.5","119.29.29.29"],"fake-ip-filter":["+.lan","+.local"]}
GROUP_TYPES={"select","url-test","fallback","load-balance"}
SAFE_TYPES={"ss","ssr","vmess","vless","trojan","socks5","http","hysteria","hysteria2","tuic","wireguard","anytls","snell","mieru","ssh","direct","reject","shadowsocks","masque","trusttunnel"}
def valid_url(v):
    if not isinstance(v,str) or len(v)>4096 or any(ord(c)<33 for c in v):raise ValueError("请输入有效 HTTPS 订阅地址")
    p=urlsplit(v)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.fragment:raise ValueError("仅接受可信 HTTPS 订阅地址")
    return v
def cache_key(url):return hashlib.sha256(url.encode()).hexdigest()[:16]
def name(v):
    if not isinstance(v,str) or not 0<len(v.strip())<=80 or any(c in v for c in "\r\n,|") or any(ord(c)<32 for c in v):raise ValueError("名称无效")
    return v.strip()
def interval(v):
    try:i=int(v)
    except (TypeError,ValueError):raise ValueError("更新间隔无效")
    if not 300<=i<=604800:raise ValueError("更新间隔须为 5 分钟至 7 天")
    return i
def defaults():
    return {"version":2,"active":False,"subscriptions":[],"source":"managed","profile":None,"groups":[],"rules":[],"imported_rules":[],"dns":deepcopy(DEFAULT_DNS),"mode":"rule"}
def normalize(s):
    n=defaults()
    for k in n:
        if k in s:n[k]=deepcopy(s[k])
    if s.get("url") and not n["subscriptions"]:
        n["subscriptions"]=[{"id":"subscription","name":"默认订阅","url":s["url"],"interval":s.get("interval",86400)}]
    return n
def strings(x,cap=100,maxlen=300):
    if not isinstance(x,list) or len(x)>cap or any(not isinstance(v,str) or not v.strip() or len(v)>maxlen or any(ord(c)<32 for c in v) for v in x):raise ValueError("列表内容无效或过长")
    return [v.strip() for v in x]
def parse_rules(text):
    if isinstance(text,str):text=[s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]
    r=strings(text,600,500)
    if any("," not in v for v in r):raise ValueError("规则必须使用 Clash 的逗号分隔格式")
    matches=[i for i,v in enumerate(r) if v.upper().startswith(("MATCH,","FINAL,"))]
    if matches and matches!=[len(r)-1]:raise ValueError("MATCH / FINAL 仅能出现在最后一条规则")
    return r
def dns_settings(v):
    if not isinstance(v,dict):raise ValueError("DNS 参数无效")
    mode=v.get("enhanced-mode","fake-ip")
    if mode not in ("fake-ip","redir-host"):raise ValueError("DNS 模式无效")
    ns=strings(v.get("nameserver",[]),10,250);default=strings(v.get("default-nameserver",[]),10,100)
    if not ns or not default:raise ValueError("DNS 和引导 DNS 不能为空")
    for host in default:
        try:ipaddress.IPv4Address(host)
        except ValueError:raise ValueError("引导 DNS 须填写 IPv4 地址")
    for host in ns:
        try:ipaddress.ip_address(host);continue
        except ValueError:pass
        if not host.startswith(("https://","tls://","quic://","tcp://","udp://")) or not urlsplit(host).hostname or urlsplit(host).username or urlsplit(host).password:raise ValueError("DNS 服务器需为 IP 或受支持的 DNS URI")
    return {"enhanced-mode":mode,"nameserver":ns,"default-nameserver":default,"fake-ip-filter":strings(v.get("fake-ip-filter",[]),200,200)}
def safe_yaml(text):
    if not isinstance(text,str) or len(text.encode())>524288:raise ValueError("YAML 最大 512 KiB")
    # Alias expansion, explicit tags and merge keys are rejected before construction.
    try:
        for t in yaml.scan(text):
            if isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)):raise ValueError("为安全起见，请先展开 YAML 锚点/别名及标签")
        obj=yaml.safe_load(text)
    except yaml.YAMLError:raise ValueError("YAML 格式错误")
    if not isinstance(obj,dict):raise ValueError("Clash 配置必须是 YAML 对象")
    try:json.dumps(obj,allow_nan=False)
    except (ValueError,TypeError,RecursionError):raise ValueError("配置包含不支持的数据类型")
    return obj
def imported_profile(text):
    src=safe_yaml(text)
    proxies=src.get("proxies") or [];groups=src.get("proxy-groups") or [];providers=src.get("proxy-providers") or {};rulesets=src.get("rule-providers") or {}
    if not isinstance(proxies,list) or len(proxies)>600 or not isinstance(groups,list) or len(groups)>100 or not isinstance(providers,dict) or len(providers)>30 or not isinstance(rulesets,dict) or len(rulesets)>80:raise ValueError("配置结构无效或过大")
    pnames=set()
    for p in proxies:
        if not isinstance(p,dict) or p.get("type") not in SAFE_TYPES:raise ValueError("不支持的节点类型")
        pn=name(p.get("name"))
        if pn in pnames or pn in ("DIRECT","REJECT","GLOBAL","COMPATIBLE","PASS"):raise ValueError("节点名称重复或与内置名称冲突")
        # Reject fields referencing local files or executable plugins; all other protocol parameters go to Mihomo validation.
        if any(k.lower().endswith(("-file","-path","-script")) or k.lower() in ("path","script","plugin-opts") for k in p):
            # ss websocket/obfs plugin-opts are legitimate nested protocol settings, but not imported by this conservative version.
            raise ValueError("安全导入不允许节点的外部文件/脚本选项")
        pnames.add(pn)
    pp={}
    for i,(k,v) in enumerate(providers.items()):
        k=name(k)
        if not isinstance(v,dict) or v.get("type","http")!="http":raise ValueError("仅支持 HTTPS 类型 proxy-provider")
        u=valid_url(v.get("url"))
        pp[k]={"type":"http","url":u,"path":f"./providers/profile_{i}_{cache_key(u)}.yaml","proxy":"DIRECT","interval":interval(v.get("interval",86400)),"size-limit":5242880,"health-check":{"enable":True,"url":HEALTH_URL,"interval":300}}
        if isinstance(v.get("filter"),str):pp[k]["filter"]=v["filter"][:300]
    rp={}
    for i,(k,v) in enumerate(rulesets.items()):
        k=name(k)
        if not isinstance(v,dict) or v.get("type","http")!="http" or v.get("behavior") not in ("domain","ipcidr","classical") or v.get("format","yaml") not in ("yaml","text","mrs"):raise ValueError("不支持的 rule-provider")
        u=valid_url(v.get("url"))
        rp[k]={"type":"http","behavior":v["behavior"],"format":v.get("format","yaml"),"url":u,"path":f"./rules/profile_{i}_{cache_key(u)}.{v.get('format','yaml')}","interval":interval(v.get("interval",86400)),"proxy":"DIRECT","size-limit":5242880}
    clean=[];gn=set()
    for g in groups:
        if not isinstance(g,dict) or g.get("type") not in GROUP_TYPES:raise ValueError("不支持的策略组类型")
        n=name(g.get("name"))
        if n in pnames or n in gn or n in ("DIRECT","REJECT","GLOBAL","COMPATIBLE","PASS"):raise ValueError("策略组名称冲突")
        gn.add(n)
        item={"name":n,"type":g["type"]}
        for field in ("proxies","use"):
            if field in g:item[field]=strings(g[field],600,80)
        if item["type"]!="select":item.update(url=HEALTH_URL,interval=300)
        if not item.get("proxies") and not item.get("use"):raise ValueError("策略组不能为空")
        if any(u not in pp for u in item.get("use",[])):raise ValueError("策略组引用不存在的 provider")
        clean.append(item)
    if not proxies and not pp:raise ValueError("配置没有节点或代理集合")
    return {"proxies":proxies,"proxy-providers":pp,"proxy-groups":clean,"rule-providers":rp,"rules":parse_rules(src.get("rules") or [])}
def custom_groups(text,providers):
    if not isinstance(text,str) or len(text)>8192:raise ValueError("策略组格式无效")
    result=[]; names={"GATEWAY","AUTO","DIRECT","REJECT","GLOBAL","PASS","COMPATIBLE"}
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        spl=line.split("|")
        if len(spl)!=3:raise ValueError("策略组格式：名称|select|DIRECT,AUTO,ALL")
        n,t,opts=spl;n=name(n)
        if n in names or t not in GROUP_TYPES or len(result)>=30:raise ValueError("策略组重名、类型不支持或超出数量")
        choices=[x.strip() for x in opts.split(",") if x.strip()]
        if not choices or any(x not in ("DIRECT","REJECT","AUTO","ALL") and x not in [g["name"] for g in result] and x not in providers for x in choices):raise ValueError("策略组成员不存在：使用 DIRECT、REJECT、AUTO、ALL、订阅名称或前序组")
        names.add(n);result.append({"name":n,"type":t,"members":choices})
    return result
def build(state,token,ip,lan):
    s=normalize(state);active=s["active"]
    c={"mixed-port":0,"allow-lan":False,"ipv6":False,"mode":s["mode"],"log-level":"warning","external-controller":"127.0.0.1:9090","secret":token,"profile":{"store-selected":True},"tun":{"enable":active,"stack":"mixed","auto-route":True,"auto-redirect":True,"auto-detect-interface":True,"strict-route":True,"route-exclude-address":[lan],"dns-hijack":["any:53","tcp://any:53"]},"dns":{"enable":active,"listen":f"{ip}:53","ipv6":False,**s["dns"]}}
    if s["source"]=="imported" and s["profile"]:
        p=deepcopy(s["profile"]);c.update({key:p[key] for key in ("proxies","proxy-providers","rule-providers","proxy-groups")})
        choices=[g["name"] for g in c["proxy-groups"]]
        if not choices:
            c["proxy-groups"]=[{"name":"GATEWAY","type":"select","proxies":["DIRECT"]+[x["name"] for x in c["proxies"]],"use":list(c["proxy-providers"])}];choices=["GATEWAY"]
        fallback=choices[0];rules=s["imported_rules"] or p["rules"]
    else:
        pp={};labels={}
        for entry in s["subscriptions"]:
            k=entry["id"];labels[entry["name"]]=k
            pp[k]={"type":"http","url":entry["url"],"proxy":"DIRECT","path":f"./providers/{k}_{cache_key(entry['url'])}.yaml","interval":entry["interval"],"size-limit":5242880,"health-check":{"enable":True,"url":HEALTH_URL,"interval":300}}
            if k!="subscription": pp[k]["override"]={"additional-prefix":f"[{entry['name']}] "}
        c["proxy-providers"]=pp
        custom=[]
        for g in s["groups"]:
            raw=g["members"];use=list(pp) if "ALL" in raw else [labels[x] for x in raw if x in labels]
            proxies=[x for x in raw if x not in labels and x!="ALL" and (x!="AUTO" or pp)]
            if not proxies and not use:proxies=["DIRECT"]
            item={"name":g["name"],"type":g["type"],"proxies":proxies}
            if use:item["use"]=use
            if g["type"]!="select":item.update(url=HEALTH_URL,interval=300)
            custom.append(item)
        c["proxy-groups"]=[{"name":"GATEWAY","type":"select","proxies":(["AUTO"] if pp else [])+["DIRECT"]+[x["name"] for x in custom],"use":list(pp)}]
        if pp:c["proxy-groups"].append({"name":"AUTO","type":"url-test","use":list(pp),"url":HEALTH_URL,"interval":300,"tolerance":50})
        c["proxy-groups"]+=custom;fallback="GATEWAY";rules=s["rules"]
    rules=deepcopy(rules)
    if not rules or not rules[-1].upper().startswith(("MATCH,","FINAL,")):rules.append("MATCH,"+fallback)
    # Always place local subnet direct before user rules. In global mode Mihomo overrides rule matching.
    c["rules"]=[f"IP-CIDR,{lan},DIRECT,no-resolve"]+rules
    return c
