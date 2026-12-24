"""0.2 tests using a real local Mihomo and synthetic HTTPS subscriptions."""
import base64, http.server, json, os, pathlib, signal, ssl, subprocess, sys, tempfile, threading, time, unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from profiles import build, defaults, imported_profile, normalize, custom_groups, dns_settings, parse_rules
PROFILE="""mixed-port: 9999
allow-lan: true
external-controller: 0.0.0.0:9090
secret: do-not-import
tun:
  enable: true
proxies:
  - name: Lab
    type: socks5
    server: 127.0.0.1
    port: 1
proxy-groups:
  - name: LabSelect
    type: select
    proxies: [DIRECT, Lab]
rules:
  - DOMAIN-SUFFIX,example.test,DIRECT
  - MATCH,LabSelect
"""
class Profiles(unittest.TestCase):
    def test_safe_profile(self):
        s=defaults();s["source"]="imported";s["profile"]=imported_profile(PROFILE)
        c=build(s,"local","127.0.0.1","192.168.1.0/24")
        self.assertEqual(c["external-controller"],"127.0.0.1:9090");self.assertEqual(c["mixed-port"],0)
        self.assertFalse(c["allow-lan"]);self.assertFalse(c["tun"]["enable"]);self.assertEqual(c["secret"],"local")
        self.assertEqual(c["rules"][0],"IP-CIDR,192.168.1.0/24,DIRECT,no-resolve")
        self.assertEqual(c["proxy-groups"][0]["name"],"LabSelect")
        with self.assertRaises(ValueError):imported_profile("proxies: &p []\nx: *p")
        with self.assertRaises(ValueError):imported_profile("proxy-providers: {test: {type: file, path: /etc/shadow}}")
    def test_state_dns_rules(self):
        s=normalize({"url":"https://example.test/sub","interval":3600,"active":True})
        self.assertEqual(s["subscriptions"][0]["id"],"subscription");self.assertTrue(s["active"])
        self.assertEqual(custom_groups("备份|select|DIRECT,ALL",{"订阅"})[0]["name"],"备份")
        with self.assertRaises(ValueError):custom_groups("GATEWAY|select|DIRECT",set())
        with self.assertRaises(ValueError):parse_rules("MATCH,DIRECT\nDOMAIN,example.test,DIRECT")
        with self.assertRaises(ValueError):dns_settings({"nameserver":["https://dns.example/dns-query"],"default-nameserver":["invalid"]})
@unittest.skipUnless(os.getenv("MIHOMO_TEST_BIN"),"requires local Mihomo")
class Integration(unittest.TestCase):
    def test_real_api_and_optional_browser(self):
        with tempfile.TemporaryDirectory() as d:
            base=pathlib.Path(d);cert=base/"cert.pem";key=base/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            class Fixture(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    tag="One" if self.path.startswith("/one") else "Two"
                    data=f"proxies:\n  - name: {tag}\n    type: socks5\n    server: 127.0.0.1\n    port: 1\n".encode()
                    self.send_response(200);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
                def log_message(self,*args):pass
            fixture=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture);c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(cert,key);fixture.socket=c.wrap_socket(fixture.socket,server_side=True)
            threading.Thread(target=fixture.serve_forever,daemon=True).start()
            password="local-only-test-password-0123456";origin="https://127.0.0.1:8443";auth="Basic "+base64.b64encode(("admin:"+password).encode()).decode();ctx=ssl._create_unverified_context()
            env=dict(os.environ,DATA_DIR=str(base/"data"),GATEWAY_IP="127.0.0.1",LAN_SUBNET="192.168.1.0/24",ADMIN_PASSWORD=password,MIHOMO_BIN=os.environ["MIHOMO_TEST_BIN"],SSL_CERT_FILE=str(cert))
            proc=subprocess.Popen([sys.executable,"gateway.py"],env=env,start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def req(path,data=None):
                with urlopen(Request(origin+path,data=None if data is None else json.dumps(data).encode(),headers={"Authorization":auth,"Content-Type":"application/json","Origin":origin}),context=ctx,timeout=45) as r:return json.load(r)
            def wait_for(check,seconds=15):
                end=time.monotonic()+seconds
                while time.monotonic()<end:
                    try:
                        s=req("/api/status")
                        if check(s):return s
                    except OSError:pass
                    time.sleep(.2)
                raise AssertionError("status check timed out")
            try:
                wait_for(lambda s:s["core"])
                for title,path in [("Alpha","one"),("Beta","two")]:
                    req("/api/subscriptions/save",{"name":title,"url":f"https://127.0.0.1:{fixture.server_port}/{path}?token=hidden_fixture","interval":3600})
                s=wait_for(lambda s:s["node_count"]==2)
                self.assertEqual(len(s["subscriptions"]),2);self.assertNotIn("hidden_fixture",json.dumps(s))
                sid=s["subscriptions"][0]["id"];req("/api/subscriptions/update",{"id":sid})
                s=req("/api/policy",{"mode":"rule","groups":"Backup|select|DIRECT,ALL","rules":"DOMAIN-SUFFIX,example.test,DIRECT\nMATCH,GATEWAY"})
                self.assertIn("Backup",[g["name"] for g in s["groups"]])
                req("/api/select",{"group":"Backup","name":"DIRECT"})
                s=req("/api/dns",{"enhanced-mode":"redir-host","nameserver":["223.5.5.5"],"default-nameserver":["223.5.5.5"],"fake-ip-filter":["+.lan","+.local"]})
                self.assertEqual(s["dns"]["enhanced-mode"],"redir-host")
                try:req("/api/policy",{"mode":"rule","groups":"","rules":"MATCH,NotAGroup"})
                except HTTPError as e:self.assertEqual(e.code,400)
                else:self.fail("invalid policy accepted")
                self.assertEqual(req("/api/status")["custom_groups"][0]["name"],"Backup")
                s=req("/api/profile/import",{"yaml":PROFILE});self.assertEqual(s["source"],"imported")
                self.assertEqual(s["node_count"],1);self.assertEqual(len(s["subscriptions"]),2);self.assertFalse(s["active"])
                req("/api/select",{"group":"LabSelect","name":"Lab"})
                self.assertEqual(next(g for g in req("/api/status")["groups"] if g["name"]=="LabSelect")["current"],"Lab")
                s=req("/api/source",{"source":"managed"});self.assertEqual(s["source"],"managed")
                s=wait_for(lambda s:s["node_count"]==2)
                self.assertEqual(s["mode"],"rule");self.assertTrue(s["events"]);self.assertIsInstance(s["connection_rows"],list)
                self.assertNotIn("hidden_fixture",json.dumps(s));self.assertNotIn("do-not-import",json.dumps(s))
                # UI is tested only when explicitly provided a local headless Chromium.
                browser_bin=os.getenv("FNG_CHROMIUM")
                if browser_bin:
                    from playwright.sync_api import sync_playwright
                    with sync_playwright() as p:
                        browser=p.chromium.launch(executable_path=browser_bin,args=["--no-sandbox"])
                        page=browser.new_page(viewport={"width":1440,"height":950},ignore_https_errors=True,http_credentials={"username":"admin","password":password})
                        errors=[];page.on("pageerror",lambda e:errors.append(str(e)));page.goto(origin,wait_until="networkidle")
                        page.get_by_text("内核在线",exact=True).wait_for()
                        self.assertEqual(page.locator("#count").inner_text(),"2")
                        if os.getenv("FNG_SCREENSHOT_DIR"):page.screenshot(path=str(pathlib.Path(os.environ["FNG_SCREENSHOT_DIR"])/"FN-Gateway-0.2-dashboard.png"),full_page=True)
                        for tab,text in [("subscriptions","订阅列表"),("nodes","实时策略组"),("dns","DNS 配置"),("connections","连接明细"),("logs","应用运行记录")]:
                            page.locator('nav button[data-tab="'+tab+'"]').click();self.assertTrue(page.locator("#"+tab).get_by_role("heading",name=text,exact=True).is_visible())
                        page.locator('nav button[data-tab="nodes"]').click();page.locator("#groupSelect").select_option("Backup")
                        page.locator("#nodeSelect").select_option("DIRECT");page.locator("#selectNode").click()
                        page.locator("#notice").get_by_text("操作完成").wait_for(timeout=12000)
                        self.assertFalse(errors,errors);browser.close()
                req("/api/subscriptions/delete",{"id":sid});s=wait_for(lambda s:len(s["subscriptions"])==1)
                self.assertEqual(s["subscriptions"][0]["name"],"Beta")
            finally:
                os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10);fixture.shutdown();fixture.server_close()
if __name__=="__main__":unittest.main(verbosity=2)
