import base64, json, os, pathlib, ssl, subprocess, sys, tempfile, time, unittest
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import gateway
from setup import validate
class UnitTest(unittest.TestCase):
    def test_network(self):
        self.assertEqual(validate("eth0","192.168.5.0/24","192.168.5.1","192.168.5.2"),("192.168.5.0/24","192.168.5.1","192.168.5.2"))
        for x in ["192.168.5.1","192.168.5.0","192.168.6.2","192.168.5.255"]:
            with self.assertRaises(ValueError): validate("eth0","192.168.5.0/24","192.168.5.1",x)
    def test_config(self):
        state={"active":False,"url":"","interval":3600}
        c=gateway.config(state,"token")
        self.assertFalse(c["tun"]["enable"]);self.assertFalse(c["allow-lan"]);self.assertEqual(c["external-controller"],"127.0.0.1:9090")
        state.update(active=True,url="https://example.invalid/sub?token=secret")
        c=gateway.config(state,"token")
        self.assertTrue(c["tun"]["enable"]);self.assertTrue(c["tun"]["auto-redirect"])
        self.assertEqual(c["proxy-providers"]["subscription"]["interval"],3600)
        self.assertEqual(c["rules"][0],f"IP-CIDR,{gateway.LAN},DIRECT,no-resolve")
    def test_url(self):
        self.assertEqual(gateway.valid_url("https://example.test/sub?token=abc"),"https://example.test/sub?token=abc")
        for u in ("http://example.test","file:///data","https://user:pass@host","https://foo/#fragment","https://foo/\na"):
            with self.assertRaises(ValueError):gateway.valid_url(u)
@unittest.skipUnless(os.getenv("MIHOMO_TEST_BIN"),"requires local Mihomo binary")
class LiveTest(unittest.TestCase):
    def test_web(self):
        with tempfile.TemporaryDirectory() as d:
            password="local-test-only-password-0123456"
            env=dict(os.environ,DATA_DIR=d,GATEWAY_IP="127.0.0.1",LAN_SUBNET="192.168.1.0/24",ADMIN_PASSWORD=password,MIHOMO_BIN=os.environ["MIHOMO_TEST_BIN"])
            # Separate process group prevents an orphaned core on test teardown.
            proc=subprocess.Popen([sys.executable,"gateway.py"],env=env,start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ctx=ssl._create_unverified_context()
            auth="Basic "+base64.b64encode(("admin:"+password).encode()).decode()
            def req(path,body=None,authorized=True,origin="https://127.0.0.1:8443"):
                headers={"Authorization":auth} if authorized else {}
                if body is not None:headers.update({"Content-Type":"application/json","Origin":origin})
                return urlopen(Request("https://127.0.0.1:8443"+path,data=None if body is None else json.dumps(body).encode(),headers=headers),context=ctx,timeout=6)
            try:
                for _ in range(40):
                    try:
                        with req("/api/status") as r: state=json.load(r)
                        break
                    except OSError:time.sleep(.3)
                else:self.fail("server not ready")
                self.assertTrue(state["core"]);self.assertFalse(state["active"]);self.assertFalse(state["configured"])
                with req("/") as r:self.assertIn(b"FN Gateway",r.read())
                with self.assertRaises(HTTPError) as e:req("/api/status",authorized=False)
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:req("/api/active",{"active":True},origin="https://other.invalid")
                self.assertEqual(e.exception.code,403)
                with self.assertRaises(HTTPError) as e:req("/api/active",{"active":True})
                self.assertEqual(e.exception.code,400)
                with self.assertRaises(HTTPError) as e:req("/api/subscription",{"url":"file:///etc/passwd"})
                self.assertEqual(e.exception.code,400)
                self.assertNotIn(password,json.dumps(state))
            finally:
                import signal
                os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
if __name__=="__main__":unittest.main(verbosity=2)
