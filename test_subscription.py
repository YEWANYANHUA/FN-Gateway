"""Local fake HTTPS source; no real subscription, no TUN, no internet proxy."""
import http.server, ssl, tempfile, subprocess, os, time, threading
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    base=Path(d); key=base/"key.pem"; cert=base/"cert.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    class Fixture(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data=b"proxies:\n  - name: Local-fixture\n    type: socks5\n    server: 127.0.0.1\n    port: 1\n"
            self.send_response(200);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        def log_message(self,*a):pass
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key);server.socket=context.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    os.environ["SSL_CERT_FILE"]=str(cert);os.environ["DATA_DIR"]=str(base/"data");os.environ["MIHOMO_BIN"]=os.environ["MIHOMO_TEST_BIN"]
    import gateway
    m=gateway.Manager()
    try:
        m.switch(m.state)
        st={**m.state,"url":f"https://127.0.0.1:{server.server_port}/subscriber","active":False}
        m.switch(st)
        for _ in range(50):
            s=m.summary()
            if s["providers"].get("subscription",{}).get("count")==1:break
            time.sleep(.15)
        else:raise AssertionError(s)
        assert "Local-fixture" in s["group"]["choices"],s
        m.api("/proxies/GATEWAY","PUT",{"name":"Local-fixture"})
        assert m.summary()["group"]["current"]=="Local-fixture"
        m.api("/providers/proxies/subscription","PUT")
        print("通过：本地 HTTPS 模拟订阅，真实 Mihomo 拉取 1 个节点、节点选择及手动更新。")
    finally:m.stop();server.shutdown();server.server_close()
