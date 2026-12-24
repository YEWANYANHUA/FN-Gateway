# FN Gateway 0.1 — 飞牛局域网旁路由开发版

> 这是 Docker Compose 开发原型，不是已签名或实机通过的 fnOS FPK。仅在自己管理的设备与网络中部署、使用授权的代理服务。

## 功能
- 独立 macvlan IPv4 地址：不使用 host 网络，不改 NAS 的默认网关，不启用 DHCP。
- 通过 HTTPS 管理界面输入支持 Mihomo proxy-providers 的 Clash YAML 节点订阅。支持定时及手动更新、AUTO / DIRECT / 节点选择、延迟查询、连接数、流量累计。
- 核心为 Mihomo v1.19.27（Docker 构建时下载官方镜像，开发固定版本）；不在包内携带真实订阅、密码或内核二进制。
- TUN 默认关闭，须先有有效节点才允许启用。不直接开放 Mihomo 控制端口、HTTP/SOCKS 代理端口。管理面板 HTTPS + 随机密码，核心管理 API 仅容器回环可达。

## 拓扑与限制

主路由继续负责 DHCP、上网；飞牛 NAS 的网关保持为主路由。FN Gateway 作为 macvlan 容器持有另一局域网 IP，核心的 TUN 和路由位于容器网络命名空间，选定测试客户端把 IPv4 网关与 DNS 指向旁路由 IP，其他设备不变。停止服务之前请将测试客户端的网关、DNS 恢复到原配置；本应用不能自动替客户端修改网络设置。不要直接修改主路由 DHCP 或给所有设备分配本应用作为默认网关。

- macvlan 要求真实以太网/虚拟交换支持额外 MAC 地址；无线网口、特定虚拟机网络、OVS/网桥等环境可能不能用。Docker macvlan 宿主机与容器默认互不可达，所以管理页面应从另一台局域网设备打开，NAS 本机可能打不开。
- 本版本只尝试 IPv4 旁路由，IPv6 不经本应用；不承诺流量无泄漏、全局代理、UDP 或 DNS 转发实机效果。TUN 配置已启用并不等于透明转发已通过物理网络测试。
- 仅导入兼容 Mihomo 节点订阅的 HTTPS URL（通常包含 proxies 节点清单）。整份完整策略组/规则配置、非 HTTPS 链接与特殊订阅转换未实现。订阅链接可能含密钥，请只在本地管理界面填写；配置及节点缓存存于 volume，不转发给任何外部管理平台。仅信任自己的订阅来源。
- 开发版固定为已验证可运行的官方核心镜像版本；正式部署请根据上游发布/安全公告复核版本。不要将 8443、53 或旁路由 IP 暴露到互联网，不做端口映射。
- 应用重启后默认恢复 TUN 关闭；不要让终端永久依赖未通过验证的旁路由。

## 首次安装（需飞牛支持 Docker Compose）
1. 在飞牛上启用 Docker，解压此源码目录。使用有线网口。先只读检查 `ip -br addr`、`ip route`、`ls -l /dev/net/tun`，确认有网口与 TUN、主路由 IP、真实网段、一个没有被使用且不在 DHCP 动态分配池内的 IPv4 地址。不要把示例网段照搬；不要抢占 NAS 或主路由 IP。
2. 例如：主路由 192.168.1.1，网段 192.168.1.0/24，已保留的旁路由 IP 192.168.1.10，真实网口 eth0。若有 Python 3，在该目录执行：

   ```bash
   python3 setup.py --iface eth0 --subnet 192.168.1.0/24 --router 192.168.1.1 --ip 192.168.1.10
   docker compose config --quiet
   docker compose up -d --build
   ```

   setup 会生成权限为 0600 的 .env 并显示初始随机密码。不覆盖已有 .env。若飞牛没有 Python 3，可以自行创建同样五个字段的 .env（参考 compose.yaml，随机密码至少 20 字符），并限制文件权限。

3. 从同一局域网的另一台电脑打开 https://旁路由IP:8443 。管理账户 admin。初次使用是自签名证书；先在 NAS 终端用以下命令核对浏览器显示的证书指纹，确认是自己的管理服务后再信任。不要在无法验证证书的页面输入订阅。

   ```bash
   docker compose exec gateway openssl x509 -in /data/tls.crt -noout -fingerprint -sha256
   ```

4. 从本地管理页保存本人授权的订阅地址，等待节点数大于 0；选 AUTO 或实际节点，查看测速。使用无隐私的测试节点先验证。然后点击启用旁路由，确认在页面看到 TUN 启用。任何失败都不要修改客户端。
5. 选择一台测试电脑，记录网卡原来的 IP、子网掩码、网关、DNS；如果使用手动 IP 配置，保持 IP/掩码原值且避免地址冲突。仅将 IPv4 网关和 DNS 换为旁路由 IP，测试：
   - 浏览器打开管理页，主路由和 NAS 局域网服务正常；其他设备无影响。
   - 使用自己授权的网络测试目标，确认直连/代理切换，检查 IPv4、IPv6、DNS、TCP、UDP 和断网行为。
   - 关闭或停止前，把测试设备原网关与 DNS 改回主路由（原本 DHCP 则恢复自动配置）。
6. 服务停止及回滚：客户端恢复网络配置后运行 `docker compose down`。数据 volume 会保留；不要加 `-v`，除非已经备份且明确要删除订阅。

## 验证范围
- 云端实测：使用来自官方 GitHub 的 Mihomo v1.19.27 AMD64 可执行文件；真实核心启动、版本/API 查询、HTTPS 管理界面、认证、跨站请求拒绝、缺订阅时拒绝启用、地址与配置校验；本地自签 HTTPS 模拟订阅拉取、节点选择、手动更新通过。
- 未验证：Docker 镜像实际构建、Docker macvlan、容器转发、飞牛真机 UI/权限、真实节点接通、IPv4/IPv6/DNS/UDP 实机行为。云端没有 Docker，不能宣称旁路由已经实机可用。
- 下一阶段：根据实际 fnOS 版本、物理/虚拟网口及网段，验证隔离容器和客户端转发；再用官方 fnpack 工具封装 FPK、验证安装/卸载/升级。当前仅交付可开发的 Docker 原型。
- 测试命令：`MIHOMO_TEST_BIN=/path/to/mihomo python3 test_gateway.py` 与 `MIHOMO_TEST_BIN=/path/to/mihomo python3 test_subscription.py`（测试配置和本地模拟订阅，不需要真实凭据）。

## 官方依据
- https://github.com/FNOSP/fnos-developer-skill
- https://github.com/MetaCubeX/mihomo
- https://wiki.metacubex.one/config/inbound/tun/
- https://wiki.metacubex.one/config/proxy-providers/
- https://wiki.metacubex.one/api/
- https://docs.docker.com/engine/network/drivers/macvlan/
