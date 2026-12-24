# FN Gateway 0.2 — 飞牛局域网旁路由开发版

> Docker Compose 开发版，不是已签名或实机通过的 fnOS FPK。只在本人拥有或有权管理的网络以及授权代理服务中使用。


## 0.2 新功能
- **管理控制台**：蓝白卡片式布局、桌面侧栏和移动端自适应导航，分别提供总览、订阅配置、策略与节点、DNS、连接明细、运行记录。
- **多订阅**：最多 20 个 HTTPS 节点订阅；添加、改名、编辑周期、单个更新、删除；订阅 URL 不回显，存放在私有 volume 中；同名节点带订阅前缀。
- **Clash 配置导入**：导入本地 YAML 文件或粘贴文本，支持已知协议节点、HTTPS 代理集合/规则集合、select/url-test/fallback/load-balance 策略组、规则。外部监听端口、管理 API、TUN、DNS、外部文件/脚本、YAML 锚点等不导入；不是任意第三方完整配置的无条件兼容。配置由 Mihomo 校验后应用。导入配置与托管订阅独立保存。
- **策略组与规则**：规则/全局/直连模式；托管模式可自建组、编写规则和切换任一手动组节点；支持延迟测试。导入模式使用导入的组，允许规则覆盖；内核负责自动策略。节点是否实际连通取决于用户授权的服务。
- **DNS**：Fake-IP / Redir-Host、自定义服务器、IPv4 引导 DNS、Fake-IP 排除规则。DNS 与 TUN 关闭时仅保存配置。
- **监控**：累计上传和下载、实际采样速率及最近 60 点曲线、连接列表（核心返回前 100 条）、关闭指定连接、管理事件日志（最近 150 条，非原始内核日志）。
- **隔离与安全**：NAS 使用原网关；旁路由 macvlan 独立 IPv4；不会开启 DHCP；管理 TLS + 随机强密码；核心 API 仅容器回环。配置及核心启动检查、失败尝试恢复上次配置。启动时 TUN 默认关闭；切换配置、删除订阅、修改规则/DNS 前要求先关闭旁路由。关闭 TUN 后需手动将客户端的网关和 DNS 恢复主路由。

### 尚未完成 / 实机限制
- IPv6 网络接管不支持，TUN 透明转发和 UDP/DNS 实际行为仍需飞牛实体机试验；不承诺无泄漏、旁路由实际可用或所有 Clash 配置兼容。
- FPK 应用中心打包、飞牛双有线网口实机联调未完成。Docker 镜像需要实际构建验证。
- 原始内核日志（防止泄漏订阅密钥）、规则集合手动编辑器、更多 Clash 协议选项及可靠性测试仍待完善。
- 核心版本固定为已验证过的官方 v1.19.27，生产部署请先复核上游安全公告，并自行更新至经验证版本。

### 从 0.1 升级
如果已经使用 0.1，先恢复所有测试客户端的原网关/DNS，在项目目录运行 `docker compose stop`；备份旧目录及数据 volume（含敏感订阅链接，勿上传或分享），保留原 .env。以本版源码替换程序文件，不执行 `down -v`，在相同 compose 项目目录中运行 `docker compose up -d --build`。启动时旧的单订阅 state.json 自动迁移为托管订阅；第一次应用 0.2 后会保存 2 版数据结构，若回滚旧版本，请先用自己的备份恢复旧 state.json/volume。

## 拓扑与限制

主路由继续负责 DHCP、上网；飞牛 NAS 的网关保持为主路由。FN Gateway 作为 macvlan 容器持有另一局域网 IP，核心的 TUN 和路由位于容器网络命名空间，选定测试客户端把 IPv4 网关与 DNS 指向旁路由 IP，其他设备不变。停止服务之前请将测试客户端的网关、DNS 恢复到原配置；本应用不能自动替客户端修改网络设置。不要直接修改主路由 DHCP 或给所有设备分配本应用作为默认网关。

- macvlan 要求真实以太网/虚拟交换支持额外 MAC 地址；无线网口、特定虚拟机网络、OVS/网桥等环境可能不能用。Docker macvlan 宿主机与容器默认互不可达，所以管理页面应从另一台局域网设备打开，NAS 本机可能打不开。
- 本版本只尝试 IPv4 旁路由，IPv6 不经本应用；不承诺流量无泄漏、全局代理、UDP 或 DNS 转发实机效果。TUN 配置已启用并不等于透明转发已通过物理网络测试。
- 支持 HTTPS 节点订阅（通常包含 proxies 节点清单）以及符合上方安全导入范围的 Clash YAML。非 HTTPS 链接和特殊订阅转换未实现。订阅链接可能含密钥，请只在本地管理界面填写；配置及节点缓存存于 volume，不转发给任何外部管理平台。仅信任自己的订阅来源。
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

4. 从订阅配置页面保存本人授权的订阅地址，等待节点数大于 0；在策略与节点页面选 AUTO 或实际节点，查看测速。使用无隐私的测试节点先验证。然后点击启用旁路由，确认在页面看到 TUN 启用。任何失败都不要修改客户端。
5. 选择一台测试电脑，记录网卡原来的 IP、子网掩码、网关、DNS；如果使用手动 IP 配置，保持 IP/掩码原值且避免地址冲突。仅将 IPv4 网关和 DNS 换为旁路由 IP，测试：
   - 浏览器打开管理页，主路由和 NAS 局域网服务正常；其他设备无影响。
   - 使用自己授权的网络测试目标，确认直连/代理切换，检查 IPv4、IPv6、DNS、TCP、UDP 和断网行为。
   - 关闭或停止前，把测试设备原网关与 DNS 改回主路由（原本 DHCP 则恢复自动配置）。
6. 服务停止及回滚：客户端恢复网络配置后运行 `docker compose down`。数据 volume 会保留；不要加 `-v`，除非已经备份且明确要删除订阅。

## 验证
- 使用官方 GitHub release 的 Mihomo v1.19.27 AMD64 二进制，云端启动真实核心（无宿主机网络修改、TUN 关闭）；认证与跨站请求拒绝、模拟 HTTPS 订阅、多订阅、手动更新、策略切换、规则校验失败保留旧配置、DNS 保存、YAML 安全导入、配置来源切换、连接明细数据、事件日志、订阅删除已通过自动化测试。
- 浏览器以真实后台及本地模拟节点验证首页、各导航模块与选择策略的实际交互。数据是本地模拟，未联网至用户节点。
- 未验证 Docker/macvlan、飞牛真机、TUN 的物理转发与 IPv6，不可据此宣称生产可用。
- 开发测试：先安装 requirements.txt。在专用测试环境运行：

  ```bash
  MIHOMO_TEST_BIN=/path/to/mihomo python3 test_gateway.py
  MIHOMO_TEST_BIN=/path/to/mihomo python3 test_subscription.py
  MIHOMO_TEST_BIN=/path/to/mihomo python3 test_v02.py
  # 可选：安装 Playwright 与本地 Chromium 后测试浏览器交互
  MIHOMO_TEST_BIN=/path/to/mihomo FNG_CHROMIUM=/path/to/chromium python3 test_v02.py
  ```

## 官方依据
- https://github.com/FNOSP/fnos-developer-skill
- https://github.com/MetaCubeX/mihomo
- https://wiki.metacubex.one/config/inbound/tun/
- https://wiki.metacubex.one/config/proxy-providers/
- https://wiki.metacubex.one/api/
- https://docs.docker.com/engine/network/drivers/macvlan/
