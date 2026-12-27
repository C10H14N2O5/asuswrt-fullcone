# ASUSWRT FullCone

**[下载 v1.0.0 · Windows x64](https://github.com/C10H14N2O5/asuswrt-fullcone/releases/tag/v1.0.0)**　选择 `FullCone.exe` 即可运行。可以用 PowerShell 的 `Get-FileHash .\FullCone.exe -Algorithm SHA256` 与同一发布页的 `SHA256SUMS.txt` 对照。第三方组件声明随程序内嵌，可执行 `FullCone.exe --notices` 查看。

在华硕 TX-AX6000 上按设备启用 IPv4 UDP 全锥映射。Windows 端通过 LAN SSH 读取设备清单，按 MAC 找出当前内网 IP，并更新路由器内存中的 NAT 规则。未选中的设备继续使用原有出口规则。

**先做只读检查。** 双击 Windows x64 单文件 `FullCone.exe`，首次启动直接回车，或运行 `FullCone.exe --check`。可查看型号、固件、接口、内核目标、出口规则及设备资料的读取情况。其他型号可查看检查结果，首版仅允许 TX-AX6000、私有 IPv4 `/24`、`br0` 和单 PPPoE `ppp0` 环境更新规则。原版脚本实测于 ASUSWRT 3.0.0.4.388_34322、Linux 5.4.246。新版的离线通过项和实机验证范围见[验证记录](验证记录.md)。

## 先判断是否需要

适合希望改善 UDP 对等连接建立的设备。全锥规则让已建立的映射能接收来自新外部地址和端口的数据包。它会放宽该设备**所有新出站 IPv4 UDP 流**的入站来源限制。仅选择确有需要的设备，保留主机和路由器防火墙，关闭 DMZ。对于 NAS 或长期在线的服务器，先考虑只映射业务端口。

规则只写入路由器运行中的 NAT 表，保留原有端口转发、连接跟踪、NVRAM 和固件。只有在菜单显式启用自启动时才安装程序并注册 Windows 开机任务。工具无法保证游戏不掉线、网页显示 NAT1 或 Tailscale 一定直连。

## Windows 终端版

1. 把 SSH 限定在 LAN。首次选择 `1` 仅检查，选择 `2` 则检查通过后配置。确认网关、SSH 端口和主机指纹，可选密码或 SSH 密钥认证。
2. 输入设备 IP 或末段数字，可以用空格分隔多台设备。核对设备名、IP 和 MAC，加入完整名单。**按 3 才首次应用**。已有旧版部署时，先停用旧版自动入口，再按当前 IP 重新登记需要保留的设备。
3. 按 `7` 启用自启动。程序将自己安装到固定位置，设备无人登录时也能够以开机任务启动后台。程序自行计时，默认 5 分钟。菜单按 `4` 可调整，按 `9` 复查兼容性。
4. 按 `8` 停止规则管理并撤下托管规则。按 `7` 取消任务可停止后台。只退出终端菜单时，已启用的后台会继续运行。

详见[终端版使用与排错](终端版.md)。旧版与新版共用两条专用链，禁止同时管理同一路由器。

### 构建与测试

在 Windows x64 安装 .NET 10 SDK，在仓库根目录执行以下命令。发布产物位于 `dist/FullCone.exe`，内嵌三个通用 Shell 脚本。运行机无需 Python 或 .NET SDK。

```powershell
dotnet restore tests --locked-mode
dotnet run --project tests --no-restore
dotnet publish src -c Release --no-restore -o dist
.\dist\FullCone.exe --help
```

如有 Git Bash，可在仓库根目录运行 `bash tests/router_spec.sh` 验证模拟 NAT 表。可选 SSH 集成测试需要 Python 与 Paramiko。执行上面的 Debug 测试构建后运行 `python -B tests/ssh_loopback.py tests/bin/Debug/net10.0-windows/win-x64/FullCone.Tests.exe`。测试仅监听本机回环。不要用真实凭据作测试数据。

## 旧版 Python / BAT 使用方式

下列流程保留用于回退，固定网关 `192.168.50.1`、LAN `192.168.50.0/24` 和 SSH 端口 22。旧版不包含常驻后台和新版兼容性检查。

在 Windows 上准备 Python 3.10+ 和系统 OpenSSH 客户端。Python 脚本只用标准库。将路由器 SSH 限定在 LAN，使用 22 端口，先确认自己有相应的管理权限。以下命令在仓库根目录运行。

1. **只读导出。** 运行 `python inventory.py`，核对路由器主机指纹并登录。打开生成的 `local/设备清单.csv`，交叉核对 MAC、网口和记录来源。ARP 缓存可能包含旧地址。
2. **离线生成。** 运行 `python build.py 41 42`。这里的两个尾号是示例，请换成自己清单里的设备。每次传入完整名单，结果写入 `local/policy.sh`。生成后检查文件开头的 MAC 列表。
3. **应用并复核。** 运行 `python build.py --start`，输入路由器登录名并在 OpenSSH 提示处认证。此步骤会改动运行中的 NAT 表。程序连续应用两次，再检查状态和命中计数。首次成功应看到 `APPLIED`、`UNCHANGED`、`MATCH`。已有相同规则时可连续出现两次 `UNCHANGED`。
4. **可选的自用部署包。** 运行 `python build.py --zip` 生成 `local/FullCone-Windows.zip`。该命令将覆盖同名文件。部署机只需 Windows OpenSSH。日常使用、批处理、无人值守认证与回滚见[使用说明](使用说明.md)。

要撤回规则，先停用自己配置的定时任务，再运行 `FullCone.bat remove` 和 `FullCone.bat status`。已有映射可能要等会话结束才消失。

### 旧版怎样更新规则

- `inventory.sh` 与 `inventory.py` 整合静态绑定、DHCP、ARP、邻居表和设备别名。
- `build.py` 把选中的 MAC 写入 `policy.template.sh` 的白名单区域。每次执行时再解析为 IPv4 地址，规则按地址匹配。换址后要及时重跑，长期设备建议使用 DHCP 保留地址。
- `FullCone.bat` 调用路由器已有的 `FULLCONENAT` 目标，管理 `YUNO_FC_OUT1` 和 `YUNO_FC_IN1` 两条链。入站挂接点位于原有端口转发规则之后。运行前会检查型号、接口和现有规则。请勿与其他使用同名链的工具混用。
- `Refresh.bat` 用于已配置 SSH 密钥的无人值守环境。重启、重新拨号或防火墙重载都可能让运行时规则消失或失效。

## 本地验证与归档

旧版运行 `python -B -m unittest discover -s tests -v`。测试使用虚构设备和临时目录，不连接路由器。开发临时文件放入 `tmp/`，发布二进制放入 `dist/`，两者均排除在 Git 外。

`local/` 包含真实设备信息、SSH 登录名、路由器主机公钥、生成的策略、运行日志及个人 ZIP，默认全部排除在 Git 之外。**不要上传整个工作目录或个人部署包。** 需要分发纯源码时，可用 `git archive --format=zip --prefix=asuswrt-fullcone/ -o asuswrt-fullcone-source.zip HEAD`，发布前复核归档内容。

## 许可证

本项目的原创代码采用 [MIT + NO CLAUDE（MITNC-1.0）](LICENSE) 授权。第三方组件的许可信息见[第三方声明](THIRD-PARTY-NOTICES.txt)。
