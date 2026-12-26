# ASUSWRT FullCone

在华硕 TX-AX6000 上按设备启用 IPv4 UDP 全锥映射。Windows 端通过 LAN SSH 读取设备清单，按 MAC 找出当前内网 IP，并更新路由器内存中的 NAT 规则。未选中的设备继续使用原有出口规则。

**适用范围**　已在 TX-AX6000、ASUSWRT 3.0.0.4.388_34322、Linux 5.4.246 上验证。当前版本固定使用网关 `192.168.50.1`、LAN `192.168.50.0/24`、桥接口 `br0` 和 PPPoE 接口 `ppp0`。不适合直接套用到不同型号、子网或双 WAN 环境。

## 先判断是否需要

适合希望改善 UDP 对等连接建立的设备。全锥规则让已建立的映射能接收来自新外部地址和端口的数据包。它会放宽该设备**所有新出站 IPv4 UDP 流**的入站来源限制。仅选择确有需要的设备，保留主机和路由器防火墙，关闭 DMZ。对于 NAS 或长期在线的服务器，先考虑只映射业务端口。

这套工具没有修改固件、写入 NVRAM、创建启动项或清空已有连接跟踪。它不能保证游戏不掉线、所有网页都显示 NAT1 或 Tailscale 一定直连。见[实际验证与限制](验证记录.md)。

## 从源代码开始

在 Windows 上准备 Python 3.10+ 和系统 OpenSSH 客户端。Python 脚本只用标准库。将路由器 SSH 限定在 LAN，使用 22 端口，先确认自己有相应的管理权限。以下命令在仓库根目录运行。

1. **只读导出。** 运行 `python inventory.py`，核对路由器主机指纹并登录。打开生成的 `local/设备清单.csv`，交叉核对 MAC、网口和记录来源。ARP 缓存可能包含旧地址。
2. **离线生成。** 运行 `python build.py 41 42`。这里的两个尾号是示例，请换成自己清单里的设备。每次传入完整名单，结果写入 `local/policy.sh`。生成后检查文件开头的 MAC 列表。
3. **应用并复核。** 运行 `python build.py --start`，输入路由器登录名并在 OpenSSH 提示处认证。此步骤会改动运行中的 NAT 表。程序连续应用两次，再检查状态和命中计数。首次成功应看到 `APPLIED`、`UNCHANGED`、`MATCH`。已有相同规则时可连续出现两次 `UNCHANGED`。
4. **可选的自用部署包。** 运行 `python build.py --zip` 生成 `local/FullCone-Windows.zip`。该命令将覆盖同名文件。部署机只需 Windows OpenSSH。日常使用、批处理、无人值守认证与回滚见[使用说明](使用说明.md)。

要撤回规则，先停用自己配置的定时任务，再运行 `FullCone.bat remove` 和 `FullCone.bat status`。已有映射可能要等会话结束才消失。

## 怎样更新规则

- `inventory.sh` 与 `inventory.py` 整合静态绑定、DHCP、ARP、邻居表和设备别名。
- `build.py` 把选中的 MAC 写入 `policy.template.sh` 的白名单区域。每次执行时再解析为 IPv4 地址，规则按地址匹配。换址后要及时重跑，长期设备建议使用 DHCP 保留地址。
- `FullCone.bat` 调用路由器已有的 `FULLCONENAT` 目标，管理 `YUNO_FC_OUT1` 和 `YUNO_FC_IN1` 两条链。入站挂接点位于原有端口转发规则之后。运行前会检查型号、接口和现有规则。请勿与其他使用同名链的工具混用。
- `Refresh.bat` 用于已配置 SSH 密钥的无人值守环境。重启、重新拨号或防火墙重载都可能让运行时规则消失或失效。

## 本地验证与归档

运行 `python -B -m unittest discover -s tests -v`。测试使用虚构设备和临时目录，不连接路由器。

`local/` 包含真实设备信息、SSH 登录名、路由器主机公钥、生成的策略、运行日志及个人 ZIP，默认全部排除在 Git 之外。**不要上传整个工作目录或个人部署包。** 需要分发纯源码时，可用 `git archive --format=zip --prefix=asuswrt-fullcone/ -o asuswrt-fullcone-source.zip HEAD`，发布前复核归档内容。
