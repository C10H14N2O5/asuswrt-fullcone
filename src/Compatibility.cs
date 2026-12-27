namespace FullCone;

internal record Check(string Title, string Detail, bool Ok, bool Temporary = false);
internal record Compatibility(List<Check> Items)
{
    public bool Ready => Items.All(item => item.Ok);

    public void Require()
    {
        var failed = Items.Where(i => !i.Ok).OrderBy(i => i.Temporary).FirstOrDefault();
        if (failed != null)
            throw new Problem("兼容性检查未通过 · " + failed.Title + " · " + failed.Detail, !failed.Temporary);
    }

    public static Compatibility Parse(string address, string text)
    {
        var rows = text.Replace("\r", "").TrimEnd('\n').Split('\n');
        if (rows[0] != "FC_CHECK" || rows[^1] != "END") throw new Problem("兼容性报告不完整，未写入。");
        var data = new Dictionary<string, string>();
        foreach (string row in rows[1..^1])
        {
            var fields = row.Split('=', 2);
            if (fields.Length != 2 || !data.TryAdd(fields[0], fields[1]))
                throw new Problem("兼容性报告异常，未写入。");
        }
        string Get(string key) => data.TryGetValue(key, out var v) ? v : throw new Problem("兼容性报告缺项。");
        string Show(string key) => Lan.Label(Get(key));
        string model = Get("odmpid").Length == 0 ? Get("productid") : Get("odmpid");
        bool supported = model == "TX-AX6000";
        bool tools = Get("missing") == "";
        bool cone = Get("cone") == "yes";
        bool firewall = Get("fw_enable_x") == "1" && Get("wan0_nat_x") == "1" && Get("dmz_ip") == "off";
        bool nat = Get("nat") == "readable";
        bool wanReady = Get("wan0_pppoe_ifname") == "ppp0" && Get("wan0_ipaddr") == "up";
        bool standard = Get("masq") == "yes" && Get("direct") == "no";
        return new([
            new("路由器型号", $"{Lan.Label(model)} ({Show("productid")})" + (supported ? "" : " · 首版仅允许 TX-AX6000"), supported),
            new("固件信息", $"{Show("firmver")}.{Show("buildno")}_{Show("extendno")}  Linux {Show("kernel")} · 原脚本验证于 388_34322", true),
            new("局域网", $"{Show("lan_ipaddr")} / {Show("lan_netmask")} · {Show("lan_ifname")}，要求登录地址为 br0 私有 /24 网关",
                Lan.Private(address) && Get("lan_ipaddr") == address && Get("lan_netmask") == "255.255.255.0" && Get("lan_ifname") == "br0"),
            new("系统工具", tools ? "已具备" : "缺少 " + Show("missing"), tools),
            new("内核全锥目标", cone ? "已检测到 FULLCONENAT" : "未检测到 FULLCONENAT", cone, true),
            new("NAT 与防火墙", firewall ? "已开启，DMZ 关闭" : "请开启 NAT 和防火墙，并关闭 DMZ", firewall),
            new("NAT 表读取", nat ? "可读取" : "请检查 SSH 管理权限", nat, true),
            new("拨号出口", wanReady ? "ppp0 已就绪" : "需要单 PPPoE 出口 ppp0 并已获得地址", wanReady, true),
            new("出口规则", standard ? "存在默认 MASQUERADE 规则" : "默认规则缺失或存在其他全锥规则", standard, true)
        ]);
    }
}
