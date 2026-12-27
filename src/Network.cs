using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace FullCone;

internal sealed class Problem(string message, bool pause = false) : Exception(message)
{
    public bool Pause { get; } = pause;
}

internal record Device(string Mac, string Name);
internal record Gateway(string Name, string Local, string Address, bool Preferred);

internal static class Lan
{
    public static bool Private(string? s)
    {
        if (!IPAddress.TryParse(s, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            ip.ToString() != s) return false;
        var b = ip.GetAddressBytes();
        return b[3] is > 0 and < 255 &&
            (b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168);
    }

    public static string Prefix(string ip) => ip[..(ip.LastIndexOf('.') + 1)];

    public static string Expand(string gateway, string input)
    {
        if (!Private(gateway)) throw new Problem("路由器地址应为私有 IPv4 地址。", true);
        var prefix = Prefix(gateway);
        string ip = input.Contains('.') ? input : prefix + input;
        if (!Private(ip) || ip == gateway || !ip.StartsWith(prefix, StringComparison.Ordinal))
            throw new Problem("请输入本网段有效的设备 IP 或尾号，排除网关、网络及广播地址。");
        return ip;
    }

    public static bool ValidMac(string? mac) => mac != null && mac != "00:00:00:00:00:00" &&
        Regex.IsMatch(mac, @"\A[0-9A-F][02468ACE](:[0-9A-F]{2}){5}\z");

    public static string Label(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name == "*") return "未命名";
        return string.Concat(name.EnumerateRunes().Where(c => Rune.IsLetterOrDigit(c)
            || " ._-()".Contains(c.ToString())).Take(28)).Trim();
    }

    public static List<Gateway> Discover()
    {
        var list = new List<Gateway>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up ||
                adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var props = adapter.GetIPProperties();
                bool physical = (adapter.NetworkInterfaceType is NetworkInterfaceType.Ethernet
                    or NetworkInterfaceType.Wireless80211) &&
                    !Regex.IsMatch(adapter.Description + " " + adapter.Name,
                        "vpn|virtual|tailscale|wireguard|tunnel|tap-|clash|tun\\b|hyper-v|wintun|zerotier", RegexOptions.IgnoreCase);
                foreach (var entry in props.GatewayAddresses)
                {
                    string addr = entry.Address.ToString();
                    if (!Private(addr)) continue;
                    var local = props.UnicastAddresses.FirstOrDefault(u => Private(u.Address.ToString()) &&
                        Prefix(u.Address.ToString()) == Prefix(addr) && u.PrefixLength == 24);
                    list.Add(new Gateway(Label(adapter.Name), local?.Address.ToString() ?? "?", addr, physical && local != null));
                }
            }
            catch (NetworkInformationException) { /* Adapter disappeared. Manual entry stays available. */ }
        }
        return list.Distinct().OrderByDescending(g => g.Preferred).ToList();
    }
}

// Build the forward and reverse indexes from the same fresh snapshot.
// A stale name can change the displayed label but can never authorize an address.
internal sealed class Inventory
{
    readonly Dictionary<string, HashSet<string>> ips = new(), macs = new();
    readonly Dictionary<string, string> names = new();

    public static Inventory Parse(string gw, string output)
    {
        string[] lines = output.Replace("\r", "").TrimEnd('\n').Split('\n');
        if (lines.Length < 2 || lines[0] != "LAN " + gw || !Lan.Private(gw))
            throw new Problem("路由器 LAN 地址与登录地址不一致或读取失败，未写入。");
        if (lines[^1] != "END") throw new Problem("设备资料不完整。");
        var result = new Inventory();
        foreach (var line in lines[1..^1])
        {
            var fields = line.Split(' ', 4, StringSplitOptions.TrimEntries);
            if (fields.Length < 3) throw new Problem("无法识别路由器返回的记录。");
            var mac = fields[1];
            if (fields[0] == "NAME")
            {
                if (Lan.ValidMac(mac)) result.names[mac] = Lan.Label(line[("NAME ".Length + mac.Length + 1)..]);
                continue;
            }
            if (fields[0] is not ("LEASE" or "FIXED" or "LIVE") || !Lan.ValidMac(mac))
                throw new Problem("设备资料异常，本轮未写入。");
            var ip = fields[2];
            if (!IPAddress.TryParse(ip, out var ipv4) || ipv4.ToString() != ip ||
                ipv4.AddressFamily != AddressFamily.InterNetwork)
                throw new Problem("设备清单含无效 IPv4 地址。");
            if (Lan.Prefix(ip) != Lan.Prefix(gw)) continue;
            Lan.Expand(gw, ip);
            Add(result.ips, mac, ip);
            Add(result.macs, ip, mac);
            if (fields.Length == 4 && fields[3] is not ("" or "*"))
                result.names.TryAdd(mac, Lan.Label(fields[3]));
        }
        return result;
    }

    static void Add(Dictionary<string, HashSet<string>> index, string key, string value)
    {
        if (!index.TryGetValue(key, out var values)) index[key] = values = [];
        values.Add(value);
    }

    public string? Address(string mac)
    {
        if (!ips.TryGetValue(mac, out var values) || values.Count != 1) return null;
        var ip = values.Single();
        return macs[ip].Count == 1 ? ip : null;
    }

    public Device Identify(string ip)
    {
        if (!macs.TryGetValue(ip, out var values) || values.Count != 1 || Address(values.Single()) != ip)
            throw new Problem("没有唯一可信的 IP 与 MAC 对应关系，请在设备上线后重试。");
        var mac = values.Single();
        return new Device(mac, names.GetValueOrDefault(mac, "未命名"));
    }
}
