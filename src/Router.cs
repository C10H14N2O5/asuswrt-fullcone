using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace FullCone;

internal sealed record Endpoint(string Address, int Port, string User, bool Key, string Fingerprint);
internal record Result(string Message, Dictionary<string, string?> Devices);

internal interface IRouter : IDisposable
{
    Inventory Read();
    string Apply(string[] addresses);
}

internal sealed class Router : IRouter
{
    readonly SshClient client;
    // A public key formatted as ssh-rsa can use modern RSA/SHA-2 signatures.
    // Some SSH servers disconnect immediately on a legacy SHA-1 proposal.
    sealed class SigningKey(PrivateKeyFile file) : IPrivateKeySource
    {
        public IReadOnlyCollection<Renci.SshNet.Security.HostAlgorithm> HostKeyAlgorithms { get; } =
            file.HostKeyAlgorithms.Where(a => a.Name != "ssh-rsa").ToArray();
    }

    readonly PrivateKeyFile? key;
    readonly Endpoint endpoint;
    public string Fingerprint { get; private set; } = "";

    public static (string Private, string Public) NewKey()
    {
        using var rsa = RSA.Create(3072);
        string pem = rsa.ExportRSAPrivateKeyPem();
        using var file = ReadKey(pem);
        var blob = file.HostKeyAlgorithms.First().Data;
        return (pem, "ssh-rsa " + Convert.ToBase64String(blob) + " FullCone");
    }

    static PrivateKeyFile ReadKey(string pem)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(pem));
        return new PrivateKeyFile(stream);
    }

    // End the handshake before user authentication. Confirmation happens on
    // the menu thread, outside the SSH negotiation timeout.
    public static string Probe(string address, int port, string user)
    {
        using var probe = new SshClient(new ConnectionInfo(address, port, user,
            new NoneAuthenticationMethod(user)) { Timeout = TimeSpan.FromSeconds(12) });
        string? observed = null;
        probe.HostKeyReceived += (_, e) =>
        {
            e.CanTrust = false;
            observed = "SHA256:" + e.FingerPrintSHA256;
        };
        try { probe.Connect(); }
        catch (Exception) when (observed != null) { return observed; }
        throw new Problem("无法确认路由器 SSH 指纹。", true);
    }

    public Router(Endpoint ep, string secret)
    {
        endpoint = ep;
        key = ep.Key ? ReadKey(secret) : null;
        client = key != null ? new SshClient(ep.Address, ep.Port, ep.User, new SigningKey(key))
                             : new SshClient(ep.Address, ep.Port, ep.User, secret);
        client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(15);
        bool rejected = false;
        client.HostKeyReceived += (_, e) =>
        {
            e.CanTrust = false;
            Fingerprint = "SHA256:" + e.FingerPrintSHA256;
            e.CanTrust = Fingerprint == ep.Fingerprint;
            rejected = !e.CanTrust;
        };
        try { client.Connect(); }
        catch (Exception ex)
        {
            Dispose();
            if (rejected) throw new Problem("路由器主机指纹未确认或已变化。请核实后重新设置 SSH。", true);
            if (ex is SshAuthenticationException || ex is SshConnectionException
                { DisconnectReason: Renci.SshNet.Messages.Transport.DisconnectReason.NoMoreAuthenticationMethodsAvailable })
                throw new Problem("SSH 认证失败，请检查用户名和密码或授权公钥。", true);
            throw;
        }
    }

    internal static string Script(string resource)
    {
        using var reader = new StreamReader(typeof(Router).Assembly.GetManifestResourceStream(resource)!);
        // Parse the complete script before doing any work, even if SSH breaks mid-transfer.
        return "(\n" + reader.ReadToEnd().Replace("\r", "") + "\n)\n";
    }

    string Execute(string resource, string args = "")
    {
        using var command = client.CreateCommand("sh -s --" + args);
        command.CommandTimeout = TimeSpan.FromSeconds(35);
        var running = command.ExecuteAsync();
        using (var input = command.CreateInputStream())
            input.Write(Encoding.UTF8.GetBytes(Script(resource)));
        running.GetAwaiter().GetResult();
        string result = command.Result.TrimEnd();
        if (command.ExitStatus == 0) return result;
        throw result.Split('\n').Last().Trim() switch
        {
            "ERROR MODEL" => new Problem("仅支持 TX-AX6000，已停止。", true),
            "ERROR LAN" => new Problem("LAN 必须为已确认的 /24 网段和 br0。", true),
            "ERROR FIREWALL" or "ERROR NAT" or "ERROR DMZ" => new Problem("需要启用路由器防火墙及 NAT，关闭 DMZ。", true),
            "ERROR MODULE" => new Problem("未检测到 FULLCONENAT。", true),
            "ERROR FOREIGN" => new Problem("检测到不属于本工具的规则，拒绝覆盖。", true),
            "ERROR LOCK" => new Problem("路由器上已有操作或锁未释放。"),
            "ERROR WAN" => new Problem("PPPoE 出口尚未就绪或发生变化。"),
            "ERROR REMOVE" => new Problem("未能确认规则已撤销，请人工检查。", true),
            "ERROR VERIFY" or "ERROR UPDATE" => new Problem("更新未通过复核，当前规则状态未知。"),
            _ => new Problem("路由器未返回完整有效的数据，请检查网络、设备资料及固件。")
        };
    }

    public Compatibility Inspect() => Compatibility.Parse(endpoint.Address, Execute("compat.sh"));

    public Inventory Read()
    {
        var report = Inspect();
        report.Require();
        return ReadInventory();
    }

    internal Inventory ReadInventory() => Inventory.Parse(endpoint.Address, Execute("inventory.sh"));

    public string Apply(string[] addresses)
    {
        // Only canonical, validated IPv4 literals enter the remote command line.
        if (!Lan.Private(endpoint.Address) || addresses.Any(s => Lan.Expand(endpoint.Address, s) != s))
            throw new Problem("地址校验失败。", true);
        return Execute("router.sh", " " + string.Join(' ', addresses.Prepend(endpoint.Address))) switch
        {
            "OK UNCHANGED" => "规则一致",
            "OK APPLIED" => "已更新并复核",
            _ => throw new Problem("无法确认规则结果。")
        };
    }

    public void Dispose()
    {
        client.Dispose();
        key?.Dispose();
    }
}
