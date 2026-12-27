using System.Security.Cryptography;
using System.Xml.Linq;
using FullCone;

const string Gw = "10.20.30.254";
const string One = "02:00:00:00:00:01";
const string Two = "02:00:00:00:00:02";
const string Net = $"LAN {Gw}\nLEASE {One} 10.20.30.1 pc\nLIVE {One} 10.20.30.1\nFIXED {Two} 10.20.30.2 nas\nNAME {Two} My NAS\nEND";
const string Cap = """
FC_CHECK
odmpid=TX-AX6000
productid=TUF-AX6000
firmver=3.0.0.4
buildno=388
extendno=34322
kernel=5.4.246
lan_ipaddr=10.20.30.254
lan_netmask=255.255.255.0
lan_ifname=br0
wan0_pppoe_ifname=ppp0
wan0_nat_x=1
fw_enable_x=1
dmz_ip=off
wan0_ipaddr=up
missing=
cone=yes
nat=readable
masq=yes
direct=no
END
""";
var ep = new Endpoint(Gw, 2200, "demo", false, "SHA256:" + new string('x', 43));
var config = new Config(ep, Guid.NewGuid(), [new(One,"PC"), new(Two,"NAS")], 5, true, Guid.NewGuid());
int count = 0;
void Test(string label, Action check)
{
    check();
    Console.WriteLine("PASS  " + label);
    count++;
}
static void Assert(bool pass)
{
    if (!pass) throw new Exception("assertion failed");
}
static void Fails<T>(Action action) where T : Exception
{
    try { action(); }
    catch (T) { return; }
    throw new Exception("Expected " + typeof(T).Name);
}

Test("RFC1918 /24 and non-.1 gateway", () =>
{
    foreach (var addr in new[] { "10.20.30.1", "172.16.0.1", "172.31.255.253", "192.168.0.254" })
        Assert(Lan.Private(addr));
    foreach (var addr in new[] { "172.32.1.1", "100.64.2.3", "8.8.8.8", "127.0.0.1", "10.1", "10.0.0.0", "10.0.0.255", "::1" })
        Assert(!Lan.Private(addr));
    Assert(Lan.Expand(Gw, "1") == "10.20.30.1");
    foreach (var addr in new[] { "0","254","255","10.20.31.1","22;echo", "0x1","-1" })
        Fails<Problem>(() => Lan.Expand(Gw, addr));
});
Test("strict whitelist", () =>
{
    config.Validate();
    Fails<Problem>(() => (config with { Devices = [new(One,"a"),new(One,"b")] }).Validate());
    Fails<Problem>(() => (config with { Devices = [new("00:00:00:00:00:00","x")] }).Validate());
    Fails<Problem>(() => (config with { Minutes = 0 }).Validate());
    Fails<Problem>(() => (config with { Router = ep with { Port = 65536 } }).Validate());
});
Test("one-to-one address matching", () =>
{
    var i = Inventory.Parse(Gw, Net);
    Assert(i.Identify("10.20.30.2") == new Device(Two,"My NAS"));
    Assert(i.Identify("10.20.30.1").Mac == One);
    Fails<Problem>(() => i.Identify("10.20.30.3"));
    Fails<Problem>(() => Inventory.Parse(Gw, Net[..^4]));
    Fails<Problem>(() => Inventory.Parse(Gw, Net.Replace(One,"bad")));
    Fails<Problem>(() => Inventory.Parse("10.20.30.2", Net));
});
Test("duplicate IP and duplicate MAC do not authorize", () =>
{
    foreach (var row in new[]{ $"LIVE {Two} 10.20.30.1", $"LEASE {One} 10.20.30.4 pc" })
    {
        var snap = Inventory.Parse(Gw, Net.Replace("END",row+"\nEND"));
        Assert(snap.Address(One) == null);
        Fails<Problem>(() => snap.Identify("10.20.30.1"));
    }
});
Test("preflight detects model, subnet, interface, DMZ, firewall, kernel and NAT conflicts", () =>
{
    Assert(Compatibility.Parse(Gw, Cap).Ready);
    foreach (var fault in new[] { "TX-AX6000","255.255.255.0","br0","ppp0","dmz_ip=off","cone=yes",
                  "masq=yes","fw_enable_x=1","nat=readable","direct=no","wan0_nat_x=1","wan0_ipaddr=up" })
        Fails<Problem>(() => Compatibility.Parse(Gw,Cap.Replace(fault,"bad")).Require());
    Fails<Problem>(() => Compatibility.Parse(Gw,Cap.Replace("TX-AX6000","Other")).Require());
    Fails<Problem>(() => Compatibility.Parse(Gw,Cap.Replace("END","")));
});
Test("embedded scripts", () =>
{
    foreach (var name in new[] {"compat.sh","inventory.sh","router.sh"})
        Assert(!Router.Script(name).Contains('\r'));
    Assert(!Router.Script("compat.sh").Contains("iptables -t nat -A"));
});
Test("withdraw only missing entries and reapply on move", () =>
{
    var fake = new Fake(Net.Replace("FIXED","BAD"));
    Fails<Problem>(() => Patrol.Sync(config, fake));
    Assert(fake.Applied == null);
    fake.Snapshot = $"LAN {Gw}\nLEASE {One} 10.20.30.3 pc\nEND";
    var result = Patrol.Sync(config, fake);
    Assert(result.Devices[Two] == null && fake.Applied is ["10.20.30.3"]);
    fake.Snapshot = $"LAN {Gw}\nEND";
    Patrol.Sync(config, fake);
    Assert(fake.Applied?.Length == 0 && config.Devices.Count == 2);
    fake.Snapshot = Net;
    Patrol.Sync(config, fake);
    Assert(fake.Applied is ["10.20.30.1","10.20.30.2"]);
    Fails<Problem>(() => Patrol.Sync(config with { Active = false },fake));
});
Test("boot trigger only, limited principal, no 72h timeout", () =>
{
    var doc = XDocument.Parse(Startup.Xml(@"C:\Program Files\A & B\FullCone.exe"));
    XNamespace ns = doc.Root!.Name.Namespace;
    Assert(doc.Descendants(ns + "Command").Single().Value.Contains("A & B"));
    Assert(doc.Descendants(ns + "ExecutionTimeLimit").Single().Value == "PT0S");
    Assert(doc.Descendants(ns + "UserId").Single().Value == "S-1-5-19");
    Assert(doc.Descendants(ns + "BootTrigger").Count() == 1 && !doc.Descendants(ns + "Repetition").Any());
});
Test("failed, stale and fully paused reports cannot authorize install", () =>
{
    var now = DateTimeOffset.UtcNow;
    var report = new Report(config.Revision, now, now, null, "test",
        new() { [One] = "10.20.30.1", [Two] = null }, Succeeded: true);
    Assert(report.CanInstall(config));
    Assert(!report.CanInstall(config with { Active = false }));
    Assert(!report.CanInstall(config with { Revision = Guid.NewGuid() }));
    Assert(!(report with { Succeeded = false }).CanInstall(config));
    Assert(!(report with { Paused = true }).CanInstall(config));
    Assert(!(report with { Devices = new() { [One] = "10.20.30.1" } }).CanInstall(config));
    Assert(!(report with { Devices = new() { [One] = null, [Two] = null } }).CanInstall(config));
});
Test("generate SSH key and format public key", () =>
{
    var pair = Router.NewKey();
    Assert(pair.Public.StartsWith("ssh-rsa ") && !pair.Public.Contains("PRIVATE"));
    using var rsa = RSA.Create();
    rsa.ImportFromPem(pair.Private);
    Assert(rsa.KeySize >= 3072);
    var blob = Convert.FromBase64String(pair.Public.Split(' ')[1]);
    Assert(blob.AsSpan().EndsWith(rsa.ExportParameters(false).Modulus));
});
foreach (bool installed in new[]{false,true})
{
    Test("store and schedule " + (installed ? "installed" : "local"), () =>
    {
        var dir = Directory.CreateTempSubdirectory("fc-test-");
        try
        {
            var s = new Store(dir.FullName, installed);
            string password = Guid.NewGuid().ToString("N");
            var c = s.Save(config, password);
            Assert(s.Secret(s.Read()!) == password);
            Assert(!File.ReadAllText(Path.Combine(dir.FullName,"config.json")).Contains(password));
            Fails<CryptographicException>(() => s.Secret(c with { Router = ep with { Port = 22 } }));
            var n = s.Save(c, "replacement");
            Assert(s.Secret(n) == "replacement" && dir.GetFiles("*.dat").Length == 1);
            Fails<Problem>(() => s.Save(c));
            using (var gate = s.Lock("operation")) Fails<IOException>(() => s.Lock("operation"));
            Assert(Patrol.Due(n,null,DateTimeOffset.Now));
            var ok = Patrol.Run(s,n,open: () => new Fake(Net));
            Assert(ok.CanInstall(n) && ok.Next.HasValue == installed);
            Assert(!Patrol.Due(n,ok,ok.Time));
            Assert(Patrol.Due(n,ok,ok.Time.AddMinutes(6)) == installed);
            var fail = Patrol.Run(s,n,open: () => new Fake("bad"));
            Assert(fail.Success == ok.Success && !fail.Succeeded && !fail.CanInstall(n));
            Assert(fail.Next.HasValue == installed);
            var paused = Patrol.Run(s,n,open: () => throw new Problem("test",true));
            Assert(paused.Paused && !Patrol.Due(n,paused,DateTimeOffset.Now.AddDays(1)));
            Assert(Patrol.Due(s.Save(n),paused,DateTimeOffset.Now));
            Assert(s.Status()?.Paused == true);
            using (var blockStatus = new FileStream(Path.Combine(dir.FullName, "status.json"),
                   FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var blocked = Patrol.Run(s,n,open: () => throw new Problem("authentication",true));
                Assert(blocked.Paused && !Patrol.Due(n,blocked,DateTimeOffset.Now.AddMinutes(5)));
            }
        }
        finally
        {
            foreach (var f in dir.GetFiles()) f.Delete();
            dir.Delete();
        }
    });
}
if (args is ["--loopback",var portText])
{
    Test("SSH.NET loopback probe, password, private key and host-key rejection", () =>
    {
        string pin = Router.Probe("127.0.0.1", int.Parse(portText), "test");
        Assert(pin.StartsWith("SHA256:"));
        var local = new Endpoint("127.0.0.1",int.Parse(portText),"test",false,pin);
        Fails<Problem>(() => new Router(local with { Fingerprint = ep.Fingerprint }, "fake"));
        Fails<Problem>(() => new Router(local, "wrong"));
        using (var server = new Router(local, "fixture"))
        {
            var report = server.Inspect();
            Assert(!report.Ready && report.Items.First().Detail.Contains("MockRouter"));
            Fails<Problem>(() => server.Read());
        }
        using var keyClient = new Router(local with { Key = true }, Router.NewKey().Private);
        Assert(!keyClient.Inspect().Ready);
    });
}
Console.WriteLine($"{count} checks passed");

sealed class Fake(string text) : IRouter
{
    public string Snapshot = text;
    public string[]? Applied;
    public Inventory Read() => Inventory.Parse("10.20.30.254", Snapshot);
    public string Apply(string[] addresses) { Applied = addresses; return "OK"; }
    public void Dispose() { }
}
