using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace FullCone;

internal sealed record Config(Endpoint Router, Guid Credential, List<Device> Devices,
    int Minutes = 5, bool Active = false, Guid Revision = default)
{
    public void Validate()
    {
        if (Router == null || !Lan.Private(Router.Address) || Router.Port is < 1 or > 65535 ||
            !Regex.IsMatch(Router.User ?? "", @"\A[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,62}\z") ||
            !Regex.IsMatch(Router.Fingerprint ?? "", @"\ASHA256:[a-zA-Z0-9+/]{43}\z") ||
            Minutes is < 1 or > 1440 || Credential == Guid.Empty || Revision == Guid.Empty ||
            Devices == null || Devices.Count > 253 || Devices.Any(d => d == null || !Lan.ValidMac(d.Mac)) ||
            Devices.DistinctBy(d => d.Mac).Count() != Devices.Count)
            throw new Problem("本机配置无效，已停止操作。", true);
    }
}

internal sealed record Report(Guid Revision, DateTimeOffset Time, DateTimeOffset? Success,
    DateTimeOffset? Next, string Message, Dictionary<string, string?> Devices, bool Paused = false,
    bool Succeeded = false)
{
    public bool Verified(Config config) => Revision == config.Revision && Succeeded && !Paused &&
        Devices != null && Devices.Count == config.Devices.Count && config.Devices.All(d => Devices.ContainsKey(d.Mac));

    public bool CanInstall(Config config) => config.Active && Verified(config) &&
        Devices.Values.Any(ip => ip != null);
}

internal sealed class Store(string root, bool installed)
{
    public string Root => root;
    public bool Installed => installed;
    public static string Local => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FullCone");
    public static string Shared => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FullCone");
    public static string Binary => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FullCone", "FullCone.exe");
    public static Store Current() => File.Exists(Binary) ? new(Shared, true) : new(Local, false);

    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    string Settings => Path.Combine(root, "config.json");
    string State => Path.Combine(root, "status.json");
    string Credential(Guid id) => Path.Combine(root, $"credential-{id:N}.dat");
    DataProtectionScope Scope => installed ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser;
    static byte[] Entropy(Endpoint ep) => Encoding.UTF8.GetBytes(
        $"FullCone/v1/{ep.Address}/{ep.Port}/{ep.User}/{ep.Key}/{ep.Fingerprint}");

    public FileStream Lock(string name)
    {
        Directory.CreateDirectory(root);
        return new FileStream(Path.Combine(root, name + ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    static void Atomic(string path, byte[] data)
    {
        string temp = path + "." + Guid.NewGuid().ToString("N");
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(data);
                output.Flush(true);
            }
            File.Move(temp, path, true);
        }
        finally { File.Delete(temp); }
    }

    public Config? Read()
    {
        if (!File.Exists(Settings)) return null;
        var config = JsonSerializer.Deserialize<Config>(File.ReadAllBytes(Settings))
            ?? throw new Problem("配置文件为空。", true);
        config.Validate();
        return config;
    }

    public string Secret(Config config)
    {
        var bytes = ProtectedData.Unprotect(File.ReadAllBytes(Credential(config.Credential)), Entropy(config.Router), Scope);
        try { return Encoding.UTF8.GetString(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    // Publish the new credential first; a stopped process never leaves a config
    // pointing at a half-written secret. Keep a single active generation.
    public Config Save(Config config, string? secret = null)
    {
        Directory.CreateDirectory(root);
        if (root == Local && File.Exists(Binary)) throw new Problem("检测到安装版，请重新打开菜单。");
        var previous = Read();
        if (previous != null && config.Revision != previous.Revision)
            throw new Problem("配置已被其他窗口修改，请重新打开菜单。");
        var next = config with { Revision = Guid.NewGuid(), Credential = secret == null ? config.Credential : Guid.NewGuid() };
        next.Validate();
        if (secret != null)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(secret);
            try { Atomic(Credential(next.Credential), ProtectedData.Protect(bytes, Entropy(next.Router), Scope)); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        else if (previous == null || previous.Router != config.Router)
            throw new Problem("更改登录信息需要重新认证。");
        Atomic(Settings, JsonSerializer.SerializeToUtf8Bytes(next, Json));
        if (secret != null && previous != null) File.Delete(Credential(previous.Credential));
        return next;
    }

    public Report? Status()
    {
        try
        {
            // Allow the worker to atomically replace a previous report while the menu reads it.
            using var input = new FileStream(State, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return JsonSerializer.Deserialize<Report>(input);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    public void Record(Report result)
    {
        Atomic(State, JsonSerializer.SerializeToUtf8Bytes(result, Json));
        string path = Path.Combine(root, "recent.log");
        try
        {
            if (File.Exists(path) && new FileInfo(path).Length >= 256 * 1024)
                File.Move(path, path + ".old", true);
            File.AppendAllText(path, $"{result.Time:yyyy-MM-dd HH:mm:ss}  {result.Message}\n");
        }
        catch (IOException) { /* status.json is authoritative. */ }
    }
}
