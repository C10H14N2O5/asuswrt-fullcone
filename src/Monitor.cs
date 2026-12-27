using System.Security.Cryptography;

namespace FullCone;

internal static class Patrol
{
    public static Result Sync(Config config, IRouter router)
    {
        config.Validate();
        if (!config.Active) throw new Problem("尚未启用规则管理。", true);
        var inventory = router.Read();
        var devices = config.Devices.ToDictionary(d => d.Mac, d => inventory.Address(d.Mac));
        string[] targets = devices.Values.OfType<string>().ToArray();
        string action = router.Apply(targets);
        int missing = devices.Count - targets.Length;
        string status = devices.Count == 0 ? "托管规则已撤销" :
            $"已核验 {targets.Length}/{devices.Count} 台" + (missing == 0 ? "" : $"，暂停 {missing} 台，旧规则已撤下");
        return new Result($"{action} · {status}", devices);
    }

    public static Problem Describe(Exception ex) => ex switch
    {
        Problem e => e,
        UnauthorizedAccessException => new("无权访问本机配置，请检查运行账户。", true),
        CryptographicException => new("无法解密凭据，请用原账户重新验证 SSH。", true),
        FileNotFoundException => new("凭据文件缺失，请重新验证 SSH。", true),
        System.ComponentModel.Win32Exception { NativeErrorCode: 1223 } => new("已取消管理员授权。"),
        System.Runtime.InteropServices.COMException e => new($"Windows 任务或快捷方式操作失败 (0x{e.HResult:X8})。"),
        System.Text.Json.JsonException => new("本机配置格式错误。", true),
        IOException => new("文件或连接不可用，请检查程序状态和网络。"),
        _ => new("连接或操作失败（" + ex.GetType().Name + "），请核对路由器、SSH 端口和网络。")
    };

    public static Report Run(Store store, Config config, int failures = 0, Func<IRouter>? open = null)
    {
        Report report;
        try
        {
            using IRouter router = open != null ? open() : new Router(config.Router, store.Secret(config));
            var result = Sync(config, router);
            var now = DateTimeOffset.Now;
            report = new(config.Revision, now, now,
                store.Installed && config.Devices.Count != 0 ? now.AddMinutes(config.Minutes) : null,
                result.Message, result.Devices, Succeeded: true);
        }
        catch (Exception ex)
        {
            var problem = Describe(ex);
            var now = DateTimeOffset.Now;
            int delay = Math.Min(config.Minutes * 60, 15 << Math.Clamp(failures, 0, 5));
            report = new(config.Revision, now, store.Status()?.Success,
                store.Installed && !problem.Pause ? now.AddSeconds(delay) : null,
                problem.Message + " 规则状态未确认。", new(), problem.Pause);
        }
        // Preserve the SSH retry deadline in memory even if the local disk is busy.
        try { store.Record(report); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return report with { Message = report.Message + " 本地状态写入失败。" };
        }
        return report;
    }

    public static bool Due(Config config, Report? last, DateTimeOffset now) => config.Active &&
        (last == null || last.Revision != config.Revision || (!last.Paused && last.Next <= now));

    public static int Worker()
    {
        if (!string.Equals(Environment.ProcessPath, Store.Binary, StringComparison.OrdinalIgnoreCase)) return 2;
        var store = new Store(Store.Shared, true);
        using var singleton = store.Lock("worker");
        // A rejected host key or password must not cause retries on every reboot.
        Report? last = store.Status() is { Paused: true } paused && paused.Revision != Guid.Empty ? paused : null;
        int failures = 0;
        while (true)
        {
            try
            {
                using var gate = store.Lock("operation");
                Config? config = store.Read();
                if (config != null && Due(config, last, DateTimeOffset.Now))
                {
                    if (last?.Revision != config.Revision) failures = 0;
                    last = Run(store, config, failures);
                    failures = last.Succeeded ? 0 : Math.Min(failures + 1, 5);
                }
            }
            catch (IOException) { /* Menu holds the lock, or disk is briefly unavailable. */ }
            catch (Exception e)
            {
                var now = DateTimeOffset.Now;
                if (last?.Revision != Guid.Empty)
                {
                    last = new(Guid.Empty, now, store.Status()?.Success, null, Describe(e).Message, new(), true);
                    store.Record(last);
                }
            }
            // Only local revision checks here. SSH runs on schedule or explicit request.
            Thread.Sleep(2000);
        }
    }
}
