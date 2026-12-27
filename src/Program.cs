using System.Text;
using System.Text.RegularExpressions;

namespace FullCone;

internal static class Program
{
    static void Write(string text, ConsoleColor color = ConsoleColor.Gray)
    {
        if (!Console.IsOutputRedirected) Console.ForegroundColor = color;
        Console.WriteLine(text);
        if (!Console.IsOutputRedirected) Console.ResetColor();
    }

    static string Input(string label, string fallback = "")
    {
        Console.Write(label + (fallback.Length > 0 ? " [" + fallback + "]" : "") + " > ");
        string value = Console.ReadLine()?.Trim() ?? throw new EndOfStreamException();
        return value.Length == 0 ? fallback : value;
    }

    static bool Confirm(string label) => Input(label + "  (y/N)").Equals("y", StringComparison.OrdinalIgnoreCase);

    static int Number(string label, int fallback, int max)
    {
        if (!int.TryParse(Input(label, fallback > 0 ? fallback.ToString() : ""), out int n) || n < 1 || n > max)
            throw new Problem($"请输入 1 到 {max} 的整数。");
        return n;
    }

    static string Password()
    {
        if (Console.IsInputRedirected) throw new Problem("请在交互式终端输入密码。");
        Console.Write("路由器密码（输入不回显，Esc 取消） > ");
        var text = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Escape) throw new Problem("已取消。");
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && text.Length > 0) text.Length--;
            else if (!char.IsControl(key.KeyChar)) text.Append(key.KeyChar);
        }
        Console.WriteLine();
        if (text.Length == 0) throw new Problem("密码不能为空。");
        return text.ToString();
    }

    static string Address(Endpoint? old)
    {
        List<Gateway> list;
        try { list = Lan.Discover(); }
        catch (System.Net.NetworkInformation.NetworkInformationException) { list = []; }
        var candidates = list.Where(g => g.Preferred).ToArray();
        foreach (var g in list) Write($"  {g.Name}  {g.Local}  →  {g.Address}" + (g.Preferred ? "" : "  (请手动核对)"));
        string suggested = old?.Address ?? (candidates.Length == 1 ? candidates[0].Address : "");
        string address = Input("路由器 IPv4 地址", suggested);
        if (!Lan.Private(address)) throw new Problem("请输入有效的局域网私有 IPv4 地址。");
        return address;
    }

    static void CheckRouter(Router router)
    {
        Write("\n  只读兼容性检查    /    未修改路由器", ConsoleColor.Cyan);
        var report = router.Inspect();
        foreach (var item in report.Items)
            Write($"  {(item.Title == "固件信息" ? "[i]" : item.Ok ? "[+]" : "[-]")} {item.Title}    {item.Detail}",
                item.Ok ? ConsoleColor.Gray : ConsoleColor.Yellow);
        report.Require();
    }

    static Config? Setup(Store store, Config? current, bool checkOnly = false)
    {
        Write("\n  连接路由器    仅 TX-AX6000 可写规则  /  LAN SSH", ConsoleColor.Cyan);
        Write("  请确认路由器已启用局域网 SSH，保留防火墙并关闭 DMZ。");
        var old = current?.Router;
        var address = Address(old);
        int port = Number("SSH 端口", old?.Port ?? 22, 65535);
        if (current?.Active == true && address != old!.Address)
            throw new Problem("请先撤销原路由器上的托管规则，再更换地址。");
        string user = Input("SSH 用户名", old?.User ?? "");
        if (!Regex.IsMatch(user, @"\A[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,62}\z")) throw new Problem("用户名格式无效。");
        Write("正在读取 SSH 主机指纹…");
        string pin = Router.Probe(address, port, user);
        Write($"  {address}:{port}   {pin}", ConsoleColor.Yellow);
        if (old != null && pin != old.Fingerprint)
        {
            if (current!.Active) throw new Problem("主机指纹与已托管路由器不符，已停止。请先核实路由器身份。");
            Write("注意，主机指纹已变化。", ConsoleColor.Red);
        }
        if (!Confirm("已通过可信渠道核对以上指纹并信任此路由器？")) throw new Problem("已取消登录。");
        string choice = checkOnly ? Input("[1] 密码   [3] 读取已有无口令私钥", "1")
            : Input("[1] 密码   [2] 生成专用 SSH 密钥   [3] 读取已有无口令私钥", "2");
        string secret;
        switch (choice)
        {
            case "1": secret = Password(); break;
            case "2" when !checkOnly:
                var pair = Router.NewKey();
                Write("\n请把以下整行公钥追加到路由器 SSH 授权密钥，保留原有条目并应用。");
                Write(pair.Public, ConsoleColor.Green);
                if (!Confirm("已保存公钥，开始验证？")) throw new Problem("已取消，请移除刚才添加的公钥。");
                secret = pair.Private;
                break;
            case "3":
                string file = Input("专用 SSH 私钥文件路径").Trim('"');
                if (!Path.IsPathFullyQualified(file) || file.StartsWith(@"\\") ||
                    new FileInfo(file).Length > 65536) throw new Problem("请指定本地私钥文件的完整路径。");
                secret = File.ReadAllText(file);
                break;
            default: throw new Problem("已取消。");
        }
        var endpoint = new Endpoint(address, port, user, choice != "1", pin);
        var config = (current ?? new Config(endpoint, Guid.Empty, [])) with { Router = endpoint };
        using (var router = new Router(endpoint, secret))
        {
            CheckRouter(router);
            router.ReadInventory();
        }
        if (checkOnly)
        {
            Write("只读检查通过，设备资料可读取。未保存凭据或测试公网 NAT 类型。", ConsoleColor.Green);
            return null;
        }
        Config saved;
        using (var gate = store.Lock("operation"))
        {
            if (store.Read()?.Revision != current?.Revision) throw new Problem("设置已变化，请刷新后重试。");
            saved = store.Save(config, secret);
        }
        Write("SSH 登录及环境检查通过，配置已保存。", ConsoleColor.Green);
        if (current == null)
        {
            var updated = Add(store, saved);
            if (updated == saved) return saved;
            using var gate = store.Lock("operation");
            return store.Save(updated);
        }
        return saved;
    }

    static Config Add(Store store, Config config)
    {
        string input = Input("设备 IP 或尾号（可用空格或逗号分隔，直接回车跳过）");
        if (input.Length == 0) return config;
        var ips = input.Split([' ', ',', '，', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Select(ip => Lan.Expand(config.Router.Address, ip)).Distinct().ToArray();
        if (ips.Length == 0) throw new Problem("请至少指定一台设备。");
        // Read after the user supplies the addresses, even on first setup.
        // Never keep the SSH connection open across an interactive prompt.
        Inventory inventory;
        using (var router = new Router(config.Router, store.Secret(config)))
        {
            inventory = router.Read();
        }
        var devices = config.Devices.ToList();
        foreach (var ip in ips)
        {
            var device = inventory.Identify(ip);
            if (devices.Any(d => d.Mac == device.Mac)) throw new Problem(ip + " 对应的设备已在名单中。");
            Write($"  {ip}    {device.Name}    {device.Mac}");
            devices.Add(device);
        }
        if (!Confirm("确认加入以上设备？名单内所有新建 IPv4 UDP 映射将使用全锥。")) return config;
        return config with { Devices = devices };
    }

    static void Display(Store store, Config config)
    {
        if (!Console.IsOutputRedirected) Console.Clear();
        var report = store.Status();
        bool current = report?.Verified(config) == true;
        bool running = store.Installed && Startup.Running();
        Write("\n  FULLCONE    /    TX-AX6000    ·    IPv4 UDP\n", ConsoleColor.Cyan);
        Write($"  {config.Router.Address}:{config.Router.Port}    {(config.Router.Key ? "SSH 密钥" : "SSH 密码")}    " +
            (running ? "后台运行中" : store.Installed ? "已安装 · 后台未运行" : "手动模式"));
        Write($"  间隔 {config.Minutes} 分钟    上次成功 {report?.Success?.ToString("MM-dd HH:mm:ss") ?? "暂无"}");
        if (report != null && report.Revision == config.Revision)
        {
            Write("  " + report.Message, report.Succeeded ? ConsoleColor.Green : ConsoleColor.Yellow);
            if (running && config.Active && report.Next is { } next) Write($"  下次巡检 {next:HH:mm:ss}");
        }
        else Write(config.Active ? "  配置已变化，等待核验。" : "  名单尚未应用。", ConsoleColor.Yellow);
        Write("\n  白名单   /   最近核验结果");
        if (config.Devices.Count == 0) Write("  暂无设备");
        for (int i = 0; i < config.Devices.Count; i++)
        {
            var d = config.Devices[i];
            string state = !config.Active ? "巡检未启用" : current && report!.Devices.TryGetValue(d.Mac, out var ip)
                ? ip == null ? "暂停 · 等待地址" : ip + "  已核验" : "待核验";
            Write($"  {i + 1,2}   {d.Mac}   {state,-24} {Lan.Label(d.Name)}");
        }
        Write("\n  [1] 添加设备      [2] 删除设备       [3] 应用并立即巡检");
        Write("  [4] 巡检间隔      [5] SSH 设置       [6] 最近日志");
        Write("  [7] 自启动管理    [8] 撤销全部规则   [9] 只读兼容性检查");
        Write("  [0] 退出菜单");
        Write(running ? "  退出菜单后后台继续运行。回车刷新。" : "  回车刷新。启用自启动后可无人值守巡检。");
    }

    static void Manage(Store store, Config config, string choice)
    {
        if (choice == "7")
        {
            Write("  [1] 安装并启用开机巡检    [2] 停止后台并取消自启动（保留配置和当前规则）");
            string operation = Input("操作");
            if (operation is not ("1" or "2")) return;
            var verified = store.Status();
            if (operation == "1" && verified?.CanInstall(config) != true)
                throw new Problem("请先用 [3] 应用完整白名单，并确认至少一台设备已有生效规则。");
            if (!store.Installed && operation == "2") return;
            if (Confirm(operation == "1" ? "将安装到 Program Files 并注册开机任务，继续？" : "确认取消自启动？"))
            {
                Startup.Change(operation == "1");
                Write(operation == "1" ? "后台已启动，请刷新查看核验状态。" : "已取消开机任务。");
            }
            return;
        }
        if (choice == "6")
        {
            var path = Path.Combine(store.Root, "recent.log");
            if (File.Exists(path)) foreach (var line in File.ReadLines(path).TakeLast(15)) Write(line);
            else Write("暂无巡检日志。");
            return;
        }
        // Never hold the background worker's lock while waiting for a user.
        bool save = true;
        switch (choice)
        {
            case "1":
                var updated = Add(store, config);
                if (updated == config) return;
                config = updated;
                break;
            case "2":
                if (config.Devices.Count == 0) return;
                int index = Number("移除序号", 0, config.Devices.Count) - 1;
                if (!Confirm("移除 " + config.Devices[index].Mac + " 并更新规则？")) return;
                var devices = config.Devices.ToList();
                devices.RemoveAt(index);
                config = config with { Devices = devices };
                break;
            case "3":
                if (config.Devices.Count == 0) throw new Problem("请先添加设备。");
                if (!config.Active && !Confirm("将按以上完整名单接管本工具的全锥规则，确认旧脚本已停用并继续？")) return;
                config = config with { Active = true };
                break;
            case "4":
                config = config with { Minutes = Number("巡检间隔（分钟）", config.Minutes, 1440) };
                break;
            case "5":
                config = Setup(store, config)!;
                save = false;
                break;
            case "9": CheckExisting(store, config); return;
            case "8":
                if (!Confirm("停止本工具的规则管理并撤下全部托管规则？将保留设备名单。")) return;
                using (var clearing = store.Lock("operation"))
                {
                    config = store.Save(config with { Active = false });
                    var clear = Patrol.Run(store, config with { Active = true, Devices = [] });
                    Write(clear.Message + (clear.Succeeded ? "，已有映射可能持续至超时。" : " 请重新执行 [8]。"));
                }
                return;
            default: return;
        }
        using var gate = store.Lock("operation");
        if (store.Read()?.Revision != config.Revision) throw new Problem("设置已变化，请刷新后重试。");
        if (save) config = store.Save(config);
        if (!config.Active) Write("已保存。核对完整名单后，按 [3] 应用。");
        else if (store.Installed && Startup.Running()) Write("已提交后台。按回车刷新查看结果。");
        else Write(Patrol.Run(store, config).Message);
    }

    static void CheckExisting(Store store, Config config)
    {
        using var router = new Router(config.Router, store.Secret(config));
        CheckRouter(router);
        router.ReadInventory();
        Write("只读检查通过，设备资料可读取。此结果不代表公网 NAT 类型。", ConsoleColor.Green);
    }

    static int Main(string[] args)
    {
        try
        {
            if (args is ["--worker"]) return Patrol.Worker();
            Console.OutputEncoding = Encoding.UTF8;
            if (args is ["--install" or "--disable", var sid])
            {
                Startup.Elevated(args[0], sid);
                return 0;
            }
            if (args is ["--check"])
            {
                var current = Store.Current();
                if (current.Read() is { } existing) CheckExisting(current, existing);
                else Setup(current, null, true);
                return 0;
            }
            if (args is ["--notices"])
            {
                using var reader = new StreamReader(typeof(Program).Assembly.GetManifestResourceStream("notices.txt")!);
                Console.Write(reader.ReadToEnd());
                return 0;
            }
            if (args.Length != 0)
            {
                Write("FullCone 1.0.0  ·  Windows x64  ·  TX-AX6000  ·  直接运行 FullCone.exe 打开终端菜单。");
                Write("FullCone.exe --check    只读检测型号、固件、网络环境和全锥能力");
                Write("FullCone.exe --notices  查看第三方组件声明");
                return args is ["--help"] or ["--version"] ? 0 : 2;
            }
            while (true)
            {
                try
                {
                    var store = Store.Current();
                    Config? config = store.Read();
                    if (config == null)
                    {
                        if (store.Installed) throw new Problem("已安装的配置缺失，未操作路由器。");
                        Write("  ASUSWRT FullCone    /    首次设置", ConsoleColor.Cyan);
                        Write("  建议先做兼容性检查。未知型号只显示报告，禁止写入规则。");
                        string first = Input("[1] 只读兼容性检查（不保存）  [2] 检查并配置  [0] 退出", "1");
                        if (first == "0") return 0;
                        if (first == "1")
                        {
                            Setup(store, null, true);
                            Input("回车返回");
                            continue;
                        }
                        if (first != "2") continue;
                        Setup(store, null);
                        continue;
                    }
                    Display(store, config);
                    string choice = Input("\n  请选择");
                    if (choice == "0") return 0;
                    if (choice.Length == 0) continue;
                    Manage(store, config, choice);
                }
                catch (EndOfStreamException) { return 0; }
                catch (IOException e) when ((e.HResult & 0xffff) == 32)
                {
                    Write("另一次巡检或配置仍在执行，请稍后重试。", ConsoleColor.Yellow);
                }
                catch (Exception e) { Write(Patrol.Describe(e).Message, ConsoleColor.Red); }
                if (Input("回车继续，0 退出") == "0") return 0;
            }
        }
        catch (EndOfStreamException) { return args.Length == 0 ? 0 : 2; }
        catch (Exception e)
        {
            if (args is not ["--worker"])
            {
                Write(Patrol.Describe(e).Message, ConsoleColor.Red);
                if (args.Length == 2 && !Console.IsInputRedirected) Console.ReadLine();
            }
            return 2;
        }
    }
}
