using System.Diagnostics;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace FullCone;

internal static class Startup
{
    internal const string Name = "AsuswrtFullCone";
    static readonly string ProgramDir = Path.GetDirectoryName(Store.Binary)!;
    static readonly string Shortcut = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.CommonPrograms), "ASUSWRT FullCone.lnk");

    static dynamic Scheduler()
    {
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)!)!;
        scheduler.Connect();
        return scheduler.GetFolder("\\");
    }

    static dynamic? Find(dynamic folder)
    {
        dynamic task;
        try { task = folder.GetTask(Name); }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { return null; }
        dynamic actions = task.Definition.Actions;
        if (actions.Count != 1 || actions[1].Type != 0 ||
            !string.Equals((string)actions[1].Path, Store.Binary, StringComparison.OrdinalIgnoreCase) ||
            actions[1].Arguments != "--worker")
            throw new Problem("发现同名的其他计划任务，未做修改。");
        return task;
    }

    internal static string Xml(string exe) => $"""
        <Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo><Description>ASUSWRT FullCone · 开机启动白名单巡检</Description></RegistrationInfo>
          <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
          <Principals>
            <Principal id="Worker">
              <UserId>S-1-5-19</UserId>
              <RunLevel>LeastPrivilege</RunLevel>
              <ProcessTokenSidType>Unrestricted</ProcessTokenSidType>
            </Principal>
          </Principals>
          <Settings>
            <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
            <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
            <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
            <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
            <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
          </Settings>
          <Actions Context="Worker">
            <Exec><Command>{SecurityElement.Escape(exe)}</Command><Arguments>--worker</Arguments></Exec>
          </Actions>
        </Task>
        """;

    // Use the per-task SID rather than granting all LocalService processes access.
    static SecurityIdentifier TaskSid()
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true,
            Arguments = "/showsid /tn " + Name
        };
        using var process = Process.Start(info)!;
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        var match = Regex.Match(output, @"S-1-5-87-(?:[0-9]+-){4}[0-9]+");
        if (process.ExitCode != 0 || !match.Success) throw new Problem("无法解析开机任务身份，安装已取消。");
        return new SecurityIdentifier(match.Value);
    }

    static void CleanPath(string path)
    {
        if (Directory.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new Problem("部署目录是链接，已停止。");
    }

    static void CreateDataFolder(SecurityIdentifier user, SecurityIdentifier task)
    {
        DirectorySecurity acl = new();
        acl.SetAccessRuleProtection(true, false);
        void Allow(SecurityIdentifier id, FileSystemRights permissions) =>
            acl.AddAccessRule(new FileSystemAccessRule(id, permissions,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
        Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
        Allow(user, FileSystemRights.Modify);
        Allow(task, FileSystemRights.Modify);
        // Create an ACL-protected directory first; an existing destination
        // (including a junction) must never be reused for the initial install.
        var staging = new DirectoryInfo(Store.Shared + "." + Guid.NewGuid().ToString("N"));
        staging.Create(acl);
        staging.MoveTo(Store.Shared);
    }

    static void InstallFiles(Config config, string secret, SecurityIdentifier user)
    {
        if (Directory.Exists(Store.Shared) || Directory.Exists(ProgramDir) || File.Exists(Shortcut))
            throw new Problem("部署位置已存在文件，请核实原安装。本次不会覆盖。");
        var sid = TaskSid();
        Directory.CreateDirectory(ProgramDir);
        CleanPath(ProgramDir);
        CreateDataFolder(user, sid);
        var target = new Store(Store.Shared, true);
        target.Save(config, secret);
        // Test unsealing the installed copy before the task is registered.
        if (target.Secret(target.Read()!) != secret) throw new Problem("凭据迁移核验失败。");
        File.Copy(Environment.ProcessPath!, Store.Binary, overwrite: false);
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        dynamic link = shell.CreateShortcut(Shortcut);
        link.TargetPath = Store.Binary;
        link.WorkingDirectory = ProgramDir;
        link.Save();
    }

    // The elevated process only accepts predefined actions and fixed system paths.
    public static void Elevated(string action, string expectedSid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
            identity.User?.Value != expectedSid)
            throw new Problem("请使用配置工具的同一 Windows 账户提升权限。");
        CleanPath(ProgramDir);
        CleanPath(Store.Shared);
        dynamic folder = Scheduler();
        dynamic? task = Find(folder);
        if (action == "--disable")
        {
            if (task == null) return;
            using var gate = new Store(Store.Shared, true).Lock("operation");
            if (task.State == 4) task.Stop(0);
            folder.DeleteTask(Name, 0);
            return;
        }
        if (action != "--install") throw new Problem("未知安装操作。");
        if (!File.Exists(Store.Binary))
        {
            if (task != null) throw new Problem("存在同名任务，请先检查旧安装。");
            if (File.Exists(Path.ChangeExtension(Environment.ProcessPath, ".dll")))
                throw new Problem("请使用 dotnet publish 发布的单文件 EXE 安装。");
            var source = new Store(Store.Local, false);
            using var gate = source.Lock("operation");
            var config = source.Read() ?? throw new Problem("请先完成 SSH 设置。");
            var verified = source.Status();
            if (verified?.CanInstall(config) != true) throw new Problem("请先手动核验白名单。");
            InstallFiles(config, source.Secret(config), identity.User!);
        }
        if (task == null)
        {
            // TASK_CREATE, TASK_LOGON_SERVICE_ACCOUNT. No Windows password.
            task = folder.RegisterTask(Name, Xml(Store.Binary), 2, "S-1-5-19", null, 5);
        }
        if (!task.Enabled) task.Enabled = true;
        if (Running()) return;
        task.Run(null);
        for (int n = 0; n < 30; n++)
        {
            Thread.Sleep(300);
            if (Running()) return;
        }
        throw new Problem("后台未确认启动，请检查任务历史及配置目录权限。");
    }

    public static bool Running()
    {
        string path = Path.Combine(Store.Shared, "worker.lock");
        if (!File.Exists(path)) return false;
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return false;
        }
        catch (IOException e) when ((e.HResult & 0xffff) == 32) { return true; }
    }

    public static void Change(bool enable)
    {
        var info = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
        info.ArgumentList.Add(enable ? "--install" : "--disable");
        info.ArgumentList.Add(WindowsIdentity.GetCurrent().User!.Value);
        using var process = Process.Start(info)!;
        process.WaitForExit();
        if (process.ExitCode != 0) throw new Problem("自启动操作未完成，请查看提升权限窗口提示。");
    }
}
