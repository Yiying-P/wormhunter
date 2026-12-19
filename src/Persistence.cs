using System;
using System.Collections.Generic;
using System.IO;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace WormHunter
{
    public sealed class PersistenceItem
    {
        public string Kind;          // Registry / Winlogon / AppInit / IFEO / Task / Service / Process / Wmi
        public Detection Detection;
        public string Hive;          // HKLM / HKCU
        public string View;          // 64 / 32
        public string SubKey;
        public string ValueName;
        public string FixMode;       // DeleteValue / ResetShell / ResetUserinit / ClearAppInit / DeleteTask / DeleteService / KillProcess / DeleteWmiConsumer
        public string TaskName;
        public string ServiceName;
        public int Pid;
        public string ProcessPath;
        public string WmiClass;
        public string WmiName;
    }

    public sealed class PersistenceScanner
    {
        private readonly SignatureDatabase _db;
        private readonly HeuristicEngine _heuristics;
        private readonly ScanReport _report;
        private readonly List<PersistenceItem> _items = new List<PersistenceItem>();
        private readonly HashSet<string> _seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public PersistenceScanner(SignatureDatabase db, HeuristicEngine heuristics, ScanReport report)
        {
            _db = db;
            _heuristics = heuristics;
            _report = report;
        }

        public List<PersistenceItem> Scan()
        {
            SafeRun("Run/RunOnce", ScanRunKeys);
            SafeRun("Winlogon/AppInit", ScanWinlogon);
            SafeRun("IFEO", ScanIfeo);
            SafeRun("Scheduled Tasks", ScanTasks);
            SafeRun("Services", ScanServices);
            SafeRun("Processes", ScanProcesses);
            SafeRun("WMI subscriptions", ScanWmi);
            return _items;
        }

        private static void SafeRun(string name, Action action)
        {
            try { action(); }
            catch (Exception ex) { Log.Warn(name + " 扫描失败: " + ex.Message); }
        }

        private void Register(PersistenceItem item, List<HeuristicHit> hits, string detailPrefix, string category, string target)
        {
            int total = 0;
            List<string> rules = new List<string>();
            StringBuilder detail = new StringBuilder();
            foreach (HeuristicHit h in hits)
            {
                if (h.Score <= 0) continue;
                total += h.Score;
                rules.Add(h.Rule);
                if (detail.Length > 0) detail.Append("；");
                detail.Append(h.Rule).Append(": ").Append(h.Detail);
            }
            if (total < 3) return;
            string dedupeKey = category + "|" + target + "|" + string.Join("+", rules.ToArray()) + "|" + detailPrefix;
            if (!_seen.Add(dedupeKey)) return;
            Detection d = new Detection();
            d.Category = category;
            d.Target = target;
            d.Rule = string.Join("+", rules.ToArray());
            d.Score = total;
            d.Detail = (string.IsNullOrEmpty(detailPrefix) ? "" : detailPrefix + " | ") + detail.ToString();
            if (total >= 100)
            {
                // Hash-confirmed target: authoritative.
                d.Severity = "High";
                d.AutoClean = true;
            }
            else if (_heuristics.Aggressive)
            {
                d.Severity = Util.SeverityFromScore(total);
                d.AutoClean = total >= 5;
            }
            else
            {
                // Precision mode: persistence heuristics are review hints only.
                d.Severity = "Medium";
                d.AutoClean = false;
            }
            item.Detection = d;
            _items.Add(item);
            _report.Add(d);
        }

        private static RegistryKey OpenBase(string hive, string view)
        {
            RegistryHive h = string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase) ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
            RegistryView v = string.Equals(view, "32", StringComparison.Ordinal) ? RegistryView.Registry32 : RegistryView.Registry64;
            return RegistryKey.OpenBaseKey(h, v);
        }

        private static string[] Views()
        {
            return Environment.Is64BitOperatingSystem ? new string[] { "64", "32" } : new string[] { "32" };
        }

        private void ScanRunKeys()
        {
            string[] subkeys = new string[]
            {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
            };
            string[] hives = new string[] { "HKLM", "HKCU" };
            foreach (string hive in hives)
            {
                foreach (string view in Views())
                {
                    foreach (string subkey in subkeys)
                    {
                        try
                        {
                            using (RegistryKey baseKey = OpenBase(hive, view))
                            using (RegistryKey key = baseKey.OpenSubKey(subkey, false))
                            {
                                if (key == null) continue;
                                foreach (string valueName in key.GetValueNames())
                                {
                                    if (string.IsNullOrEmpty(valueName)) continue;
                                    object raw = key.GetValue(valueName);
                                    string cmd = raw as string;
                                    if (string.IsNullOrEmpty(cmd)) continue;
                                    string exe;
                                    List<HeuristicHit> hits = _heuristics.AnalyzeCommand(cmd, "Registry", out exe);
                                    PersistenceItem item = new PersistenceItem();
                                    item.Kind = "Registry";
                                    item.Hive = hive; item.View = view; item.SubKey = subkey; item.ValueName = valueName;
                                    item.FixMode = "DeleteValue";
                                    string target = hive + "\\" + subkey + "\\" + valueName;
                                    Register(item, hits, "启动项命令: " + Truncate(cmd, 240), "Registry", target);
                                }
                            }
                        }
                        catch (Exception ex) { Log.Warn("读取注册表启动项失败 " + hive + "\\" + subkey + " (" + view + "): " + ex.Message); }
                    }
                }
            }
        }

        private void ScanWinlogon()
        {
            foreach (string view in Views())
            {
                try
                {
                    using (RegistryKey baseKey = OpenBase("HKLM", view))
                    using (RegistryKey key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false))
                    {
                        if (key != null)
                        {
                            string shell = key.GetValue("Shell") as string;
                            if (!string.IsNullOrEmpty(shell) && !string.Equals(shell.Trim(), "explorer.exe", StringComparison.OrdinalIgnoreCase))
                            {
                                PersistenceItem item = new PersistenceItem();
                                item.Kind = "Winlogon"; item.Hive = "HKLM"; item.View = view;
                                item.SubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; item.ValueName = "Shell";
                                item.FixMode = "ResetShell";
                                List<HeuristicHit> hits = new List<HeuristicHit>();
                                hits.Add(new HeuristicHit("Winlogon.ShellModified", 5, "Shell 被改为: " + Truncate(shell, 200)));
                                string exe;
                                hits.AddRange(_heuristics.AnalyzeCommand(shell, "Registry", out exe));
                                Register(item, hits, "Winlogon Shell 劫持", "Winlogon", "HKLM\\Winlogon\\Shell");
                            }
                            string userinit = key.GetValue("Userinit") as string;
                            if (!string.IsNullOrEmpty(userinit))
                            {
                                string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                                string expected = Path.Combine(windir, @"system32\userinit.exe");
                                bool bad = false;
                                string[] parts = userinit.Split(',');
                                for (int i = 0; i < parts.Length; i++)
                                {
                                    string p = parts[i].Trim().Trim('"');
                                    if (p.Length == 0) continue;
                                    if (i == 0 && string.Equals(p, expected, StringComparison.OrdinalIgnoreCase)) continue;
                                    bad = true; break;
                                }
                                if (bad)
                                {
                                    PersistenceItem item = new PersistenceItem();
                                    item.Kind = "Winlogon"; item.Hive = "HKLM"; item.View = view;
                                    item.SubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; item.ValueName = "Userinit";
                                    item.FixMode = "ResetUserinit";
                                    List<HeuristicHit> hits = new List<HeuristicHit>();
                                    hits.Add(new HeuristicHit("Winlogon.UserinitModified", 5, "Userinit 被改为: " + Truncate(userinit, 200)));
                                    foreach (string p in parts)
                                    {
                                        string exe;
                                        if (p.Trim().Length > 0) hits.AddRange(_heuristics.AnalyzeCommand(p.Trim(), "Registry", out exe));
                                    }
                                    Register(item, hits, "Winlogon Userinit 劫持", "Winlogon", "HKLM\\Winlogon\\Userinit");
                                }
                            }
                        }
                    }
                }
                catch (Exception ex) { Log.Warn("读取 Winlogon 失败: " + ex.Message); }
                try
                {
                    using (RegistryKey baseKey = OpenBase("HKLM", view))
                    using (RegistryKey key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", false))
                    {
                        if (key != null)
                        {
                            string dlls = key.GetValue("AppInit_DLLs") as string;
                            if (!string.IsNullOrEmpty(dlls) && dlls.Trim().Length > 0)
                            {
                                bool suspicious = false;
                                List<HeuristicHit> hits = new List<HeuristicHit>();
                                foreach (string dll in dlls.Split(new char[] { ' ', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
                                {
                                    string exe;
                                    List<HeuristicHit> one = _heuristics.AnalyzeCommand(dll, "Registry", out exe);
                                    if (one.Count > 0) { suspicious = true; hits.AddRange(one); }
                                }
                                if (suspicious || dlls.IndexOf("temp", StringComparison.OrdinalIgnoreCase) >= 0 || dlls.IndexOf("appdata", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    hits.Add(new HeuristicHit("AppInit.SuspiciousDll", 4, "AppInit_DLLs: " + Truncate(dlls, 200)));
                                    PersistenceItem item = new PersistenceItem();
                                    item.Kind = "AppInit"; item.Hive = "HKLM"; item.View = view;
                                    item.SubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"; item.ValueName = "AppInit_DLLs";
                                    item.FixMode = "ClearAppInit";
                                    Register(item, hits, "AppInit_DLLs 劫持", "AppInit", "HKLM\\Windows\\AppInit_DLLs");
                                }
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private void ScanIfeo()
        {
            string baseSub = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            foreach (string view in Views())
            {
                using (RegistryKey baseKey = OpenBase("HKLM", view))
                using (RegistryKey key = baseKey.OpenSubKey(baseSub, false))
                {
                    if (key == null) continue;
                    foreach (string child in key.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey ck = key.OpenSubKey(child, false))
                            {
                                if (ck == null) continue;
                                string dbg = ck.GetValue("Debugger") as string;
                                if (string.IsNullOrEmpty(dbg)) continue;
                                string exe;
                                List<HeuristicHit> hits = _heuristics.AnalyzeCommand(dbg, "Registry", out exe);
                                if (hits.Count == 0) continue;
                                PersistenceItem item = new PersistenceItem();
                                item.Kind = "IFEO"; item.Hive = "HKLM"; item.View = view;
                                item.SubKey = baseSub + "\\" + child; item.ValueName = "Debugger";
                                item.FixMode = "DeleteValue";
                                Register(item, hits, "IFEO Debugger 劫持 " + child + " -> " + Truncate(dbg, 200), "IFEO", "HKLM\\" + baseSub + "\\" + child + "\\Debugger");
                            }
                        }
                        catch { }
                    }
                }
            }
        }

        private void ScanTasks()
        {
            string tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks");
            if (!Directory.Exists(tasksDir)) return;
            foreach (string file in Directory.EnumerateFiles(tasksDir, "*.xml", SearchOption.AllDirectories))
            {
                try
                {
                    XmlDocument doc = new XmlDocument();
                    doc.XmlResolver = null;
                    doc.Load(file);
                    XmlNodeList cmds = doc.SelectNodes("//*[local-name()='Command']");
                    if (cmds == null || cmds.Count == 0) continue;
                    string relative = file.Substring(tasksDir.Length).TrimStart('\\');
                    if (relative.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)) relative = relative.Substring(0, relative.Length - 4);
                    string taskName = "\\" + relative;
                    List<string> commands = new List<string>();
                    foreach (XmlNode node in cmds)
                    {
                        string cmd = (node.InnerText ?? "").Trim();
                        if (cmd.Length == 0) continue;
                        // Find sibling Arguments under the same Exec parent.
                        string args = "";
                        if (node.ParentNode != null)
                        {
                            foreach (XmlNode sib in node.ParentNode.ChildNodes)
                            {
                                if (string.Equals(sib.LocalName, "Arguments", StringComparison.OrdinalIgnoreCase))
                                {
                                    args = (sib.InnerText ?? "").Trim();
                                    break;
                                }
                            }
                        }
                        commands.Add(args.Length > 0 ? cmd + " " + args : cmd);
                    }
                    if (commands.Count == 0) continue;
                    List<HeuristicHit> allHits = new List<HeuristicHit>();
                    StringBuilder joined = new StringBuilder();
                    foreach (string cmd in commands)
                    {
                        string exe;
                        List<HeuristicHit> hits = _heuristics.AnalyzeCommand(cmd, "Task", out exe);
                        allHits.AddRange(hits);
                        if (joined.Length > 0) joined.Append(" ; ");
                        joined.Append(Truncate(cmd, 240));
                    }
                    if (allHits.Count == 0) continue;
                    PersistenceItem item = new PersistenceItem();
                    item.Kind = "Task"; item.TaskName = taskName; item.FixMode = "DeleteTask";
                    Register(item, allHits, "计划任务: " + joined.ToString(), "Task", "Task " + taskName);
                }
                catch (UnauthorizedAccessException) { }
                catch (XmlException) { }
                catch (Exception) { }
            }
        }

        private void ScanServices()
        {
            using (RegistryKey baseKey = OpenBase("HKLM", "64"))
            using (RegistryKey services = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false))
            {
                if (services == null) return;
                foreach (string name in services.GetSubKeyNames())
                {
                    try
                    {
                        using (RegistryKey sk = services.OpenSubKey(name, false))
                        {
                            if (sk == null) continue;
                            string image = sk.GetValue("ImagePath") as string;
                            if (string.IsNullOrEmpty(image)) continue;
                            string exe;
                            List<HeuristicHit> hits = _heuristics.AnalyzeCommand(image, "Service", out exe);
                            if (hits.Count == 0) continue;
                            PersistenceItem item = new PersistenceItem();
                            item.Kind = "Service"; item.ServiceName = name; item.FixMode = "DeleteService";
                            Register(item, hits, "服务 " + name + " 映像: " + Truncate(image, 240), "Service", "Service " + name);
                        }
                    }
                    catch { }
                }
            }
        }

        private void ScanProcesses()
        {
            try
            {
                ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process");
                foreach (ManagementObject mo in searcher.Get())
                {
                    try
                    {
                        int pid = Convert.ToInt32(mo["ProcessId"]);
                        if (pid == System.Diagnostics.Process.GetCurrentProcess().Id) continue;
                        string exe = mo["ExecutablePath"] as string;
                        string cmd = mo["CommandLine"] as string;
                        string name = mo["Name"] as string;
                        if (string.IsNullOrEmpty(cmd)) cmd = exe;
                        if (string.IsNullOrEmpty(cmd)) continue;
                        List<HeuristicHit> hits = _heuristics.AnalyzeCommand(cmd, "Process", out exe);
                        if (hits.Count == 0) continue;
                        PersistenceItem item = new PersistenceItem();
                        item.Kind = "Process"; item.Pid = pid; item.ProcessPath = exe ?? ""; item.FixMode = "KillProcess";
                        string target = "PID " + pid + " " + (string.IsNullOrEmpty(exe) ? name : exe);
                        Register(item, hits, "进程命令行: " + Truncate(cmd, 240), "Process", target);
                    }
                    catch { }
                    finally { try { mo.Dispose(); } catch { } }
                }
            }
            catch (Exception ex) { Log.Warn("进程命令行扫描失败: " + ex.Message); }
        }

        private void ScanWmi()
        {
            try
            {
                CheckWmiConsumer("CommandLineEventConsumer", "CommandLineTemplate");
                CheckWmiConsumer("ActiveScriptEventConsumer", "ScriptText");
            }
            catch (Exception ex) { Log.Warn("WMI 订阅扫描失败: " + ex.Message); }
        }

        private void CheckWmiConsumer(string className, string payloadProperty)
        {
            try
            {
                ManagementObjectSearcher searcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM " + className);
                foreach (ManagementObject mo in searcher.Get())
                {
                    try
                    {
                        string name = mo["Name"] as string;
                        string payload = mo[payloadProperty] as string;
                        if (string.IsNullOrEmpty(payload)) continue;
                        List<HeuristicHit> hits = new List<HeuristicHit>();
                        if (className == "ActiveScriptEventConsumer")
                            hits.Add(new HeuristicHit("Wmi.ActiveScriptConsumer", 4, "发现 WMI 脚本事件消费者"));
                        string exe;
                        List<HeuristicHit> inner = _heuristics.AnalyzeCommand(payload, "Wmi", out exe);
                        if (inner.Count > 0)
                        {
                            hits.Add(new HeuristicHit("Wmi.PayloadCommand", 1, "WMI 消费者载荷包含可疑命令"));
                            hits.AddRange(inner);
                        }
                        if (className == "CommandLineEventConsumer" && inner.Count == 0) continue;
                        if (hits.Count == 0) continue;
                        PersistenceItem item = new PersistenceItem();
                        item.Kind = "Wmi"; item.WmiClass = className; item.WmiName = name; item.FixMode = "DeleteWmiConsumer";
                        Register(item, hits, "WMI 消费者 " + className + " Name=" + name + " 载荷: " + Truncate(payload, 240), "Wmi", "WMI " + className + " " + name);
                    }
                    catch { }
                    finally { try { mo.Dispose(); } catch { } }
                }
            }
            catch (Exception ex) { Log.Warn("WMI " + className + " 扫描失败: " + ex.Message); }
        }

        private static string Truncate(string s, int max)
        {
            if (s == null) return "";
            s = s.Replace("\r", " ").Replace("\n", " ");
            if (s.Length <= max) return s;
            return s.Substring(0, max - 3) + "...";
        }
    }
}
