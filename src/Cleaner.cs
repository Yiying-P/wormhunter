using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Text;
using Microsoft.Win32;

namespace WormHunter
{
    public sealed class Cleaner
    {
        private readonly ScanOptions _opts;
        private readonly RuntimePaths _paths;
        private readonly SignatureDatabase _db;
        private readonly ScanReport _report;
        private readonly Dictionary<string, string> _autorunInfos;
        private readonly string[] _startupDirs;
        private readonly QuarantineManager _quarantine;
        private int _cleaned;
        private int _failed;

        public Cleaner(ScanOptions opts, RuntimePaths paths, SignatureDatabase db, ScanReport report,
            Dictionary<string, string> autorunInfos, string[] startupDirs)
        {
            _opts = opts; _paths = paths; _db = db; _report = report;
            _autorunInfos = autorunInfos; _startupDirs = startupDirs;
            _quarantine = new QuarantineManager(paths);
        }

        public void Apply()
        {
            bool admin = Util.IsAdmin();
            Log.Plain("");
            Log.Plain("================ 清理阶段 ================");
            if (!admin) Log.Warn("当前不是管理员权限：用户目录可正常隔离，系统服务/计划任务/WMI/其他用户目录会失败或跳过。");

            // 1) Kill high-confidence malicious processes first so files can be moved.
            foreach (PersistenceItem item in _report.PersistenceItems)
            {
                if (item.Kind != "Process" || item.Detection == null) continue;
                if (!item.Detection.AutoClean) { SetAction(item.Detection, "未终止(分数不足)"); continue; }
                string err;
                if (KillProcess(item.Pid, out err))
                {
                    SetAction(item.Detection, "已终止进程 PID " + item.Pid);
                    _cleaned++;
                    Log.Ok("已终止进程 PID " + item.Pid + " " + item.ProcessPath);
                }
                else
                {
                    SetAction(item.Detection, "终止失败: " + err);
                    if (err != "进程已退出") { _failed++; Log.Warn("终止进程失败 PID " + item.Pid + ": " + err); }
                }
            }

            // 2) Quarantine files.
            HashSet<string> quarantinedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<Detection> snapshot = new List<Detection>(_report.Detections);
            foreach (Detection d in snapshot)
            {
                if (d.Category != "File") continue;
                if (!d.AutoClean) { SetAction(d, "未自动处理(需人工确认)"); continue; }
                if (!File.Exists(d.Target)) { SetAction(d, "文件已不存在"); continue; }
                string qid, err;
                if (_quarantine.QuarantineFile(d.Target, d, out qid, out err))
                {
                    SetAction(d, "已隔离 " + qid);
                    quarantinedTargets.Add(d.Target);
                    _cleaned++;
                    Log.Ok("已隔离: " + d.Target + " -> " + qid + " [" + d.Rule + "]");
                }
                else
                {
                    SetAction(d, "隔离失败: " + err);
                    _failed++;
                    Log.Warn("隔离失败 " + d.Target + ": " + err);
                }
            }

            // 3) Quarantine autorun.inf when its target was just quarantined.
            foreach (KeyValuePair<string, string> kv in _autorunInfos)
            {
                string inf = kv.Key, target = kv.Value;
                if (!File.Exists(inf)) continue;
                if (!quarantinedTargets.Contains(target) && File.Exists(target)) continue;
                bool already = false;
                foreach (Detection d in _report.Detections)
                {
                    if (d.Category == "File" && string.Equals(d.Target, inf, StringComparison.OrdinalIgnoreCase) && d.CleanAction != null && d.CleanAction.StartsWith("已隔离")) { already = true; break; }
                }
                if (already) continue;
                Detection meta = new Detection();
                meta.Category = "Autorun";
                meta.Target = inf;
                meta.Rule = "Autorun.Inf.Orphaned";
                meta.Score = 6;
                meta.Severity = "High";
                meta.Detail = "autorun.inf 指向的载荷已被隔离/不存在: " + target;
                meta.AutoClean = true;
                string qid, err;
                if (_quarantine.QuarantineFile(inf, meta, out qid, out err))
                {
                    meta.CleanAction = "已隔离 " + qid;
                    _cleaned++;
                    Log.Ok("已隔离 autorun.inf: " + inf + " -> " + qid);
                }
                else
                {
                    meta.CleanAction = "隔离失败: " + err;
                    _failed++;
                    Log.Warn("隔离 autorun.inf 失败 " + inf + ": " + err);
                }
                _report.Add(meta);
                _report.NotifyAction(meta);
            }

            // 4) Clean persistence items (registry, tasks, services, WMI).
            foreach (PersistenceItem item in _report.PersistenceItems)
            {
                if (item.Kind == "Process" || item.Detection == null) continue;
                if (!item.Detection.AutoClean) { SetAction(item.Detection, "未自动清理(分数不足)"); continue; }
                string err;
                bool ok = CleanPersistenceItem(item, admin, out err);
                if (ok)
                {
                    SetAction(item.Detection, "已清理");
                    _cleaned++;
                    Log.Ok("已清理 " + item.Kind + ": " + item.Detection.Target);
                }
                else
                {
                    SetAction(item.Detection, "清理失败: " + err);
                    _failed++;
                    Log.Warn("清理失败 " + item.Kind + " " + item.Detection.Target + ": " + err);
                }
            }

            // 5) Unhide files on removable drives (common worm damage).
            int repaired = RepairRemovableHiddenFiles();
            if (repaired > 0) Log.Ok("已恢复可移动磁盘隐藏文件属性 " + repaired + " 项。");
            Log.Plain("清理完成: 成功 " + _cleaned + " 项，失败 " + _failed + " 项。隔离区: " + _paths.QuarantineDir);
            Log.Plain("==========================================");
        }

        private void SetAction(Detection d, string action)
        {
            d.CleanAction = action;
            _report.NotifyAction(d);
        }

        private static bool KillProcess(int pid, out string error)
        {
            error = "";
            try
            {
                Process p = Process.GetProcessById(pid);
                if (p.Id == Process.GetCurrentProcess().Id) { error = "拒绝终止自身"; return false; }
                p.Kill();
                p.WaitForExit(3000);
                return true;
            }
            catch (ArgumentException) { error = "进程已退出"; return true; }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static bool CleanPersistenceItem(PersistenceItem item, bool admin, out string error)
        {
            error = "";
            try
            {
                switch (item.FixMode)
                {
                    case "DeleteValue":
                        return DeleteRegistryValue(item.Hive, item.View, item.SubKey, item.ValueName, out error);
                    case "ResetShell":
                        return SetRegistryValue(item.Hive, item.View, item.SubKey, "Shell", "explorer.exe", out error);
                    case "ResetUserinit":
                        {
                            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                            return SetRegistryValue(item.Hive, item.View, item.SubKey, "Userinit", Path.Combine(windir, @"system32\userinit.exe") + ",", out error);
                        }
                    case "ClearAppInit":
                        {
                            bool ok1 = SetRegistryValue(item.Hive, item.View, item.SubKey, "AppInit_DLLs", "", out error);
                            bool ok2 = SetRegistryValue(item.Hive, item.View, item.SubKey, "LoadAppInit_DLLs", 0, out error);
                            return ok1 && ok2;
                        }
                    case "DeleteTask":
                        {
                            ProcessResult pr = Util.RunProcess("schtasks.exe", "/Delete /TN \"" + item.TaskName + "\" /F", 30000);
                            if (pr.ExitCode == 0) return true;
                            error = ("exit " + pr.ExitCode + " " + (pr.Error + " " + pr.Output).Trim());
                            return false;
                        }
                    case "DeleteService":
                        {
                            Util.RunProcess("sc.exe", "stop \"" + item.ServiceName + "\"", 20000);
                            ProcessResult pr = Util.RunProcess("sc.exe", "delete \"" + item.ServiceName + "\"", 20000);
                            if (pr.ExitCode == 0) return true;
                            error = ("exit " + pr.ExitCode + " " + (pr.Error + " " + pr.Output).Trim());
                            return false;
                        }
                    case "DeleteWmiConsumer":
                        return DeleteWmiConsumer(item.WmiClass, item.WmiName, out error);
                    default:
                        error = "未知清理类型";
                        return false;
                }
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static bool ReadRegistryValue(string hive, string view, string subKey, string valueName, out object value, out string error)
        {
            value = null; error = "";
            try
            {
                RegistryHive h = string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase) ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
                RegistryView v = string.Equals(view, "32", StringComparison.Ordinal) ? RegistryView.Registry32 : RegistryView.Registry64;
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(h, v))
                using (RegistryKey key = baseKey.OpenSubKey(subKey, false))
                {
                    if (key == null) return false;
                    if (Array.IndexOf(key.GetValueNames(), valueName) < 0) return false;
                    value = key.GetValue(valueName);
                    return true;
                }
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static bool DeleteRegistryValue(string hive, string view, string subKey, string valueName, out string error)
        {
            error = "";
            try
            {
                object existing;
                string readErr;
                if (!ReadRegistryValue(hive, view, subKey, valueName, out existing, out readErr)) return true;
                string full = hive + "\\" + subKey;
                ProcessResult pr = Util.RunProcess("reg.exe", "delete \"" + full + "\" /v \"" + valueName + "\" /f /reg:" + view, 20000);
                object after;
                string readErr2;
                if (!ReadRegistryValue(hive, view, subKey, valueName, out after, out readErr2)) return true;
                error = "exit " + pr.ExitCode + " " + (pr.Error + " " + pr.Output).Trim();
                return false;
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static bool SetRegistryValue(string hive, string view, string subKey, string valueName, object value, out string error)
        {
            error = "";
            try
            {
                string full = hive + "\\" + subKey;
                bool isDword = value is int;
                string type = isDword ? "REG_DWORD" : "REG_SZ";
                string data = Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture);
                ProcessResult pr = Util.RunProcess("reg.exe", "add \"" + full + "\" /v \"" + valueName + "\" /t " + type + " /d \"" + data.Replace("\"", "\\\"") + "\" /f /reg:" + view, 20000);
                object after;
                string readErr;
                ReadRegistryValue(hive, view, subKey, valueName, out after, out readErr);
                if (pr.ExitCode == 0) return true;
                error = "exit " + pr.ExitCode + " " + (pr.Error + " " + pr.Output).Trim();
                return false;
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static string EscapeWql(string s)
        {
            if (s == null) return "";
            return s.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\"", "\\\"");
        }

        private static bool DeleteWmiConsumer(string className, string name, out string error)
        {
            error = "";
            try
            {
                string esc = EscapeWql(name);
                string query = "SELECT * FROM __FilterToConsumerBinding WHERE Consumer LIKE '%Name=\\\"" + esc + "\\\"%'";
                ManagementObjectSearcher bs = new ManagementObjectSearcher(@"root\subscription", query);
                List<ManagementObject> bindings = new List<ManagementObject>();
                foreach (ManagementObject mo in bs.Get()) bindings.Add(mo);
                foreach (ManagementObject b in bindings)
                {
                    try { b.Delete(); } catch { }
                    b.Dispose();
                }
                ManagementObjectSearcher cs = new ManagementObjectSearcher(@"root\subscription",
                    "SELECT * FROM " + className + " WHERE Name = '" + EscapeWql(name) + "'");
                int deleted = 0;
                foreach (ManagementObject c in cs.Get())
                {
                    try { c.Delete(); deleted++; } catch (Exception ex) { error = ex.Message; }
                    c.Dispose();
                }
                if (deleted > 0) return true;
                if (error.Length == 0) error = "未找到消费者或删除被拒绝";
                return false;
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private static int RepairRemovableHiddenFiles()
        {
            int count = 0;
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || d.DriveType != DriveType.Removable) continue;
                    string root = d.RootDirectory.FullName;
                    Stack<string> stack = new Stack<string>();
                    stack.Push(root);
                    while (stack.Count > 0)
                    {
                        string dir = stack.Pop();
                        string[] entries;
                        try { entries = Directory.GetFileSystemEntries(dir); } catch { continue; }
                        foreach (string p in entries)
                        {
                            try
                            {
                                FileAttributes a = File.GetAttributes(p);
                                if ((a & FileAttributes.ReparsePoint) != 0) continue;
                                if ((a & (FileAttributes.Hidden | FileAttributes.System)) != 0)
                                {
                                    FileAttributes na = a & ~(FileAttributes.Hidden | FileAttributes.System);
                                    if (na == 0) na = FileAttributes.Normal;
                                    File.SetAttributes(p, na);
                                    count++;
                                }
                                if ((a & FileAttributes.Directory) != 0) stack.Push(p);
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            return count;
        }
    }
}
