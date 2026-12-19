using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace WormHunter
{
    public sealed class FileContext
    {
        public bool IsStartup;
        public bool IsTemp;
        public bool IsAppData;
        public bool IsProgramData;
        public bool IsPublic;
        public bool IsRoot;
        public bool IsExplicitRoot;
        public bool IsRemovable;
        public bool IsAutorunTarget;
        public string AutorunSource;
        public bool IsHidden;
        public bool IsSystemAttr;
    }

    public sealed class HeuristicEngine
    {
        private readonly SignatureDatabase _db;
        private readonly bool _aggressive;

        public bool Aggressive { get { return _aggressive; } }

        private static readonly Regex DoubleExtension = new Regex(
            @"\.(?:doc|docx|xls|xlsx|ppt|pptx|pdf|jpg|jpeg|png|gif|bmp|txt|rtf|mp4|avi|mkv|mp3|wav|zip|rar|7z|iso|csv)\.(?:exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1|reg)$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex EncodedPowershell = new Regex(
            @"(?:powershell|pwsh)(?:\.exe)?[^\r\n]{0,160}(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,}|FromBase64String\s*\()",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex MshtaRemote = new Regex(
            @"mshta(?:\.exe)?\s+[^\r\n]{0,40}(?:https?://|javascript:|vbscript:)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex Regsvr32Remote = new Regex(
            @"regsvr32(?:\.exe)?[^\r\n]{0,160}(?:/i:https?://|scrobj\.dll)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex CertUtilRemote = new Regex(
            @"(?:certutil|bitsadmin)(?:\.exe)?[^\r\n]{0,160}(?:-urlcache|/transfer|https?://)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex RandomName = new Regex(
            @"^[A-Za-z0-9_\-]{8,}\.(?:exe|scr|com|pif|dll|vbs|js|wsf|hta|bat|cmd)$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
            "explorer.exe", "taskhostw.exe", "taskhost.exe", "spoolsv.exe", "wininit.exe", "lsaiso.exe",
            "dwm.exe", "fontdrvhost.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe", "conhost.exe"
        };

        public HeuristicEngine(SignatureDatabase db, bool aggressive)
        {
            _db = db;
            _aggressive = aggressive;
        }

        public static bool IsScript(string path) { return Util.ScriptExtensions.Contains(Path.GetExtension(path) ?? ""); }
        public static bool IsExecutable(string path)
        {
            string ext = Path.GetExtension(path) ?? "";
            return Util.ExecutableExtensions.Contains(ext) || Util.ScriptExtensions.Contains(ext);
        }

        private static bool Contains(string text, string needle)
        {
            return text.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool ContainsAny(string text, params string[] needles)
        {
            for (int i = 0; i < needles.Length; i++) if (Contains(text, needles[i])) return true;
            return false;
        }

        public static bool IsSystemBinaryPath(string path)
        {
            try
            {
                string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
                string full = Path.GetFullPath(path);
                string sys32 = Path.Combine(windir, "System32");
                string syswow = Path.Combine(windir, "SysWOW64");
                string winsxs = Path.Combine(windir, "WinSxS");
                if (Util.IsSubPath(full, sys32) || Util.IsSubPath(full, syswow) || Util.IsSubPath(full, winsxs)) return true;
                if (string.Equals(full, Path.Combine(windir, "explorer.exe"), StringComparison.OrdinalIgnoreCase)) return true;
                if (Util.IsSubPath(full, Path.Combine(windir, "SystemApps"))) return true;
                return false;
            }
            catch { return false; }
        }

        public static bool IsUserWritable(string path)
        {
            string p = path.ToLowerInvariant();
            return p.Contains("\\temp\\") || p.EndsWith("\\temp") || p.Contains("\\appdata\\") || p.Contains("\\programdata\\") || p.Contains("\\users\\public\\");
        }

        public List<HeuristicHit> AnalyzeFile(string path, FileContext ctx, byte[] head, int headLen, bool signed)
        {
            if (!_aggressive) return AnalyzeFilePrecise(path, ctx, head, headLen, signed);
            List<HeuristicHit> hits = new List<HeuristicHit>();
            string ext = (Path.GetExtension(path) ?? "").ToLowerInvariant();
            string name = Path.GetFileName(path);
            bool isExe = IsExecutable(path);
            bool isScript = IsScript(path);

            // ---- Name and location rules ----
            if (string.Equals(name, "autorun.inf", StringComparison.OrdinalIgnoreCase))
            {
                string autoTarget = ParseAutorunTarget(path);
                if (autoTarget != null && IsExecutable(autoTarget))
                    hits.Add(new HeuristicHit("Autorun.Inf", 4, "autorun.inf 指向可执行文件: " + autoTarget));
            }

            if (DoubleExtension.IsMatch(name))
                hits.Add(new HeuristicHit("DoubleExtension", 3, "使用文档/图片/压缩包扩展名伪装可执行文件: " + name));

            if (SystemNames.Contains(name) && !IsSystemBinaryPath(path))
                hits.Add(new HeuristicHit("SystemMasquerade", 4, "系统进程同名文件位于非系统目录: " + path));

            if (ctx.IsStartup && isExe && (!signed || isScript))
                hits.Add(new HeuristicHit("StartupFolder.UnsignedExecutable", 2, "启动目录中的未签名可执行文件/脚本"));

            if (ctx.IsHidden && isExe && (IsUserWritable(path) || ctx.IsStartup || ctx.IsRoot))
                hits.Add(new HeuristicHit("HiddenExecutable", 1, "可执行文件带隐藏属性"));

            if (ctx.IsRoot && isExe && (ctx.IsRemovable || ctx.IsExplicitRoot))
            {
                if (ctx.IsHidden || ctx.IsSystemAttr)
                    hits.Add(new HeuristicHit("DriveRoot.HiddenExecutable", 2, "磁盘根目录隐藏可执行文件"));
                else
                    hits.Add(new HeuristicHit("DriveRoot.Executable", 1, "磁盘根目录可执行文件"));
            }

            if (ctx.IsTemp && isExe && RandomName.IsMatch(name) && (!signed || isScript))
                hits.Add(new HeuristicHit("Temp.RandomNamedExecutable", 1, "临时目录中的随机命名可执行文件/脚本"));

            if (ctx.IsAutorunTarget && isExe)
            {
                int s = 3;
                if (!signed || isScript) s = 4;
                hits.Add(new HeuristicHit("Autorun.Target", s, "被 autorun.inf 指向: " + (ctx.AutorunSource ?? "")));
            }

            if (ctx.IsRemovable && (ext == ".lnk" || isExe) && (ctx.IsRoot || ctx.IsHidden) && !signed)
                hits.Add(new HeuristicHit("Removable.SuspiciousFile", 1, "可移动磁盘根目录/隐藏的未签名可执行文件或快捷方式"));

            if (head == null || headLen <= 0) return hits;

            // ---- Content rules ----
            bool isTextual = isScript || ext == ".inf" || ext == ".txt" || ext == ".xml";
            string text = null;
            if (isTextual)
            {
                text = Encoding.UTF8.GetString(head, 0, headLen);
            }
            else if (ext == ".lnk")
            {
                string ascii = Encoding.ASCII.GetString(head, 0, headLen);
                string uni = Encoding.Unicode.GetString(head, 0, headLen - (headLen & 1));
                text = ascii + "\n" + uni;
            }
            else if (Util.ExecutableExtensions.Contains(ext))
            {
                // PE/script host strings: ASCII + UTF-16LE
                string ascii = Encoding.ASCII.GetString(head, 0, headLen);
                StringBuilder sb = new StringBuilder(ascii.Length + headLen / 2 + 2);
                sb.Append(ascii);
                sb.Append('\n');
                int limit = headLen - (headLen & 1);
                for (int i = 0; i + 1 < limit; i += 2)
                {
                    char c = (char)(head[i] | (head[i + 1] << 8));
                    if (c >= 32 && c < 127) sb.Append(c);
                    else sb.Append('\n');
                }
                text = sb.ToString();
            }

            if (text == null) return hits;

            if (isScript)
            {
                bool fso = Contains(text, "Scripting.FileSystemObject") || (Contains(text, "ActiveXObject") && Contains(text, "FileSystemObject"));
                bool copy = ContainsAny(text, "CopyFile", "CopyFolder");
                bool drives = ContainsAny(text, "GetDrive", ".Drives", "DriveType", "GetLogicalDrives");
                if (fso && copy && drives)
                    hits.Add(new HeuristicHit("WormPropagation.FSO", 4, "脚本使用 FileSystemObject 枚举磁盘并复制自身/文件（典型蠕虫传播行为）"));
                else if (fso && copy && ContainsAny(text, "Startup", "autorun.inf", "Run\\", "RunOnce"))
                    hits.Add(new HeuristicHit("WormPersistence.FSO", 3, "脚本使用 FileSystemObject 复制到启动项/自动运行位置"));

                if (Contains(text, "WScript.Shell") && ContainsAny(text, ".Run", "ShellExecute") &&
                    (ContainsAny(text, "http://", "https://", "powershell", "mshta", "cmd.exe", "wscript.exe")))
                    hits.Add(new HeuristicHit("Script.DownloadAndRun", 2, "脚本通过 WScript.Shell 启动远程/命令行载荷"));

                if (ContainsAny(text, "Copy %0", "copy %~f0", "copy \"%~f0\"", "copy %0 %") ||
                    (Contains(text, "xcopy") && Contains(text, "%0")))
                    hits.Add(new HeuristicHit("Batch.SelfCopy", 2, "批处理尝试复制自身"));
            }

            if (ext == ".lnk" && (Contains(text, "powershell") || Contains(text, "cmd.exe") || Contains(text, "wscript") || Contains(text, "mshta")))
            {
                if (ContainsAny(text, "-enc", "FromBase64String", "http://", "https://", "javascript:"))
                {
                    int s = 3 + ((ctx.IsStartup || ctx.IsRoot) ? 1 : 0);
                    hits.Add(new HeuristicHit("LNK.SuspiciousTarget", s, "快捷方式指向编码命令/远程脚本宿主"));
                }
            }

            if (EncodedPowershell.IsMatch(text))
                hits.Add(new HeuristicHit("PowerShell.EncodedCommand", 3, "发现编码/隐藏的 PowerShell 命令"));

            if (MshtaRemote.IsMatch(text))
                hits.Add(new HeuristicHit("Mshta.RemotePayload", 3, "mshta 直接执行远程/脚本 URL"));

            if (Regsvr32Remote.IsMatch(text))
                hits.Add(new HeuristicHit("Regsvr32.RemoteScriptlet", 3, "regsvr32 远程 scriptlet 执行"));

            if (CertUtilRemote.IsMatch(text))
                hits.Add(new HeuristicHit("CertUtil.Download", 2, "certutil/bitsadmin 下载行为"));

            if (isScript || ext == ".exe" || ext == ".dll" || ext == ".scr")
            {
                if (Contains(text, "autorun.inf") &&
                    ContainsAny(text, "CopyFile", "CopyFileA", "CopyFileW", "MoveFile") &&
                    ContainsAny(text, "GetDriveType", "GetLogicalDrives", "SetFileAttributes", "GetFileAttributes"))
                    hits.Add(new HeuristicHit("WormUSBAPI", 3, "程序包含 autorun.inf + 复制文件 + 磁盘枚举/隐藏属性 API 组合"));

                if (Contains(text, "CreateRemoteThread") && Contains(text, "WriteProcessMemory") && Contains(text, "VirtualAllocEx"))
                    hits.Add(new HeuristicHit("InjectionAPI", 2, "包含远程线程注入 API 组合"));

                if (Contains(text, "\\\\.\\PhysicalDrive") || Contains(text, "\\\\.\\pipe\\"))
                    hits.Add(new HeuristicHit("RawDiskOrPipe", 1, "包含原始磁盘/命名管道访问字符串"));
            }

            return hits;
        }

        private static bool HasHiddenOrSystemAttribute(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
                FileAttributes a = File.GetAttributes(path);
                return (a & (FileAttributes.Hidden | FileAttributes.System)) != 0;
            }
            catch { return false; }
        }

        /// <summary>
        /// Precision mode (default). Rules here require strong context and never claim a file
        /// is malicious on generic strings/APIs. Trusted signatures and install directories are
        /// skipped; results are presented as "可疑，仅提示" and are never auto-quarantined.
        /// </summary>
        private List<HeuristicHit> AnalyzeFilePrecise(string path, FileContext ctx, byte[] head, int headLen, bool signedValid)
        {
            List<HeuristicHit> hits = new List<HeuristicHit>();
            if (signedValid || Util.IsTrustedInstallPath(path)) return hits;

            string ext = (Path.GetExtension(path) ?? "").ToLowerInvariant();
            string name = Path.GetFileName(path);
            bool isExe = IsExecutable(path);
            bool isVbScript = ext == ".vbs" || ext == ".vbe" || ext == ".js" || ext == ".jse" || ext == ".wsf" || ext == ".wsh";

            // Hidden autorun.inf on a drive root pointing to an unsigned hidden executable.
            if (string.Equals(name, "autorun.inf", StringComparison.OrdinalIgnoreCase) && (ctx.IsHidden || ctx.IsSystemAttr))
            {
                string autoTarget = ParseAutorunTarget(path);
                if (autoTarget != null && IsExecutable(autoTarget) && HasHiddenOrSystemAttribute(autoTarget) && !Util.IsSignatureValid(autoTarget))
                    hits.Add(new HeuristicHit("Autorun.InfHiddenTarget", 5, "隐藏的 autorun.inf 指向未签名的隐藏可执行文件: " + autoTarget));
            }

            // Hidden double-extension executable (e.g. invoice.pdf.exe with Hidden attribute).
            if (DoubleExtension.IsMatch(name) && ctx.IsHidden && isExe)
                hits.Add(new HeuristicHit("DoubleExtension.Hidden", 4, "隐藏的双扩展名可执行文件: " + name));

            // System process name in a user-writable location.
            if (SystemNames.Contains(name) && !IsSystemBinaryPath(path) && isExe &&
                (IsUserWritable(path) || ctx.IsStartup || ctx.IsRoot || ctx.IsRemovable))
                hits.Add(new HeuristicHit("SystemMasquerade.UserWritable", 4, "用户可写目录中的系统进程同名文件: " + path));

            // Target of a hidden autorun.inf, itself hidden/system.
            if (ctx.IsAutorunTarget && isExe && (ctx.IsHidden || ctx.IsSystemAttr) && HasHiddenOrSystemAttribute(ctx.AutorunSource))
                hits.Add(new HeuristicHit("Autorun.HiddenTarget", 5, "被隐藏的 autorun.inf 指向: " + (ctx.AutorunSource ?? "")));

            if (head == null || headLen <= 0) return hits;

            // Self-replicating VBS/JS/WSF worm script: FSO + copy + drive enumeration + self reference,
            // and it must live in a worm-relevant location (startup/temp/root/removable or hidden).
            if (isVbScript)
            {
                string text = Encoding.UTF8.GetString(head, 0, headLen);
                bool fso = Contains(text, "Scripting.FileSystemObject") || (Contains(text, "ActiveXObject") && Contains(text, "FileSystemObject"));
                bool copy = ContainsAny(text, "CopyFile", "CopyFolder");
                bool drives = ContainsAny(text, "GetDrive", ".Drives", "DriveType", "GetLogicalDrives");
                bool selfRef = ContainsAny(text, "WScript.ScriptFullName", "WScript.ScriptName", "ScriptFullName", "ScriptName", "%~f0", "copy %0");
                bool riskyLocation = ctx.IsStartup || ctx.IsTemp || ctx.IsRoot || ctx.IsRemovable || ctx.IsHidden;
                if (fso && copy && drives && selfRef && riskyLocation)
                    hits.Add(new HeuristicHit("WormScript.SelfReplicating", 5, "脚本通过 FileSystemObject 枚举磁盘并复制自身，且位于启动/临时/磁盘根/可移动盘或隐藏位置"));
            }

            // Shortcut in startup/root/removable pointing at an encoded command or remote script host.
            if (ext == ".lnk" && (ctx.IsStartup || ctx.IsRoot || ctx.IsRemovable))
            {
                string ascii = Encoding.ASCII.GetString(head, 0, headLen);
                string uni = Encoding.Unicode.GetString(head, 0, headLen - (headLen & 1));
                string text = ascii + "\n" + uni;
                if ((Contains(text, "powershell") || Contains(text, "mshta") || Contains(text, "wscript")) &&
                    (Contains(text, "FromBase64String") || Contains(text, "-enc") || Contains(text, "javascript:") || Contains(text, "http://") || Contains(text, "https://")))
                    hits.Add(new HeuristicHit("LNK.EncodedOrRemoteTarget", 4, "启动/根目录快捷方式指向编码命令或远程脚本宿主"));
            }

            return hits;
        }

        /// <summary>Precision command analysis: hash hits are authoritative; everything else is a review hint.</summary>
        private List<HeuristicHit> AnalyzeCommandPrecise(string command, string category, out string executablePath)
        {
            List<HeuristicHit> hits = new List<HeuristicHit>();
            executablePath = "";
            if (string.IsNullOrEmpty(command)) return hits;
            string cmd = command.Trim();

            string exe = Util.ExtractExecutable(cmd);
            executablePath = exe;
            if (!string.IsNullOrEmpty(exe))
            {
                bool exists = File.Exists(exe);
                if (exists && _db != null && _db.HasAny)
                {
                    try
                    {
                        string md5, sha;
                        Hashing.HashFile(exe, _db.Md5Count > 0, _db.Sha256Count > 0, out md5, out sha);
                        SignatureMatch m = _db.Match(md5, sha);
                        if (m.Found)
                        {
                            hits.Add(new HeuristicHit("Command.HashMatch", 100, "目标文件命中病毒库: " + exe));
                            return hits;
                        }
                    }
                    catch { }
                }
                if (exists && Util.IsSignatureValid(exe)) return hits;
                if (!string.IsNullOrEmpty(exe) && Util.IsTrustedInstallPath(exe)) return hits;

                string low = exe.ToLowerInvariant();
                string baseName = "";
                try { baseName = Path.GetFileName(exe); } catch { }
                bool tempExe = low.Contains("\\temp\\") || low.Contains("\\users\\public\\");
                if (exists && tempExe)
                    hits.Add(new HeuristicHit("Command.TempUnsignedExecutable", 4, "未签名的临时目录/公共目录可执行文件: " + exe));
                else if (exists && RandomName.IsMatch(baseName) && IsUserWritable(exe))
                    hits.Add(new HeuristicHit("Command.UserWritableRandomExecutable", 3, "用户可写目录中的随机命名未签名文件: " + exe));
                if (SystemNames.Contains(baseName) && exe.IndexOf("\\", StringComparison.Ordinal) >= 0 && !IsSystemBinaryPath(exe))
                    hits.Add(new HeuristicHit("Command.SystemMasquerade", 4, "伪装系统进程名: " + exe));
            }

            string lowCmd = cmd.ToLowerInvariant();
            bool tempArg = lowCmd.Contains("\\temp\\") || lowCmd.Contains("\\users\\public\\");
            bool appArg = lowCmd.Contains("\\appdata\\") || lowCmd.Contains("\\programdata\\");
            if (tempArg || appArg)
            {
                if (EncodedPowershell.IsMatch(cmd))
                    hits.Add(new HeuristicHit("Command.EncodedPowerShellUserWritableArg", 3, "编码 PowerShell 引用临时/用户可写目录脚本（仅提示）"));
                else if (Regex.IsMatch(cmd, @"(?:wscript|cscript|mshta)(?:\.exe)?\b", RegexOptions.IgnoreCase) &&
                         Regex.IsMatch(cmd, @"\.(?:vbs|vbe|js|jse|wsf|hta)\b", RegexOptions.IgnoreCase))
                    hits.Add(new HeuristicHit("Command.ScriptHostUserWritableArg", 3, "脚本宿主引用临时/用户可写目录脚本（仅提示）"));
            }
            if (MshtaRemote.IsMatch(cmd))
                hits.Add(new HeuristicHit("Command.MshtaRemote", 3, "mshta 直接执行远程脚本（仅提示）"));
            return hits;
        }

        public List<HeuristicHit> AnalyzeCommand(string command, string category, out string executablePath)
        {
            if (!_aggressive) return AnalyzeCommandPrecise(command, category, out executablePath);
            List<HeuristicHit> hits = new List<HeuristicHit>();
            executablePath = "";
            if (string.IsNullOrEmpty(command)) return hits;
            string cmd = command.Trim();

            if (EncodedPowershell.IsMatch(cmd))
                hits.Add(new HeuristicHit("Command.PowerShellEncoded", 3, "命令行包含编码/隐藏 PowerShell"));
            if (MshtaRemote.IsMatch(cmd))
                hits.Add(new HeuristicHit("Command.MshtaRemote", 3, "mshta 远程执行"));
            if (Regsvr32Remote.IsMatch(cmd))
                hits.Add(new HeuristicHit("Command.Regsvr32Remote", 3, "regsvr32 远程 scriptlet"));
            if (CertUtilRemote.IsMatch(cmd))
                hits.Add(new HeuristicHit("Command.CertUtilDownload", 2, "certutil/bitsadmin 下载"));

            bool scriptHost = Regex.IsMatch(cmd, @"(?:wscript|cscript|mshta)(?:\.exe)?\b", RegexOptions.IgnoreCase);
            bool rundll = Regex.IsMatch(cmd, @"rundll32(?:\.exe)?\b", RegexOptions.IgnoreCase);
            if (scriptHost && ContainsAny(cmd, "\\temp\\", "\\appdata\\", "http://", "https://"))
                hits.Add(new HeuristicHit("Command.ScriptHostSuspicious", 2, "脚本宿主从临时/用户目录或 URL 启动"));
            if (rundll && ContainsAny(cmd, "\\temp\\", "\\appdata\\", "\\users\\public\\", "http://", "https://"))
                hits.Add(new HeuristicHit("Command.Rundll32Suspicious", 2, "rundll32 加载临时/用户目录或远程模块"));

            string exe = Util.ExtractExecutable(cmd);
            executablePath = exe;
            if (!string.IsNullOrEmpty(exe))
            {
                string low = exe.ToLowerInvariant();
                string baseName = "";
                try { baseName = Path.GetFileName(exe); } catch { }
                if (low.Contains("\\temp\\") || low.Contains("\\users\\public\\"))
                    hits.Add(new HeuristicHit("Command.TempPath", 2, "持久化/进程指向临时目录或公共目录: " + exe));
                else
                {
                    if (low.Contains("\\appdata\\") || low.Contains("\\programdata\\"))
                        hits.Add(new HeuristicHit("Command.UserWritablePath", 1, "指向用户可写目录: " + exe));
                    string lowCmd = cmd.ToLowerInvariant();
                    if (lowCmd.Contains("\\temp\\") || lowCmd.Contains("\\users\\public\\"))
                        hits.Add(new HeuristicHit("Command.ArgumentTempPath", 2, "命令行参数引用临时目录/公共目录"));
                    else if (lowCmd.Contains("\\appdata\\") || lowCmd.Contains("\\programdata\\"))
                        hits.Add(new HeuristicHit("Command.ArgumentUserWritablePath", 1, "命令行参数引用用户可写目录"));
                }

                if (SystemNames.Contains(baseName) && exe.IndexOf("\\", StringComparison.Ordinal) >= 0 && !IsSystemBinaryPath(exe))
                    hits.Add(new HeuristicHit("Command.SystemMasquerade", 4, "伪装系统进程名: " + exe));

                if (File.Exists(exe))
                {
                    bool signed = Util.IsSigned(exe);
                    if (RandomName.IsMatch(baseName) && !signed && IsUserWritable(exe))
                        hits.Add(new HeuristicHit("Command.RandomNamedExecutable", 1, "用户可写目录中的随机命名未签名可执行文件/脚本"));
                    if (signed)
                    {
                        // Signed binaries are much less suspicious; reduce location score by 1 (floor 0).
                        List<HeuristicHit> adjusted = new List<HeuristicHit>();
                        foreach (HeuristicHit h in hits)
                        {
                            int sc = h.Score;
                            if (h.Rule == "Command.TempPath" || h.Rule == "Command.UserWritablePath" || h.Rule == "Command.RandomNamedExecutable") sc = Math.Max(0, sc - 1);
                            if (sc > 0) { h.Score = sc; adjusted.Add(h); }
                        }
                        hits = adjusted;
                    }
                    if (_db != null && _db.HasAny)
                    {
                        try
                        {
                            string md5, sha;
                            Hashing.HashFile(exe, _db.Md5Count > 0, _db.Sha256Count > 0, out md5, out sha);
                            SignatureMatch m = _db.Match(md5, sha);
                            if (m.Found) hits.Add(new HeuristicHit("Command.HashMatch", 100, "目标文件命中病毒库: " + exe));
                        }
                        catch { }
                    }
                }
                if (category == "Service")
                    hits.Add(new HeuristicHit("Service.Context", 1, "服务映像路径"));
            }
            return hits;
        }

        public static string ParseAutorunTarget(string filePath)
        {
            try
            {
                if (!File.Exists(filePath)) return null;
                string[] lines = File.ReadAllLines(filePath);
                string dir = Path.GetDirectoryName(filePath);
                foreach (string raw in lines)
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("[")) continue;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string val = line.Substring(eq + 1).Trim().Trim('"');
                    bool candidate = key == "open" || key == "shellexecute" || key.EndsWith("\\command");
                    if (!candidate || val.Length == 0) continue;
                    // Strip arguments and environment variables; only accept paths relative to the inf directory or absolute.
                    string exe = val;
                    int comma = exe.IndexOf(',');
                    if (comma > 0) exe = exe.Substring(0, comma).Trim().Trim('"');
                    string first = exe.Split(' ')[0].Trim('"');
                    if (first.Length == 0) continue;
                    bool executable = false;
                    string low = first.ToLowerInvariant();
                    foreach (string ext in new string[] { ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".hta", ".lnk" })
                        if (low.EndsWith(ext)) { executable = true; break; }
                    if (!executable) continue;
                    string full;
                    if (Path.IsPathRooted(first)) full = first;
                    else full = Path.Combine(dir, first.Replace('/', '\\'));
                    try { full = Path.GetFullPath(full); } catch { continue; }
                    if (File.Exists(full)) return full;
                }
            }
            catch { }
            return null;
        }
    }
}
