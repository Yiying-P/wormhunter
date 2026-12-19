using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace WormHunter
{
    public static class VersionInfo
    {
        public const string Name = "WormHunter";
        public const string Version = "1.2.1";
    }

    public sealed class Detection
    {
        public string Category;      // File / Process / Registry / Task / Service / Wmi / Autorun
        public string Target;        // path, registry key, task name, service name, pid
        public string Rule;
        public int Score;
        public string Severity;      // High / Medium / Low
        public string Detail;
        public string Md5;
        public string Sha256;
        public long Size;
        public bool AutoClean;
        public string CleanAction;   // filled after fix
        public string Extra;         // e.g. registry value name / process id
    }

    public sealed class HeuristicHit
    {
        public string Rule;
        public int Score;
        public string Detail;

        public HeuristicHit(string rule, int score, string detail)
        {
            Rule = rule;
            Score = score;
            Detail = detail;
        }
    }

    public sealed class ScanOptions
    {
        public List<string> Paths = new List<string>();
        public bool Quick = true;
        public bool Fix = false;
        public bool Aggressive = false;
        public bool Persistence = true;
        public bool Heuristics = true;
        public bool FollowLinks = false;
        public bool UseCache = true;
        public bool Json = false;
        public string JsonPath;
        public int Threads = Math.Max(2, Math.Min(8, Environment.ProcessorCount));
        public long MaxFileSize = 256L * 1024 * 1024;
        public bool MaxSizeExplicit = false;
        public bool WriteLog = true;
        public volatile bool CancelRequested = false;
        public List<string> Excludes = new List<string>();
        public string DataDir;
    }

    public sealed class UpdateOptions
    {
        public bool DoClamAv = true;
        public bool DoVirusShare = true;
        public bool Force = false;
        public bool NoBuild = false;
        public int Jobs = 8;
        public int VsStart = 0;
        public int VsEnd = -1;      // -1 = all discovered
        public int VsLimit = -1;    // -1 = all
        public string DataDir;
    }

    public sealed class RuntimePaths
    {
        public string DataDir;
        public string DbDir;
        public string RawDir;
        public string ClamRawDir;
        public string VsRawDir;
        public string ChunkDir;
        public string Md5Bin;
        public string Sha256Bin;
        public string CustomFile;
        public string CacheFile;
        public string QuarantineDir;
        public string ManifestFile;
        public string MetaFile;
        public string LogDir;

        public static RuntimePaths Resolve(string dataDir)
        {
            RuntimePaths p = new RuntimePaths();
            if (string.IsNullOrEmpty(dataDir))
            {
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                p.DataDir = Path.Combine(local, "WormHunter");
            }
            else
            {
                p.DataDir = Path.GetFullPath(ExpandEnv(dataDir));
            }
            p.DbDir = Path.Combine(p.DataDir, "db");
            p.RawDir = Path.Combine(p.DbDir, "raw");
            p.ClamRawDir = Path.Combine(p.RawDir, "clamav");
            p.VsRawDir = Path.Combine(p.RawDir, "virusshare");
            p.ChunkDir = Path.Combine(p.DbDir, "chunks");
            p.Md5Bin = Path.Combine(p.DbDir, "md5.bin");
            p.Sha256Bin = Path.Combine(p.DbDir, "sha256.bin");
            p.CustomFile = Path.Combine(p.DbDir, "custom-hashes.txt");
            p.CacheFile = Path.Combine(p.DataDir, "scan-cache.tsv");
            p.QuarantineDir = Path.Combine(p.DataDir, "quarantine");
            p.ManifestFile = Path.Combine(p.QuarantineDir, "manifest.tsv");
            p.MetaFile = Path.Combine(p.DbDir, "meta.txt");
            p.LogDir = Path.Combine(p.DataDir, "logs");
            return p;
        }

        public void EnsureDirectories()
        {
            Directory.CreateDirectory(DataDir);
            Directory.CreateDirectory(DbDir);
            Directory.CreateDirectory(RawDir);
            Directory.CreateDirectory(ClamRawDir);
            Directory.CreateDirectory(VsRawDir);
            Directory.CreateDirectory(ChunkDir);
            Directory.CreateDirectory(QuarantineDir);
            Directory.CreateDirectory(LogDir);
        }

        public static string ExpandEnv(string value)
        {
            if (value == null) return null;
            return Environment.ExpandEnvironmentVariables(value);
        }
    }

    public static class Log
    {
        private static readonly object Sync = new object();
        public static bool Quiet = false;
        public static string FilePath;
        public static event Action<string> OnMessage;

        public static void Line(string text)
        {
            lock (Sync)
            {
                try { Console.WriteLine(text); } catch { }
                if (!string.IsNullOrEmpty(FilePath))
                {
                    try { File.AppendAllText(FilePath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + text + Environment.NewLine, Encoding.UTF8); }
                    catch { }
                }
            }
            Action<string> handler = OnMessage;
            if (handler != null)
            {
                try { handler(text); } catch { }
            }
        }

        public static void Info(string text) { if (!Quiet) Line("[*] " + text); }
        public static void Ok(string text) { if (!Quiet) Line("[+] " + text); }
        public static void Warn(string text) { Line("[!] " + text); }
        public static void Error(string text) { Line("[-] " + text); }
        public static void Plain(string text) { Line(text); }
    }

    public static class Util
    {
        private static readonly Regex Hex32 = new Regex("^[0-9a-fA-F]{32}$", RegexOptions.Compiled);
        private static readonly Regex Hex64 = new Regex("^[0-9a-fA-F]{64}$", RegexOptions.Compiled);
        public static readonly HashSet<string> ScriptExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".ps1", ".psm1", ".lnk", ".reg"
        };
        public static readonly HashSet<string> ExecutableExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".pif", ".com", ".cpl", ".ocx", ".sys", ".msi", ".msc"
        };
        public static readonly HashSet<string> ScannableContentExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".pif", ".com", ".cpl", ".ocx", ".sys", ".msi",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".ps1", ".psm1", ".lnk", ".reg", ".inf", ".txt", ".xml"
        };

        public static bool IsHex32(string s) { return s != null && Hex32.IsMatch(s); }
        public static bool IsHex64(string s) { return s != null && Hex64.IsMatch(s); }
        public static bool IsHash(string s) { return IsHex32(s) || IsHex64(s); }

        public static string Hex(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++) sb.Append(data[i].ToString("x2"));
            return sb.ToString();
        }

        public static byte[] FromHex(string hex)
        {
            if (hex == null || (hex.Length & 1) != 0) throw new FormatException("Invalid hex string");
            byte[] b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        public static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(id);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        public static string FormatBytes(long bytes)
        {
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            double v = bytes;
            int u = 0;
            while (v >= 1024 && u < units.Length - 1) { v /= 1024.0; u++; }
            return v.ToString(u == 0 ? "0" : "0.0") + " " + units[u];
        }

        public static string EscapeJson(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length + 8);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        public static string SeverityFromScore(int score)
        {
            if (score >= 5) return "High";
            if (score >= 3) return "Medium";
            return "Low";
        }

        public static bool IsSubPath(string path, string root)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(root)) return false;
            string p = Path.GetFullPath(path).TrimEnd('\\').ToLowerInvariant();
            string r = Path.GetFullPath(root).TrimEnd('\\').ToLowerInvariant();
            if (p == r) return true;
            return p.StartsWith(r + "\\", StringComparison.Ordinal);
        }

        public static string NormalizePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try { return Path.GetFullPath(path).TrimEnd('\\'); }
            catch { return path.Trim(); }
        }

        public static string ExtractExecutable(string command)
        {
            if (string.IsNullOrEmpty(command)) return "";
            string s = command.Trim();
            // Strip common prefixes such as \??\ or \SystemRoot\
            if (s.StartsWith("\\??\\")) s = s.Substring(4);
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = s.IndexOf('"', 1);
                if (end > 1) return Environment.ExpandEnvironmentVariables(s.Substring(1, end - 1));
            }
            // Prefer a token ending in a known executable extension.
            Match m = Regex.Match(s, @"^(.+?\.(?:exe|dll|scr|pif|com|cpl|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1|msi|sys))(?=\s|,|$)", RegexOptions.IgnoreCase);
            if (m.Success) return Environment.ExpandEnvironmentVariables(m.Groups[1].Value.Trim('"'));
            // Support short 8.3 style or svchost -k style: first token.
            int sp = s.IndexOf(' ');
            string first = sp > 0 ? s.Substring(0, sp) : s;
            return Environment.ExpandEnvironmentVariables(first.Trim('"'));
        }

        public static bool IsSigned(string path)
        {
            try
            {
                if (!File.Exists(path)) return false;
                System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path);
                return true;
            }
            catch { return false; }
        }

        public static bool IsSignatureValid(string path)
        {
            return Authenticode.IsValid(path);
        }

        public static bool IsTrustedInstallPath(string path)
        {
            try
            {
                string full = Path.GetFullPath(path);
                string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                string pfc = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles);
                if (!string.IsNullOrEmpty(windir) && Util.IsSubPath(full, windir)) return true;
                if (!string.IsNullOrEmpty(pf) && Util.IsSubPath(full, pf)) return true;
                if (!string.IsNullOrEmpty(pf86) && Util.IsSubPath(full, pf86)) return true;
                if (!string.IsNullOrEmpty(pfc) && Util.IsSubPath(full, pfc)) return true;
                return false;
            }
            catch { return false; }
        }

        public static string SafeFileName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "unknown";
            foreach (char c in Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
            return name;
        }

        public static ProcessResult RunProcess(string fileName, string arguments, int timeoutMs)
        {
            ProcessResult result = new ProcessResult();
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(fileName, arguments);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    string stdout = p.StandardOutput.ReadToEnd();
                    string stderr = p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        result.ExitCode = -1;
                        result.Error = "timeout";
                    }
                    else
                    {
                        result.ExitCode = p.ExitCode;
                    }
                    result.Output = stdout;
                    if (!string.IsNullOrEmpty(stderr)) result.Error = string.IsNullOrEmpty(result.Error) ? stderr : result.Error + " " + stderr;
                }
            }
            catch (Exception ex)
            {
                result.ExitCode = -1;
                result.Error = ex.Message;
            }
            return result;
        }

        public static string CsvField(string s)
        {
            if (s == null) return "";
            if (s.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0)
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }

        public static List<string> SplitCommandLine(string line)
        {
            // Minimal CSV splitter used for schtasks fallback (not currently relied upon).
            List<string> fields = new List<string>();
            if (line == null) return fields;
            StringBuilder cur = new StringBuilder();
            bool inQuotes = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"')
                {
                    if (inQuotes && i + 1 < line.Length && line[i + 1] == '"') { cur.Append('"'); i++; }
                    else inQuotes = !inQuotes;
                }
                else if (c == ',' && !inQuotes)
                {
                    fields.Add(cur.ToString());
                    cur.Length = 0;
                }
                else cur.Append(c);
            }
            fields.Add(cur.ToString());
            return fields;
        }
    }

    public sealed class ProcessResult
    {
        public int ExitCode;
        public string Output = "";
        public string Error = "";
    }

    public sealed class Timer
    {
        private readonly Stopwatch sw = Stopwatch.StartNew();
        public long ElapsedMs { get { return sw.ElapsedMilliseconds; } }
    }
}
