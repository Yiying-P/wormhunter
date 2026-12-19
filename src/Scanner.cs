using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace WormHunter
{
    public static class Hashing
    {
        public static void HashFile(string path, bool needMd5, bool needSha, out string md5Hex, out string shaHex)
        {
            md5Hex = "";
            shaHex = "";
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan))
            using (MD5 md5 = needMd5 ? MD5.Create() : null)
            using (SHA256 sha = needSha ? SHA256.Create() : null)
            {
                byte[] buf = new byte[1 << 20];
                int n;
                while ((n = fs.Read(buf, 0, buf.Length)) > 0)
                {
                    if (md5 != null) md5.TransformBlock(buf, 0, n, null, 0);
                    if (sha != null) sha.TransformBlock(buf, 0, n, null, 0);
                }
                if (md5 != null)
                {
                    md5.TransformFinalBlock(new byte[0], 0, 0);
                    md5Hex = Util.Hex(md5.Hash);
                }
                if (sha != null)
                {
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    shaHex = Util.Hex(sha.Hash);
                }
            }
        }

        public static byte[] ReadHead(string path, int maxBytes)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
            {
                int want = (int)Math.Min((long)maxBytes, fs.Length);
                if (want <= 0) return new byte[0];
                byte[] buf = new byte[want];
                int got = 0;
                while (got < want)
                {
                    int n = fs.Read(buf, got, want - got);
                    if (n <= 0) break;
                    got += n;
                }
                if (got == want) return buf;
                byte[] trimmed = new byte[got];
                Buffer.BlockCopy(buf, 0, trimmed, 0, got);
                return trimmed;
            }
        }
    }

    public sealed class CacheEntry
    {
        public long MtimeTicks;
        public long Size;
        public string Md5 = "";
        public string Sha256 = "";
    }

    public sealed class ScanCache
    {
        private readonly Dictionary<string, CacheEntry> _map = new Dictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly string _path;
        private bool _dirty;
        public int Count { get { return _map.Count; } }
        private const int MaxEntries = 2000000;

        public ScanCache(string path)
        {
            _path = path;
            if (File.Exists(path))
            {
                try
                {
                    foreach (string line in File.ReadLines(path))
                    {
                        string[] p = line.Split('\t');
                        if (p.Length < 5) continue;
                        CacheEntry e = new CacheEntry();
                        long.TryParse(p[1], out e.MtimeTicks);
                        long.TryParse(p[2], out e.Size);
                        e.Md5 = p[3];
                        e.Sha256 = p[4];
                        _map[p[0]] = e;
                        if (_map.Count >= MaxEntries) break;
                    }
                }
                catch { }
            }
        }

        public bool TryGet(string path, long size, long mtimeTicks, out CacheEntry entry)
        {
            if (_map.TryGetValue(path, out entry))
            {
                if (entry.Size == size && entry.MtimeTicks == mtimeTicks) return true;
            }
            entry = null;
            return false;
        }

        public void Put(string path, long size, long mtimeTicks, string md5, string sha)
        {
            if (_map.Count >= MaxEntries && !_map.ContainsKey(path)) return;
            CacheEntry e = new CacheEntry();
            e.Size = size; e.MtimeTicks = mtimeTicks; e.Md5 = md5 ?? ""; e.Sha256 = sha ?? "";
            _map[path] = e;
            _dirty = true;
        }

        public void Save()
        {
            if (!_dirty || string.IsNullOrEmpty(_path)) return;
            try
            {
                string dir = Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string tmp = _path + ".tmp";
                using (FileStream fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
                using (StreamWriter w = new StreamWriter(fs, Encoding.UTF8, 1 << 20))
                {
                    foreach (KeyValuePair<string, CacheEntry> kv in _map)
                    {
                        if (kv.Key.IndexOf('\t') >= 0 || kv.Key.IndexOf('\n') >= 0) continue;
                        w.Write(kv.Key); w.Write('\t');
                        w.Write(kv.Value.MtimeTicks); w.Write('\t');
                        w.Write(kv.Value.Size); w.Write('\t');
                        w.Write(kv.Value.Md5); w.Write('\t');
                        w.Write(kv.Value.Sha256); w.Write('\n');
                    }
                }
                if (File.Exists(_path)) File.Delete(_path);
                File.Move(tmp, _path);
                _dirty = false;
            }
            catch { }
        }
    }

    public sealed class FileTask
    {
        public string Path;
        public FileContext Context;
    }

    public sealed class PendingClean
    {
        public Detection Detection;
        public string InfPath;
        public string TargetPath;
    }

    public sealed class ScanReport
    {
        private readonly object _lock = new object();
        public readonly List<Detection> Detections = new List<Detection>();
        public readonly List<PersistenceItem> PersistenceItems = new List<PersistenceItem>();
        public event Action<Detection> DetectionAdded;
        public event Action<Detection> ActionCompleted;
        public long FilesScanned;
        public long BytesScanned;
        public long FilesSkippedLarge;
        public long Errors;
        public long EnumerationErrors;
        public double Seconds;
        public bool Fixed;
        public string DataDir;
        public long Md5SignaturesAtStart;
        public long Sha256SignaturesAtStart;

        public void Add(Detection d)
        {
            lock (_lock) { Detections.Add(d); }
            Action<Detection> handler = DetectionAdded;
            if (handler != null) { try { handler(d); } catch { } }
        }

        public void NotifyAction(Detection d)
        {
            Action<Detection> handler = ActionCompleted;
            if (handler != null) { try { handler(d); } catch { } }
        }

        public int CountSeverity(string sev)
        {
            int c = 0;
            lock (_lock) { foreach (Detection d in Detections) if (d.Severity == sev) c++; }
            return c;
        }

        public string ToJson()
        {
            StringBuilder sb = new StringBuilder();
            lock (_lock)
            {
                sb.Append("{\n");
                sb.Append("  \"tool\": \"").Append(VersionInfo.Name).Append("\",\n");
                sb.Append("  \"version\": \"").Append(VersionInfo.Version).Append("\",\n");
                sb.Append("  \"data_dir\": \"").Append(Util.EscapeJson(DataDir)).Append("\",\n");
                sb.Append("  \"seconds\": ").Append(Seconds.ToString("0.000", System.Globalization.CultureInfo.InvariantCulture)).Append(",\n");
                sb.Append("  \"files_scanned\": ").Append(FilesScanned).Append(",\n");
                sb.Append("  \"bytes_scanned\": ").Append(BytesScanned).Append(",\n");
                sb.Append("  \"files_skipped_large\": ").Append(FilesSkippedLarge).Append(",\n");
                sb.Append("  \"errors\": ").Append(Errors).Append(",\n");
                sb.Append("  \"enumeration_errors\": ").Append(EnumerationErrors).Append(",\n");
                sb.Append("  \"md5_signatures\": ").Append(Md5SignaturesAtStart).Append(",\n");
                sb.Append("  \"sha256_signatures\": ").Append(Sha256SignaturesAtStart).Append(",\n");
                sb.Append("  \"fixed\": ").Append(Fixed ? "true" : "false").Append(",\n");
                sb.Append("  \"counts\": { \"high\": ").Append(CountSeverity("High"))
                  .Append(", \"medium\": ").Append(CountSeverity("Medium"))
                  .Append(", \"low\": ").Append(CountSeverity("Low")).Append(" },\n");
                sb.Append("  \"detections\": [\n");
                for (int i = 0; i < Detections.Count; i++)
                {
                    Detection d = Detections[i];
                    sb.Append("    { \"category\": \"").Append(Util.EscapeJson(d.Category)).Append("\"");
                    sb.Append(", \"target\": \"").Append(Util.EscapeJson(d.Target)).Append("\"");
                    sb.Append(", \"rule\": \"").Append(Util.EscapeJson(d.Rule)).Append("\"");
                    sb.Append(", \"score\": ").Append(d.Score);
                    sb.Append(", \"severity\": \"").Append(Util.EscapeJson(d.Severity)).Append("\"");
                    sb.Append(", \"detail\": \"").Append(Util.EscapeJson(d.Detail)).Append("\"");
                    sb.Append(", \"md5\": \"").Append(Util.EscapeJson(d.Md5)).Append("\"");
                    sb.Append(", \"sha256\": \"").Append(Util.EscapeJson(d.Sha256)).Append("\"");
                    sb.Append(", \"size\": ").Append(d.Size);
                    sb.Append(", \"action\": \"").Append(Util.EscapeJson(d.CleanAction)).Append("\"");
                    sb.Append(" }").Append(i + 1 < Detections.Count ? ",\n" : "\n");
                }
                sb.Append("  ]\n}\n");
            }
            return sb.ToString();
        }
    }

    public static class FileWalker
    {
        public static string[] StartupDirs()
        {
            List<string> dirs = new List<string>();
            try
            {
                string appdata = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string programdata = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                dirs.Add(Path.Combine(appdata, @"Microsoft\Windows\Start Menu\Programs\Startup"));
                dirs.Add(Path.Combine(programdata, @"Microsoft\Windows\Start Menu\Programs\Startup"));
            }
            catch { }
            return dirs.ToArray();
        }

        public static bool IsUnderAny(string path, IEnumerable<string> roots)
        {
            foreach (string r in roots)
            {
                if (string.IsNullOrEmpty(r)) continue;
                if (Util.IsSubPath(path, r)) return true;
            }
            return false;
        }

        public static bool IsHiddenOrSystem(string path)
        {
            try
            {
                FileAttributes a = File.GetAttributes(path);
                return (a & (FileAttributes.Hidden | FileAttributes.System)) != 0;
            }
            catch { return false; }
        }

        public static FileContext BuildContext(string filePath, string targetRoot, bool recursive, bool removable, string[] startupDirs)
        {
            FileContext c = new FileContext();
            string full = Path.GetFullPath(filePath);
            string dir = Path.GetDirectoryName(full) ?? "";
            string parent = "";
            try { parent = Path.GetDirectoryName(dir) ?? ""; } catch { }
            c.IsStartup = IsUnderAny(full, startupDirs);
            string temp = Path.GetTempPath().TrimEnd('\\');
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
            string appdata = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData).TrimEnd('\\');
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData).TrimEnd('\\');
            string programdata = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\');
            string publicDir = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? "C:\\", @"Users\Public").TrimEnd('\\');
            c.IsTemp = Util.IsSubPath(full, temp) || Util.IsSubPath(full, Path.Combine(windir, "Temp"));
            c.IsAppData = Util.IsSubPath(full, appdata) || Util.IsSubPath(full, local);
            c.IsProgramData = Util.IsSubPath(full, programdata);
            c.IsPublic = Util.IsSubPath(full, publicDir);
            c.IsRemovable = removable;
            string rootNorm = Path.GetFullPath(targetRoot).TrimEnd('\\');
            if (recursive)
            {
                bool isDriveRoot = string.Equals(rootNorm, Path.GetPathRoot(rootNorm).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                c.IsRoot = string.Equals(dir.TrimEnd('\\'), rootNorm, StringComparison.OrdinalIgnoreCase);
                c.IsExplicitRoot = !isDriveRoot && c.IsRoot;
            }
            else
            {
                c.IsRoot = true;
                c.IsExplicitRoot = true;
            }
            return c;
        }

        public static readonly HashSet<string> QuickSkipDirNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "node_modules", ".git", ".svn", "Cache", "Code Cache", "GPUCache", "Service Worker", "packages", "pip-cache"
        };

        public static readonly HashSet<string> QuickSkipExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".mp3", ".wav", ".flac", ".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".vdi", ".dmp"
        };

        // In folders such as Desktop/Documents/Downloads, quick mode only hashes file
        // types that can plausibly execute or carry an exploit. Full mode hashes all files.
        public static readonly HashSet<string> QuickScanExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".pif", ".com", ".cpl", ".ocx", ".sys", ".msi", ".msp", ".msc",
            ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".psm1",
            ".lnk", ".url", ".reg", ".inf", ".chm", ".jar", ".zip", ".rar", ".7z", ".cab",
            ".doc", ".docx", ".docm", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".ppt", ".pptx", ".pptm",
            ".rtf", ".pdf", ".one", ".pub", ".svg", ".xml", ".xsl"
        };

        public static IEnumerable<string> EnumerateFiles(string root, bool recursive, bool followLinks, HashSet<string> excludes, HashSet<string> skipDirNames, Action onError)
        {
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                List<string> files;
                try
                {
                    files = new List<string>(Directory.EnumerateFiles(dir));
                }
                catch
                {
                    if (onError != null) onError();
                    continue;
                }
                foreach (string f in files)
                {
                    if (IsExcluded(f, excludes)) continue;
                    if (!followLinks)
                    {
                        try { if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue; } catch { }
                    }
                    yield return f;
                }
                if (!recursive) continue;
                List<string> subdirs;
                try
                {
                    subdirs = new List<string>(Directory.EnumerateDirectories(dir));
                }
                catch
                {
                    if (onError != null) onError();
                    continue;
                }
                foreach (string d in subdirs)
                {
                    if (IsExcluded(d, excludes)) continue;
                    if (skipDirNames != null && skipDirNames.Contains(Path.GetFileName(d))) continue;
                    try
                    {
                        FileAttributes a = File.GetAttributes(d);
                        if (!followLinks && (a & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }
                    stack.Push(d);
                }
            }
        }

        private static bool IsExcluded(string path, HashSet<string> excludes)
        {
            if (excludes == null || excludes.Count == 0) return false;
            foreach (string ex in excludes)
            {
                if (Util.IsSubPath(path, ex)) return true;
            }
            return false;
        }
    }

    public sealed class Scanner
    {
        private sealed class ScanTarget
        {
            public string Path;
            public bool Recursive;
            public bool Removable;
        }

        private readonly ScanOptions _opts;
        private readonly RuntimePaths _paths;
        private readonly SignatureDatabase _db;
        private readonly HeuristicEngine _heuristics;
        private readonly ScanReport _report = new ScanReport();
        private readonly ScanCache _cache;
        private readonly HashSet<string> _excludes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _autorunTargets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _autorunInfos = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly string[] _startupDirs;
        private readonly Stopwatch _scanWatch = new Stopwatch();

        public Scanner(ScanOptions opts, RuntimePaths paths, SignatureDatabase db)
        {
            _opts = opts;
            _paths = paths;
            _db = db;
            _heuristics = new HeuristicEngine(db, opts.Aggressive);
            _cache = opts.UseCache ? new ScanCache(paths.CacheFile) : null;
            _startupDirs = FileWalker.StartupDirs();
        }

        public ScanReport Report { get { return _report; } }
        public bool CancelRequested { get { return _opts.CancelRequested; } }
        public void Cancel() { _opts.CancelRequested = true; }

        public ScanReport Run()
        {
            _paths.EnsureDirectories();
            Log.FilePath = _opts.WriteLog ? Path.Combine(_paths.LogDir, "scan-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log") : null;
            Timer timer = new Timer();
            _report.DataDir = _paths.DataDir;
            _report.Md5SignaturesAtStart = _db.Md5Count;
            _report.Sha256SignaturesAtStart = _db.Sha256Count;
            if (_opts.Quick && _opts.Paths.Count == 0 && !_opts.MaxSizeExplicit) _opts.MaxFileSize = 64L * 1024 * 1024;
            Log.Info("签名库: MD5 " + _db.Md5Count.ToString("N0") + " 条，SHA256 " + _db.Sha256Count.ToString("N0") + " 条" + (_db.HasAny ? "" : "（空库，仅启发式）"));
            if (!_db.HasAny)
                Log.Warn("未找到二进制哈希库，先运行 update 获取病毒库；本次只启用行为启发式扫描。");

            BuildExcludes();
            List<ScanTarget> targets = BuildTargets();
            if (targets.Count == 0)
            {
                Log.Warn("没有可扫描的目标路径。");
                _report.Seconds = timer.ElapsedMs / 1000.0;
                return _report;
            }
            foreach (ScanTarget t in targets) PreScanAutorun(t.Path);
            Log.Info("目标数 " + targets.Count + "，线程 " + _opts.Threads + "，模式 " + (_opts.Quick ? "快速" : "全盘/自定义") + (_opts.Fix ? "，清理模式" : "，仅检测"));

            if (_opts.Persistence)
            {
                try
                {
                    Timer pt = new Timer();
                    PersistenceScanner ps = new PersistenceScanner(_db, _heuristics, _report);
                    List<PersistenceItem> items = ps.Scan();
                    _report.PersistenceItems.AddRange(items);
                    Log.Info("启动项/服务/计划任务/进程扫描完成，发现可疑项 " + items.Count + "，用时 " + (pt.ElapsedMs / 1000.0).ToString("0.0") + " 秒");
                }
                catch (Exception ex)
                {
                    Log.Warn("持久化项扫描异常: " + ex.Message);
                }
            }

            BlockingCollection<FileTask> queue = new BlockingCollection<FileTask>(Math.Max(32, _opts.Threads * 16));
            List<Thread> workers = new List<Thread>();
            int workerCount = Math.Max(1, _opts.Threads);
            for (int i = 0; i < workerCount; i++)
            {
                Thread th = new Thread(delegate()
                {
                    foreach (FileTask task in queue.GetConsumingEnumerable())
                    {
                        if (_opts.CancelRequested) continue;
                        try { ScanOneFile(task); }
                        catch (Exception ex)
                        {
                            Interlocked.Increment(ref _report.Errors);
                            if (!(ex is UnauthorizedAccessException) && !(ex is IOException))
                                Log.Warn("扫描异常 " + task.Path + ": " + ex.Message);
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                workers.Add(th);
            }

            _scanWatch.Start();
            foreach (ScanTarget target in targets)
            {
                if (_opts.CancelRequested) break;
                if (File.Exists(target.Path))
                {
                    FileTask t = new FileTask();
                    t.Path = target.Path;
                    t.Context = FileWalker.BuildContext(target.Path, Path.GetDirectoryName(target.Path), false, target.Removable, _startupDirs);
                    t.Context.IsRoot = false;
                    t.Context.IsExplicitRoot = false;
                    if (!FileWalker.IsUnderAny(target.Path, _excludes))
                    {
                        try { queue.Add(t); } catch { }
                    }
                    continue;
                }
                if (!Directory.Exists(target.Path))
                {
                    Log.Warn("路径不存在: " + target.Path);
                    continue;
                }
                HashSet<string> skipDirs = (_opts.Quick && _opts.Paths.Count == 0) ? FileWalker.QuickSkipDirNames : null;
                Timer targetTimer = new Timer();
                int enumerated = 0;
                Log.Info("扫描目标: " + target.Path + (target.Recursive ? " [递归]" : " [仅根目录]"));
                foreach (string file in FileWalker.EnumerateFiles(target.Path, target.Recursive, _opts.FollowLinks, _excludes, skipDirs,
                    delegate() { Interlocked.Increment(ref _report.EnumerationErrors); }))
                {
                    if (_opts.CancelRequested) break;
                    FileTask t = new FileTask();
                    t.Path = file;
                    t.Context = FileWalker.BuildContext(file, target.Path, target.Recursive, target.Removable, _startupDirs);
                    try { queue.Add(t); } catch { break; }
                    enumerated++;
                }
                Log.Info("目标枚举完成: " + enumerated.ToString("N0") + " 个文件, " + (targetTimer.ElapsedMs / 1000.0).ToString("0.0") + " 秒 -> " + target.Path);
            }
            queue.CompleteAdding();
            foreach (Thread th in workers) th.Join();
            if (_cache != null) _cache.Save();
            _report.Seconds = timer.ElapsedMs / 1000.0;
            Log.Info("文件扫描完成: " + _report.FilesScanned.ToString("N0") + " 个文件，" + Util.FormatBytes(_report.BytesScanned) + "，用时 " + _report.Seconds.ToString("0.0") + " 秒，枚举错误 " + _report.EnumerationErrors + "，读取错误 " + _report.Errors);
            if (_opts.CancelRequested)
            {
                Log.Warn("扫描已按用户请求停止，未执行清理阶段。");
            }
            else if (_opts.Fix)
            {
                Cleaner cleaner = new Cleaner(_opts, _paths, _db, _report, _autorunInfos, _startupDirs);
                cleaner.Apply();
                _report.Fixed = true;
                _report.Seconds = timer.ElapsedMs / 1000.0;
            }
            PrintReport();
            if (_opts.Json && !string.IsNullOrEmpty(_opts.JsonPath))
            {
                try
                {
                    string dir = Path.GetDirectoryName(_opts.JsonPath);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    File.WriteAllText(_opts.JsonPath, _report.ToJson(), new UTF8Encoding(false));
                    Log.Ok("JSON 报告已写入: " + _opts.JsonPath);
                }
                catch (Exception ex) { Log.Warn("写入 JSON 报告失败: " + ex.Message); }
            }
            return _report;
        }

        private void BuildExcludes()
        {
            _excludes.Add(_paths.DataDir);
            _excludes.Add(_paths.QuarantineDir);
            _excludes.Add(_paths.DbDir);
            try
            {
                string self = System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName;
                if (!string.IsNullOrEmpty(self)) _excludes.Add(Path.GetFullPath(self));
            }
            catch { }
            foreach (string ex in _opts.Excludes)
            {
                if (!string.IsNullOrEmpty(ex)) _excludes.Add(Path.GetFullPath(RuntimePaths.ExpandEnv(ex)));
            }
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            _excludes.Add(Path.Combine(windir, "WinSxS"));
            _excludes.Add(Path.Combine(windir, "System Volume Information"));
            _excludes.Add(Path.Combine(windir, "CSC"));
            string root = Path.GetPathRoot(windir) ?? "C:\\";
            _excludes.Add(Path.Combine(root, "System Volume Information"));
            _excludes.Add(Path.Combine(root, "$Recycle.Bin"));
        }

        private List<ScanTarget> BuildTargets()
        {
            List<ScanTarget> list = new List<ScanTarget>();
            if (_opts.Paths.Count > 0)
            {
                foreach (string raw in _opts.Paths)
                {
                    string p = Path.GetFullPath(RuntimePaths.ExpandEnv(raw));
                    if (!File.Exists(p) && !Directory.Exists(p)) { Log.Warn("路径不存在: " + p); continue; }
                    ScanTarget t = new ScanTarget();
                    t.Path = p; t.Recursive = Directory.Exists(p); t.Removable = IsRemovablePath(p);
                    list.Add(t);
                }
                return list;
            }
            if (_opts.Quick)
            {
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                AddDirTarget(list, seen, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), true);
                AddDirTarget(list, seen, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), true);
                AddDirTarget(list, seen, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), true);
                AddDirTarget(list, seen, Path.GetTempPath(), true);
                AddDirTarget(list, seen, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"), true);
                string appdata = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                // Only top-level files in AppData/ProgramData are checked in quick mode; recursive
                // scans of browser caches and package folders are what make "quick" slow.
                AddDirTarget(list, seen, appdata, false);
                AddDirTarget(list, seen, Path.Combine(appdata, @"Microsoft\Windows\Start Menu"), true);
                AddDirTarget(list, seen, localAppData, false);
                AddDirTarget(list, seen, Path.Combine(localAppData, "Temp"), true);
                AddDirTarget(list, seen, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), false);
                AddDirTarget(list, seen, Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), false);
                foreach (string s in _startupDirs) AddDirTarget(list, seen, s, true);
                // Root of every fixed/removable drive: only root-level files in quick mode.
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!d.IsReady) continue;
                        if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                        bool rem = d.DriveType == DriveType.Removable;
                        AddRootTarget(list, seen, d.RootDirectory.FullName, rem, rem);
                    }
                    catch { }
                }
            }
            else
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!d.IsReady) continue;
                        if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                        AddRootTarget(list, seen: null, path: d.RootDirectory.FullName, recursive: true, removable: d.DriveType == DriveType.Removable);
                    }
                    catch { }
                }
            }
            return list;
        }

        private static bool IsRemovablePath(string path)
        {
            try
            {
                string root = Path.GetPathRoot(Path.GetFullPath(path));
                if (string.IsNullOrEmpty(root)) return false;
                DriveInfo d = new DriveInfo(root);
                return d.DriveType == DriveType.Removable;
            }
            catch { return false; }
        }

        private static void AddDirTarget(List<ScanTarget> list, HashSet<string> seen, string dir, bool recursive)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            string p = Path.GetFullPath(dir).TrimEnd('\\');
            if (!seen.Add(p)) return;
            ScanTarget t = new ScanTarget();
            t.Path = p; t.Recursive = recursive; t.Removable = IsRemovablePath(p);
            list.Add(t);
        }

        private static void AddRootTarget(List<ScanTarget> list, HashSet<string> seen, string path, bool recursive, bool removable)
        {
            string p = Path.GetFullPath(path);
            if (seen != null && !seen.Add(p.TrimEnd('\\'))) return;
            ScanTarget t = new ScanTarget();
            t.Path = p; t.Recursive = recursive; t.Removable = removable;
            list.Add(t);
        }

        private void PreScanAutorun(string root)
        {
            if (string.IsNullOrEmpty(root)) return;
            string dir = Directory.Exists(root) ? root : Path.GetDirectoryName(root);
            if (string.IsNullOrEmpty(dir)) return;
            string inf = Path.Combine(dir, "autorun.inf");
            if (!File.Exists(inf)) return;
            string target = HeuristicEngine.ParseAutorunTarget(inf);
            if (target != null)
            {
                _autorunTargets[target] = inf;
                _autorunInfos[inf] = target;
                Log.Info("发现 autorun.inf -> " + target);
            }
        }

        private void ScanOneFile(FileTask task)
        {
            string path = task.Path;
            FileInfo fi;
            try { fi = new FileInfo(path); } catch { Interlocked.Increment(ref _report.Errors); return; }
            long size;
            long mtime;
            try
            {
                if (!fi.Exists) return;
                size = fi.Length;
                mtime = fi.LastWriteTimeUtc.Ticks;
            }
            catch { Interlocked.Increment(ref _report.Errors); return; }
            if (size <= 0 || size > _opts.MaxFileSize)
            {
                if (size > _opts.MaxFileSize) Interlocked.Increment(ref _report.FilesSkippedLarge);
                return;
            }
            try
            {
                if (string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
                {
                    FileVersionInfo vi = FileVersionInfo.GetVersionInfo(path);
                    if (string.Equals(vi.ProductName, "WormHunter", StringComparison.OrdinalIgnoreCase) &&
                        (string.Equals(vi.OriginalFilename, "WormHunter.exe", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(vi.InternalName, "WormHunter.exe", StringComparison.OrdinalIgnoreCase)))
                        return; // never flag another copy of the scanner itself
                }
            }
            catch { }
            if (_opts.Quick && _opts.Paths.Count == 0)
            {
                string skipExt = (Path.GetExtension(path) ?? "").ToLowerInvariant();
                if (FileWalker.QuickSkipExtensions.Contains(skipExt)) return;
                FileContext qctx = task.Context;
                bool focusedArea = qctx.IsRoot || qctx.IsStartup || qctx.IsTemp || qctx.IsAppData || qctx.IsProgramData || qctx.IsPublic || qctx.IsRemovable;
                if (!focusedArea && !FileWalker.QuickScanExtensions.Contains(skipExt)) return;
            }
            string ctxKey = "";
            try { ctxKey = Path.GetFullPath(path); } catch { return; }
            string autorunSource;
            if (_autorunTargets.TryGetValue(ctxKey, out autorunSource))
            {
                task.Context.IsAutorunTarget = true;
                task.Context.AutorunSource = autorunSource;
            }

            string md5 = "", sha = "";
            bool needMd5 = _db.Md5Count > 0;
            bool needSha = _db.Sha256Count > 0;
            bool fromCache = false;
            if (_cache != null)
            {
                CacheEntry ce;
                if (_cache.TryGet(ctxKey, size, mtime, out ce) && (!needMd5 || ce.Md5.Length == 32) && (!needSha || ce.Sha256.Length == 64))
                {
                    md5 = ce.Md5; sha = ce.Sha256; fromCache = true;
                }
            }
            if (!fromCache)
            {
                if (needMd5 || needSha)
                {
                    Hashing.HashFile(path, needMd5, needSha, out md5, out sha);
                }
                if (_cache != null) _cache.Put(ctxKey, size, mtime, md5, sha);
            }
            Interlocked.Add(ref _report.BytesScanned, size);
            long filesDone = Interlocked.Increment(ref _report.FilesScanned);
            if ((filesDone % 1000) == 0)
            {
                Log.Info("扫描进度: " + filesDone.ToString("N0") + " 个文件, " + Util.FormatBytes(Interlocked.Read(ref _report.BytesScanned)) + ", " + (_scanWatch.ElapsedMilliseconds / 1000.0).ToString("0.0") + " 秒");
            }

            if (_db.HasAny)
            {
                SignatureMatch m = _db.Match(md5, sha);
                if (m.Found)
                {
                    Detection d = new Detection();
                    d.Category = "File";
                    d.Target = path;
                    d.Rule = "Hash." + m.Kind.ToUpperInvariant();
                    d.Score = 100;
                    d.Severity = "High";
                    d.Detail = "命中已知恶意文件哈希（" + m.Source + "）";
                    d.Md5 = md5; d.Sha256 = sha; d.Size = size;
                    d.AutoClean = true;
                    _report.Add(d);
                    return;
                }
            }
            if (!_opts.Heuristics) return;

            string ext = (Path.GetExtension(path) ?? "").ToLowerInvariant();
            bool textual = HeuristicEngine.IsScript(path) || ext == ".lnk";
            bool scanContent = textual || Util.ScannableContentExtensions.Contains(ext) || ext == ".inf";
            if (!scanContent && !HeuristicEngine.IsExecutable(path)) return;
            FileContext fc = task.Context;
            try
            {
                FileAttributes attr = fi.Attributes;
                fc.IsHidden = (attr & FileAttributes.Hidden) != 0;
                fc.IsSystemAttr = (attr & FileAttributes.System) != 0;
            }
            catch { }
            byte[] head = null;
            int headLen = 0;
            try
            {
                head = Hashing.ReadHead(path, 1 << 20);
                headLen = head.Length;
            }
            catch { }
            bool signed = false;
            if (HeuristicEngine.IsExecutable(path) && ext != ".lnk" && ext != ".vbs" && ext != ".js" && ext != ".bat" && ext != ".cmd" && ext != ".ps1" && ext != ".hta" && ext != ".wsf")
                signed = Util.IsSignatureValid(path);
            List<HeuristicHit> hits = _heuristics.AnalyzeFile(path, fc, head, headLen, signed);
            if (hits.Count == 0) return;
            int total = 0;
            List<string> rules = new List<string>();
            StringBuilder detail = new StringBuilder();
            int best = 0;
            foreach (HeuristicHit h in hits)
            {
                total += h.Score;
                if (h.Score > best) best = h.Score;
                rules.Add(h.Rule);
                if (detail.Length > 0) detail.Append("；");
                detail.Append(h.Rule).Append(": ").Append(h.Detail);
            }
            int threshold = _opts.Aggressive ? 2 : 3;
            if (total < threshold) return;
            Detection det = new Detection();
            det.Category = "File";
            det.Target = path;
            det.Rule = string.Join("+", rules.ToArray());
            det.Score = total;
            det.Detail = detail.ToString();
            det.Md5 = md5; det.Sha256 = sha; det.Size = size;
            if (_opts.Aggressive)
            {
                det.Severity = Util.SeverityFromScore(total);
                det.AutoClean = total >= 4;
            }
            else
            {
                // Precision mode: heuristic findings are review hints ("可疑"), never confirmed
                // threats and never auto-quarantined. Only hash matches above are confirmed.
                det.Severity = "Medium";
                det.AutoClean = false;
            }
            _report.Add(det);
        }

        private void PrintReport()
        {
            Log.Plain("");
            Log.Plain("================ 扫描结果 ================");
            List<Detection> list = new List<Detection>(_report.Detections);
            list.Sort(delegate(Detection a, Detection b)
            {
                int c = b.Score.CompareTo(a.Score);
                if (c != 0) return c;
                return string.Compare(a.Target, b.Target, StringComparison.OrdinalIgnoreCase);
            });
            if (list.Count == 0)
            {
                Log.Ok("未发现可疑项。");
            }
            else
            {
                int shown = 0;
                foreach (Detection d in list)
                {
                    shown++;
                    if (shown > 200)
                    {
                        Log.Info("... 其余 " + (list.Count - 200) + " 条见 JSON 报告");
                        break;
                    }
                    Log.Plain("[" + d.Severity + "] " + d.Category + " | " + d.Rule + " | 分数 " + d.Score + (string.IsNullOrEmpty(d.CleanAction) ? "" : " | " + d.CleanAction));
                    Log.Plain("      目标: " + d.Target);
                    if (!string.IsNullOrEmpty(d.Detail)) Log.Plain("      详情: " + Truncate(d.Detail, 300));
                    if (!string.IsNullOrEmpty(d.Sha256)) Log.Plain("      SHA256: " + d.Sha256);
                }
            }
            Log.Plain("------------------------------------------");
            Log.Plain("文件: " + _report.FilesScanned.ToString("N0") + "，数据量: " + Util.FormatBytes(_report.BytesScanned) + "，用时: " + _report.Seconds.ToString("0.0") + " 秒，平均: " + (_report.Seconds > 0.05 ? Util.FormatBytes((long)(_report.BytesScanned / _report.Seconds)) + "/s" : "-"));
            Log.Plain("高危: " + _report.CountSeverity("High") + "，中危: " + _report.CountSeverity("Medium") + "，低危: " + _report.CountSeverity("Low") + "，跳过超大文件: " + _report.FilesSkippedLarge + "，读取错误: " + _report.Errors + "，枚举错误: " + _report.EnumerationErrors);
            if (!_opts.Fix && _report.CountSeverity("High") > 0)
                Log.Info("当前为仅检测模式；确认结果后使用 clean 或 scan --fix 隔离/清理高危项。");
            Log.Plain("==========================================");
        }

        private static string Truncate(string s, int max)
        {
            if (s == null || s.Length <= max) return s;
            return s.Substring(0, max - 3) + "...";
        }
    }
}
