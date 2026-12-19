using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WormHunter
{
    public static class Updater
    {
        public static volatile string ProgressText = "";
        public static volatile string LastError = "";
        private static readonly string[] ClamMirrors = new string[]
        {
            "https://packages.microsoft.com/clamav/",
            "https://database.clamav.net/"
        };

        private static readonly string[] ClamFiles = new string[] { "main.cvd", "daily.cvd" };

        private sealed class RemoteInfo
        {
            public long Length = -1;
            public bool AcceptRanges;
            public DateTime LastModified = DateTime.MinValue;
        }

        static Updater()
        {
            try
            {
                ServicePointManager.DefaultConnectionLimit = 128;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)768 | SecurityProtocolType.Tls;
            }
            catch { }
        }

        public static int Run(UpdateOptions opts, RuntimePaths paths)
        {
            paths.EnsureDirectories();
            if (string.IsNullOrEmpty(Log.FilePath))
                Log.FilePath = Path.Combine(paths.LogDir, "update-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
            ProgressText = "准备更新...";
            LastError = "";
            Log.Info("数据目录: " + paths.DataDir);
            Timer total = new Timer();
            if (opts.DoClamAv)
            {
                try { UpdateClamAv(opts, paths); }
                catch (Exception ex) { Log.Error("ClamAV 更新失败: " + ex.Message); }
            }
            if (opts.DoVirusShare)
            {
                try { UpdateVirusShare(opts, paths); }
                catch (Exception ex) { Log.Error("VirusShare 更新失败: " + ex.Message); }
            }
            if (!opts.NoBuild)
            {
                try { BuildDatabases(opts, paths); }
                catch (Exception ex)
                {
                    LastError = ex.Message;
                    ProgressText = "失败";
                    Log.Error("构建哈希索引失败: " + ex.Message);
                    Log.Error(ex.StackTrace ?? "");
                    return 2;
                }
            }
            WriteMeta(paths);
            ProgressText = "完成";
            Log.Ok("更新流程结束，用时 " + (total.ElapsedMs / 1000.0).ToString("0.0") + " 秒");
            return 0;
        }

        private static void UpdateClamAv(UpdateOptions opts, RuntimePaths paths)
        {
            Log.Info("=== ClamAV 官方镜像哈希库 ===");
            ProgressText = "检查 ClamAV 病毒库...";
            foreach (string name in ClamFiles)
            {
                string dest = Path.Combine(paths.ClamRawDir, name);
                string baseUrl = null;
                RemoteInfo info = null;
                foreach (string mirror in ClamMirrors)
                {
                    string url = mirror + name;
                    try
                    {
                        RemoteInfo ri = Head(url);
                        if (ri.Length > 0)
                        {
                            baseUrl = url;
                            info = ri;
                            break;
                        }
                    }
                    catch (Exception ex)
                    {
                        Log.Warn("镜像不可用 " + mirror + " (" + ex.Message + ")");
                    }
                }
                if (baseUrl == null)
                {
                    Log.Warn("未找到可用的 ClamAV 镜像，跳过 " + name);
                    continue;
                }
                if (!opts.Force && File.Exists(dest))
                {
                    FileInfo fi = new FileInfo(dest);
                    bool sameSize = info.Length > 0 && fi.Length == info.Length;
                    bool upToDate = info.LastModified != DateTime.MinValue && fi.LastWriteTimeUtc >= info.LastModified;
                    if (sameSize || upToDate)
                    {
                        Log.Info(name + " 已是最新 (" + Util.FormatBytes(fi.Length) + ")，跳过下载");
                        continue;
                    }
                }
                ProgressText = "下载 " + name + " (" + (info.Length > 0 ? Util.FormatBytes(info.Length) : "未知大小") + ")...";
                Log.Info("下载 " + name + " (" + (info.Length > 0 ? Util.FormatBytes(info.Length) : "未知大小") + ") ...");
                Timer t = new Timer();
                DownloadFile(baseUrl, dest, info, Math.Max(4, opts.Jobs), opts.Force, null);
                Log.Ok(name + " 完成，用时 " + (t.ElapsedMs / 1000.0).ToString("0.0") + " 秒，大小 " + Util.FormatBytes(new FileInfo(dest).Length));
            }
        }

        private static void UpdateVirusShare(UpdateOptions opts, RuntimePaths paths)
        {
            Log.Info("=== VirusShare 全量 MD5 哈希列表 ===");
            ProgressText = "读取 VirusShare 列表...";
            List<int> ids = FetchVirusShareIds();
            if (ids.Count == 0)
            {
                for (int i = 0; i <= 516; i++) ids.Add(i);
            }
            List<int> selected = new List<int>();
            foreach (int id in ids)
            {
                if (id < opts.VsStart) continue;
                if (opts.VsEnd >= 0 && id > opts.VsEnd) continue;
                selected.Add(id);
            }
            if (opts.VsLimit > 0 && selected.Count > opts.VsLimit) selected = selected.GetRange(0, opts.VsLimit);
            Log.Info("本次选中 " + selected.Count + " 个列表文件（全部列表 " + ids.Count + " 个）。");
            ProgressText = "下载 VirusShare 0/" + selected.Count;

            int next = -1;
            int done = 0, skipped = 0, failed = 0;
            int total = selected.Count;
            object doneLock = new object();

            // Each list is downloaded with several ranged connections. VirusShare throttles a
            // single stream heavily, so a few parallel segments per file is much faster than
            // many single-stream files.
            int perFileConnections = 6;
            int workerCount = Math.Max(1, Math.Min(Math.Max(2, opts.Jobs / 2), total));
            List<Thread> threads = new List<Thread>();
            for (int w = 0; w < workerCount; w++)
            {
                Thread th = new Thread(delegate()
                {
                    while (true)
                    {
                        int idx = Interlocked.Increment(ref next);
                        if (idx >= selected.Count) break;
                        int id = selected[idx];
                        string file = "VirusShare_" + id.ToString("00000") + ".md5";
                        string dest = Path.Combine(paths.VsRawDir, file);
                        string url = "https://virusshare.com/hashfiles/" + file;
                        try
                        {
                            if (!opts.Force && File.Exists(dest) && new FileInfo(dest).Length > 500000)
                            {
                                lock (doneLock) { done++; skipped++; }
                                continue;
                            }
                            DownloadFile(url, dest, null, perFileConnections, true, null);
                            lock (doneLock)
                            {
                                done++;
                                ProgressText = "下载 VirusShare " + done + "/" + total + (failed > 0 ? "（失败 " + failed + "）" : "");
                                if (done % 20 == 0 || done == total)
                                    Log.Info("VirusShare 进度 " + done + "/" + total + "（失败 " + failed + "）");
                            }
                        }
                        catch (Exception ex)
                        {
                            lock (doneLock)
                            {
                                failed++;
                                done++;
                                Log.Warn(file + " 下载失败: " + ex.Message);
                            }
                        }
                    }
                });
                th.IsBackground = true;
                th.Start();
                threads.Add(th);
            }
            foreach (Thread th in threads) th.Join();
            Log.Ok("VirusShare 列表处理完成: 成功/已有 " + (done - failed) + "，跳过 " + skipped + "，失败 " + failed + "。");
        }

        private static List<int> FetchVirusShareIds()
        {
            List<int> ids = new List<int>();
            try
            {
                string html = HttpGetString("https://virusshare.com/hashes", 30000);
                MatchCollection matches = Regex.Matches(html, @"hashfiles/VirusShare_(\d+)\.md5");
                HashSet<int> seen = new HashSet<int>();
                foreach (Match m in matches)
                {
                    int id;
                    if (int.TryParse(m.Groups[1].Value, out id) && seen.Add(id)) ids.Add(id);
                }
                ids.Sort();
            }
            catch (Exception ex)
            {
                Log.Warn("读取 VirusShare 列表页失败，将使用 0-516 默认范围: " + ex.Message);
            }
            return ids;
        }

        private static void BuildDatabases(UpdateOptions opts, RuntimePaths paths)
        {
            Log.Info("=== 构建二进制哈希索引 ===");
            ProgressText = "解析并构建哈希索引...";
            string[] cvds = Directory.GetFiles(paths.ClamRawDir, "*.cvd");
            Array.Sort(cvds, StringComparer.OrdinalIgnoreCase);
            foreach (string cvd in cvds)
            {
                string baseName = Path.GetFileNameWithoutExtension(cvd);
                string md5Out = Path.Combine(paths.ClamRawDir, baseName + ".md5.txt");
                string shaOut = Path.Combine(paths.ClamRawDir, baseName + ".sha256.txt");
                bool need = opts.Force || !File.Exists(md5Out) || !File.Exists(shaOut)
                    || File.GetLastWriteTimeUtc(cvd) > File.GetLastWriteTimeUtc(md5Out)
                    || File.GetLastWriteTimeUtc(cvd) > File.GetLastWriteTimeUtc(shaOut);
                if (need)
                {
                    Timer t = new Timer();
                    CvdExtractor.Extract(cvd, md5Out, shaOut, Log.Info);
                    Log.Info("解析 " + Path.GetFileName(cvd) + " 用时 " + (t.ElapsedMs / 1000.0).ToString("0.0") + " 秒");
                }
            }
            List<string> md5Sources = new List<string>();
            md5Sources.AddRange(Directory.GetFiles(paths.ClamRawDir, "*.md5.txt"));
            md5Sources.AddRange(Directory.GetFiles(paths.VsRawDir, "VirusShare_*.md5"));
            md5Sources.Sort(StringComparer.OrdinalIgnoreCase);
            List<string> shaSources = new List<string>();
            shaSources.AddRange(Directory.GetFiles(paths.ClamRawDir, "*.sha256.txt"));
            shaSources.Sort(StringComparer.OrdinalIgnoreCase);
            Log.Info("MD5 文本源 " + md5Sources.Count + " 个；SHA256 文本源 " + shaSources.Count + " 个。");
            HashDbBuilder.BuildIndex(false, md5Sources, paths.ChunkDir, paths.Md5Bin, opts.Force, Log.Info);
            HashDbBuilder.BuildIndex(true, shaSources, paths.ChunkDir, paths.Sha256Bin, opts.Force, Log.Info);
        }

        public static void WriteMeta(RuntimePaths paths)
        {
            string md5 = File.Exists(paths.Md5Bin) ? (new FileInfo(paths.Md5Bin).Length / 16).ToString() : "0";
            string sha = File.Exists(paths.Sha256Bin) ? (new FileInfo(paths.Sha256Bin).Length / 32).ToString() : "0";
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("WormHunter signature index");
            sb.AppendLine("updated_utc=" + DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture));
            sb.AppendLine("md5_count=" + md5);
            sb.AppendLine("sha256_count=" + sha);
            sb.AppendLine("md5_bytes=" + (File.Exists(paths.Md5Bin) ? new FileInfo(paths.Md5Bin).Length.ToString() : "0"));
            sb.AppendLine("sha256_bytes=" + (File.Exists(paths.Sha256Bin) ? new FileInfo(paths.Sha256Bin).Length.ToString() : "0"));
            int vsFiles = Directory.Exists(paths.VsRawDir) ? Directory.GetFiles(paths.VsRawDir, "VirusShare_*.md5").Length : 0;
            int cvdFiles = Directory.Exists(paths.ClamRawDir) ? Directory.GetFiles(paths.ClamRawDir, "*.cvd").Length : 0;
            sb.AppendLine("virusshare_files=" + vsFiles);
            sb.AppendLine("clamav_cvd_files=" + cvdFiles);
            try { Directory.CreateDirectory(paths.DbDir); File.WriteAllText(paths.MetaFile, sb.ToString(), Encoding.UTF8); } catch { }
        }

        public static int ShowStatus(RuntimePaths paths)
        {
            Log.Plain(VersionInfo.Name + " " + VersionInfo.Version);
            Log.Plain("数据目录: " + paths.DataDir);
            Log.Plain("MD5 库:    " + paths.Md5Bin + (File.Exists(paths.Md5Bin) ? "  (" + (new FileInfo(paths.Md5Bin).Length / 16).ToString("N0") + " 条, " + Util.FormatBytes(new FileInfo(paths.Md5Bin).Length) + ")" : "  [未构建]"));
            Log.Plain("SHA256 库: " + paths.Sha256Bin + (File.Exists(paths.Sha256Bin) ? "  (" + (new FileInfo(paths.Sha256Bin).Length / 32).ToString("N0") + " 条, " + Util.FormatBytes(new FileInfo(paths.Sha256Bin).Length) + ")" : "  [未构建]"));
            Log.Plain("自定义库:  " + paths.CustomFile + (File.Exists(paths.CustomFile) ? "  [存在]" : "  [无]"));
            Log.Plain("隔离区:    " + paths.QuarantineDir);
            Log.Plain("扫描缓存:  " + paths.CacheFile + (File.Exists(paths.CacheFile) ? "  (" + Util.FormatBytes(new FileInfo(paths.CacheFile).Length) + ")" : ""));
            if (File.Exists(paths.MetaFile))
            {
                Log.Plain("--- meta ---");
                foreach (string line in File.ReadAllLines(paths.MetaFile)) Log.Plain(line);
            }
            return 0;
        }

        // ---------------- HTTP helpers ----------------

        private static HttpWebRequest CreateRequest(string url, string method, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.UserAgent = "WormHunter/" + VersionInfo.Version + " (+https://github.com/)";
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.AllowAutoRedirect = true;
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            return req;
        }

        private static RemoteInfo Head(string url)
        {
            RemoteInfo info = new RemoteInfo();
            try
            {
                HttpWebRequest req = CreateRequest(url, "HEAD", 30000);
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    info.Length = resp.ContentLength;
                    info.AcceptRanges = string.Equals(resp.Headers["Accept-Ranges"], "bytes", StringComparison.OrdinalIgnoreCase);
                    string lm = resp.Headers["Last-Modified"];
                    DateTime dt;
                    if (!string.IsNullOrEmpty(lm) && DateTime.TryParse(lm, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out dt))
                        info.LastModified = dt;
                }
                return info;
            }
            catch
            {
                // Fallback: GET Range 0-0
                try
                {
                    HttpWebRequest req = CreateRequest(url, "GET", 30000);
                    req.AddRange(0, 0);
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        string cr = resp.Headers["Content-Range"];
                        info.AcceptRanges = resp.StatusCode == HttpStatusCode.PartialContent;
                        if (!string.IsNullOrEmpty(cr))
                        {
                            int slash = cr.LastIndexOf('/');
                            long total;
                            if (slash > 0 && long.TryParse(cr.Substring(slash + 1), out total)) info.Length = total;
                        }
                        if (resp.ContentLength > 0 && info.Length < 0) info.Length = resp.ContentLength;
                        return info;
                    }
                }
                catch { return info; }
            }
        }

        private static string HttpGetString(string url, int timeoutMs)
        {
            HttpWebRequest req = CreateRequest(url, "GET", timeoutMs);
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream s = resp.GetResponseStream())
            using (StreamReader r = new StreamReader(s, Encoding.UTF8))
                return r.ReadToEnd();
        }

        private static void DownloadFile(string url, string dest, RemoteInfo info, int connections, bool force, Action<long, long> progress)
        {
            string dir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            if (!force && File.Exists(dest) && info != null && info.Length > 0 && new FileInfo(dest).Length == info.Length) return;
            if (info == null) info = Head(url);
            if (info.Length <= 0 || !info.AcceptRanges || connections <= 1)
            {
                DownloadSingle(url, dest, info);
                return;
            }
            try { if (File.Exists(dest + ".part")) File.Delete(dest + ".part"); } catch { }
            string work = dest + ".segments";
            string meta = Path.Combine(work, "total.txt");
            if (Directory.Exists(work))
            {
                bool same = false;
                try { same = File.Exists(meta) && File.ReadAllText(meta).Trim() == info.Length.ToString(); } catch { }
                if (!same) { try { Directory.Delete(work, true); } catch { } }
            }
            Directory.CreateDirectory(work);
            File.WriteAllText(meta, info.Length.ToString());
            long total = info.Length;
            long segSize = Math.Max(256L * 1024, (total + connections - 1) / connections);
            List<Thread> threads = new List<Thread>();
            List<string> errors = new List<string>();
            object errLock = new object();
            for (int i = 0; i < connections; i++)
            {
                long start = i * segSize;
                if (start >= total) break;
                long end = Math.Min(total - 1, start + segSize - 1);
                string segFile = Path.Combine(work, "seg_" + i.ToString("000"));
                long fStart = start, fEnd = end;
                int idx = i;
                Thread th = new Thread(delegate()
                {
                    try { DownloadRangeWithRetry(url, fStart, fEnd, segFile); }
                    catch (Exception ex) { lock (errLock) { errors.Add("seg" + idx + ": " + ex.Message); } }
                });
                th.IsBackground = true;
                th.Start();
                threads.Add(th);
            }
            foreach (Thread th in threads) th.Join();
            if (errors.Count > 0) throw new IOException("分片下载失败: " + string.Join("; ", errors.ToArray()));
            string tmp = dest + ".tmp";
            using (FileStream outFs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
            {
                for (int i = 0; i < connections; i++)
                {
                    string segFile = Path.Combine(work, "seg_" + i.ToString("000"));
                    if (!File.Exists(segFile)) continue;
                    using (FileStream inFs = new FileStream(segFile, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
                        inFs.CopyTo(outFs, 1 << 20);
                }
            }
            long got = new FileInfo(tmp).Length;
            if (got != total)
            {
                try { File.Delete(tmp); } catch { }
                throw new IOException("下载大小不匹配，期望 " + total + "，实际 " + got);
            }
            if (File.Exists(dest)) File.Delete(dest);
            File.Move(tmp, dest);
            try { Directory.Delete(work, true); } catch { }
        }

        private static void DownloadSingle(string url, string dest, RemoteInfo info)
        {
            string tmp = dest + ".part";
            long expected = info != null ? info.Length : -1;
            Exception last = null;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    long have = File.Exists(tmp) ? new FileInfo(tmp).Length : 0;
                    if (expected > 0 && have == expected)
                    {
                        if (File.Exists(dest)) File.Delete(dest);
                        File.Move(tmp, dest);
                        return;
                    }
                    if (expected > 0 && have > expected) { File.Delete(tmp); have = 0; }
                    HttpWebRequest req = CreateRequest(url, "GET", 60000);
                    if (have > 0 && (expected < 0 || have < expected)) req.AddRange(have);
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream rs = resp.GetResponseStream())
                    {
                        bool append = have > 0 && resp.StatusCode == HttpStatusCode.PartialContent;
                        using (FileStream fs = new FileStream(tmp, append ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
                        {
                            byte[] buf = new byte[1 << 16];
                            int n;
                            while ((n = rs.Read(buf, 0, buf.Length)) > 0) fs.Write(buf, 0, n);
                        }
                    }
                    long got = File.Exists(tmp) ? new FileInfo(tmp).Length : 0;
                    if (expected > 0 && got != expected)
                    {
                        // Completed partial data can be resumed on the next attempt; a wrong
                        // full-size result is removed and downloaded again from scratch.
                        if (got > expected) { File.Delete(tmp); }
                        throw new IOException("下载长度不符，期望 " + expected + "，当前 " + got);
                    }
                    if (File.Exists(dest)) File.Delete(dest);
                    File.Move(tmp, dest);
                    return;
                }
                catch (Exception ex)
                {
                    last = ex;
                    // Keep a valid partial .part file for the next attempt / next run.
                    Thread.Sleep(500 * (attempt + 1));
                }
            }
            throw new IOException("下载失败 " + url + ": " + (last == null ? "" : last.Message));
        }

        private static void DownloadRangeWithRetry(string url, long start, long end, string segFile)
        {
            long expected = end - start + 1;
            Exception last = null;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    long have = File.Exists(segFile) ? new FileInfo(segFile).Length : 0;
                    if (have >= expected) return;
                    if (have > expected) { File.Delete(segFile); have = 0; }
                    HttpWebRequest req = CreateRequest(url, "GET", 60000);
                    req.AddRange(start + have, end);
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream rs = resp.GetResponseStream())
                    using (FileStream fs = new FileStream(segFile, FileMode.Append, FileAccess.Write, FileShare.None, 1 << 16))
                    {
                        byte[] buf = new byte[1 << 16];
                        int n;
                        while ((n = rs.Read(buf, 0, buf.Length)) > 0) fs.Write(buf, 0, n);
                    }
                    long now = new FileInfo(segFile).Length;
                    if (now == expected) return;
                    throw new IOException("分片长度不符，期望 " + expected + "，实际 " + now);
                }
                catch (Exception ex)
                {
                    last = ex;
                    Thread.Sleep(500 * (attempt + 1));
                }
            }
            throw new IOException("分片下载重试耗尽: " + (last == null ? "" : last.Message));
        }
    }
}
