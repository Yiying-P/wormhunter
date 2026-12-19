using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace WormHunter
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch { }
            try
            {
                if (args == null || args.Length == 0)
                {
                    PrintUsage();
                    return 0;
                }
                string cmd = args[0].ToLowerInvariant();
                if (cmd == "help" || cmd == "-h" || cmd == "--help" || cmd == "/?") { PrintUsage(); return 0; }
                if (cmd == "version" || cmd == "--version" || cmd == "-v")
                {
                    Log.Plain(VersionInfo.Name + " " + VersionInfo.Version);
                    return 0;
                }
                if (cmd == "status")
                {
                    RuntimePaths sp = RuntimePaths.Resolve(FindOption(args, "--data"));
                    return Updater.ShowStatus(sp);
                }
                if (cmd == "lookup")
                {
                    string dataDir = null;
                    string hash = null;
                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--data" && i + 1 < args.Length) { dataDir = args[++i]; continue; }
                        if (!args[i].StartsWith("-") && hash == null) hash = args[i];
                    }
                    if (hash == null || !Util.IsHash(hash)) { Log.Error("用法: WormHunter lookup <MD5|SHA256> [--data DIR]"); return 1; }
                    RuntimePaths lp = RuntimePaths.Resolve(dataDir);
                    using (SignatureDatabase db = new SignatureDatabase(lp))
                    {
                        string md5 = hash.Length == 32 ? hash.ToLowerInvariant() : null;
                        string sha = hash.Length == 64 ? hash.ToLowerInvariant() : null;
                        SignatureMatch m = db.Match(md5, sha);
                        if (m.Found) { Log.Ok("Found: " + m.Kind + " -> " + m.Source); return 0; }
                        Log.Info("Not found: " + hash);
                        return 3;
                    }
                }
                if (cmd == "update")
                {
                    UpdateOptions opts = ParseUpdate(args);
                    RuntimePaths paths = RuntimePaths.Resolve(opts.DataDir);
                    paths.EnsureDirectories();
                    Log.FilePath = Path.Combine(paths.LogDir, "update-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
                    Log.Plain(VersionInfo.Name + " " + VersionInfo.Version + " - 病毒库更新");
                    return Updater.Run(opts, paths);
                }
                if (cmd == "restore")
                {
                    string dataDir = null;
                    string id = null;
                    for (int i = 1; i < args.Length; i++)
                    {
                        if (args[i] == "--data" && i + 1 < args.Length) { dataDir = args[++i]; continue; }
                        if (!args[i].StartsWith("-") && id == null) id = args[i];
                    }
                    if (id == null) { Log.Error("用法: WormHunter restore <隔离ID|all> [--data DIR]"); return 1; }
                    RuntimePaths rp = RuntimePaths.Resolve(dataDir);
                    QuarantineManager qm = new QuarantineManager(rp);
                    int restored, failed;
                    int rc = qm.Restore(id, out restored, out failed);
                    Log.Info("恢复完成: 成功 " + restored + "，失败 " + failed);
                    return rc;
                }
                if (cmd == "list-quarantine" || cmd == "quarantine")
                {
                    RuntimePaths rp = RuntimePaths.Resolve(FindOption(args, "--data"));
                    return new QuarantineManager(rp).List();
                }
                if (cmd == "scan" || cmd == "clean")
                {
                    ScanOptions opts = ParseScan(args, cmd == "clean");
                    RuntimePaths paths = RuntimePaths.Resolve(opts.DataDir);
                    paths.EnsureDirectories();
                    Log.Plain(VersionInfo.Name + " " + VersionInfo.Version + " - Windows 蠕虫专杀 / 哈希查杀");
                    Timer lt = new Timer();
                    SignatureDatabase db;
                    using (db = new SignatureDatabase(paths))
                    {
                        Log.Info("加载哈希库用时 " + (lt.ElapsedMs / 1000.0).ToString("0.0") + " 秒");
                        Scanner scanner = new Scanner(opts, paths, db);
                        scanner.Run();
                    }
                    return 0;
                }
                Log.Error("未知命令: " + args[0]);
                PrintUsage();
                return 1;
            }
            catch (Exception ex)
            {
                Log.Error("运行失败: " + ex.Message);
                if (ex.InnerException != null) Log.Error("原因: " + ex.InnerException.Message);
                return 1;
            }
        }

        private static string FindOption(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }

        private static ScanOptions ParseScan(string[] args, bool fixDefault)
        {
            ScanOptions o = new ScanOptions();
            o.Fix = fixDefault;
            o.Quick = true;
            for (int i = 1; i < args.Length; i++)
            {
                string a = args[i];
                switch (a.ToLowerInvariant())
                {
                    case "--quick": o.Quick = true; break;
                    case "--full": o.Quick = false; break;
                    case "--fix": o.Fix = true; break;
                    case "--aggressive": o.Aggressive = true; break;
                    case "--no-persistence": o.Persistence = false; break;
                    case "--no-heuristics": o.Heuristics = false; break;
                    case "--hash-only": o.Heuristics = false; o.Persistence = false; break;
                    case "--follow-links": o.FollowLinks = true; break;
                    case "--no-cache": o.UseCache = false; break;
                    case "--json":
                        o.Json = true;
                        if (i + 1 >= args.Length) throw new ArgumentException("--json 需要文件路径");
                        o.JsonPath = args[++i];
                        break;
                    case "--threads":
                    case "-t":
                        if (i + 1 >= args.Length) throw new ArgumentException("--threads 需要数字");
                        o.Threads = Math.Max(1, Math.Min(64, int.Parse(args[++i])));
                        break;
                    case "--max-size":
                        if (i + 1 >= args.Length) throw new ArgumentException("--max-size 需要 MB 数字");
                        o.MaxFileSize = Math.Max(1, long.Parse(args[++i])) * 1024L * 1024L;
                        o.MaxSizeExplicit = true;
                        break;
                    case "--exclude":
                        if (i + 1 >= args.Length) throw new ArgumentException("--exclude 需要路径");
                        o.Excludes.Add(args[++i]);
                        break;
                    case "--data":
                        if (i + 1 >= args.Length) throw new ArgumentException("--data 需要目录");
                        o.DataDir = args[++i];
                        break;
                    default:
                        if (a.StartsWith("-")) Log.Warn("忽略未知选项: " + a);
                        else o.Paths.Add(a);
                        break;
                }
            }
            return o;
        }

        private static UpdateOptions ParseUpdate(string[] args)
        {
            UpdateOptions o = new UpdateOptions();
            for (int i = 1; i < args.Length; i++)
            {
                string a = args[i];
                switch (a.ToLowerInvariant())
                {
                    case "--clamav": o.DoClamAv = true; break;
                    case "--virusshare": o.DoVirusShare = true; break;
                    case "--no-clamav": o.DoClamAv = false; break;
                    case "--no-virusshare": o.DoVirusShare = false; break;
                    case "--force": o.Force = true; break;
                    case "--no-build": o.NoBuild = true; break;
                    case "--jobs":
                    case "-j":
                        if (i + 1 >= args.Length) throw new ArgumentException("--jobs 需要数字");
                        o.Jobs = Math.Max(1, Math.Min(32, int.Parse(args[++i])));
                        break;
                    case "--vs-start":
                        if (i + 1 >= args.Length) throw new ArgumentException("--vs-start 需要编号");
                        o.VsStart = int.Parse(args[++i]);
                        break;
                    case "--vs-end":
                        if (i + 1 >= args.Length) throw new ArgumentException("--vs-end 需要编号");
                        o.VsEnd = int.Parse(args[++i]);
                        break;
                    case "--vs-limit":
                        if (i + 1 >= args.Length) throw new ArgumentException("--vs-limit 需要数量");
                        o.VsLimit = int.Parse(args[++i]);
                        break;
                    case "--data":
                        if (i + 1 >= args.Length) throw new ArgumentException("--data 需要目录");
                        o.DataDir = args[++i];
                        break;
                    default:
                        Log.Warn("忽略未知选项: " + a);
                        break;
                }
            }
            return o;
        }

        private static void PrintUsage()
        {
            Log.Plain(VersionInfo.Name + " " + VersionInfo.Version + " - Windows 蠕虫专杀 / 快速哈希查杀");
            Log.Plain("默认高精度模式：仅病毒库哈希命中会标记为“确认”并自动隔离；启发式结果仅为“可疑”提示，不自动删除。");
            Log.Plain("");
            Log.Plain("用法:");
            Log.Plain("  WormHunter scan [路径...] [选项]        扫描（默认快速扫描；给定路径时只扫这些路径）");
            Log.Plain("  WormHunter clean [路径...] [选项]       扫描并清理高危项（= scan --fix）");
            Log.Plain("  WormHunter update [选项]                更新 ClamAV + VirusShare 病毒库并构建二进制索引");
            Log.Plain("  WormHunter status [--data DIR]          查看数据库/隔离区状态");
            Log.Plain("  WormHunter list-quarantine [--data DIR] 列出隔离区条目");
            Log.Plain("  WormHunter restore <ID|all> [--data DIR] 从隔离区恢复文件");
            Log.Plain("");
            Log.Plain("扫描选项:");
            Log.Plain("  --quick            快速扫描启动项/临时目录/用户目录/可移动磁盘（默认）");
            Log.Plain("  --full             全盘扫描所有固定磁盘与可移动磁盘");
            Log.Plain("  --fix              检测后隔离高危文件并清理持久化项");
            Log.Plain("  --aggressive       启用宽松启发式（仅建议高级用户；误报会增加，默认不启用）");
            Log.Plain("  --hash-only        只按病毒库哈希判断，完全关闭启发式与持久化启发式（最高准确率）");
            Log.Plain("  --threads N        并发线程数（默认 2-8）");
            Log.Plain("  --max-size MB      单文件哈希上限（默认 256 MB）");
            Log.Plain("  --exclude PATH     排除目录（可重复）");
            Log.Plain("  --json FILE        输出 JSON 报告");
            Log.Plain("  --no-persistence   不扫描注册表 Run/Winlogon/IFEO/计划任务/服务/WMI/进程");
            Log.Plain("  --no-heuristics    只用哈希库匹配");
            Log.Plain("  --no-cache         不使用/不写入扫描缓存");
            Log.Plain("  --follow-links     跟随目录重解析点（默认不跟随）");
            Log.Plain("  --data DIR         数据目录（默认 %LOCALAPPDATA%\\WormHunter）");
            Log.Plain("");
            Log.Plain("更新选项:");
            Log.Plain("  --clamav / --no-clamav            启用/禁用 ClamAV 官方镜像哈希库（默认启用）");
            Log.Plain("  --virusshare / --no-virusshare    启用/禁用 VirusShare 全量哈希列表（默认启用）");
            Log.Plain("  --vs-start N / --vs-end N         只下载指定编号范围");
            Log.Plain("  --vs-limit N                      只下载前 N 个 VirusShare 列表（测试/快速首装）");
            Log.Plain("  --jobs N                          并发下载数（默认 8；ClamAV 分片连接数下限 4）");
            Log.Plain("  --force                           强制重新下载/重新解析");
            Log.Plain("  --no-build                        只下载原始库，不构建索引");
            Log.Plain("");
            Log.Plain("示例:");
            Log.Plain("  WormHunter update                          # 首次使用：拉取完整病毒库并建索引");
            Log.Plain("  WormHunter scan --quick                    # 快速检查");
            Log.Plain("  WormHunter clean --quick                   # 快速查杀（需管理员以清理系统项）");
            Log.Plain("  WormHunter scan D:\\ --full --json out.json # 全盘扫描并输出报告");
            Log.Plain("  WormHunter restore all                     # 恢复所有隔离文件");
            Log.Plain("");
            Log.Plain("提示: 首次使用先执行 update。清理前建议先 scan 确认；隔离文件可随时 restore。");
        }
    }
}
