using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace WormHunter
{
    public sealed class AppSettings
    {
        public int AutoUpdateHours = 24;       // 0 = disabled
        public bool RealTimeMonitor = true;
        public bool AutoQuarantine = true;
        public bool HashOnly = false;
        public bool MinimizeToTray = true;
        public bool AutoStart = false;
        public DateTime LastUpdateUtc = DateTime.MinValue;

        public static string FilePath(RuntimePaths paths) { return Path.Combine(paths.DataDir, "settings.ini"); }

        public static AppSettings Load(RuntimePaths paths)
        {
            AppSettings s = new AppSettings();
            try
            {
                string file = FilePath(paths);
                if (!File.Exists(file)) return s;
                foreach (string raw in File.ReadAllLines(file, Encoding.UTF8))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith("#") || line.StartsWith(";")) continue;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                    string val = line.Substring(eq + 1).Trim();
                    int iv; DateTime dv;
                    switch (key)
                    {
                        case "autoupdatehours":
                            if (int.TryParse(val, out iv)) s.AutoUpdateHours = Math.Max(0, iv);
                            break;
                        case "realtimemonitor": s.RealTimeMonitor = ParseBool(val, true); break;
                        case "autoquarantine": s.AutoQuarantine = ParseBool(val, true); break;
                        case "hashonly": s.HashOnly = ParseBool(val, false); break;
                        case "minimizetotray": s.MinimizeToTray = ParseBool(val, true); break;
                        case "autostart": s.AutoStart = ParseBool(val, false); break;
                        case "lastupdateutc":
                            if (DateTime.TryParse(val, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dv)) s.LastUpdateUtc = dv.ToUniversalTime();
                            break;
                    }
                }
            }
            catch { }
            return s;
        }

        private static bool ParseBool(string val, bool def)
        {
            if (string.IsNullOrEmpty(val)) return def;
            val = val.Trim().ToLowerInvariant();
            if (val == "1" || val == "true" || val == "yes" || val == "on") return true;
            if (val == "0" || val == "false" || val == "no" || val == "off") return false;
            return def;
        }

        public void Save(RuntimePaths paths)
        {
            try
            {
                Directory.CreateDirectory(paths.DataDir);
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("# WormHunter settings");
                sb.AppendLine("AutoUpdateHours=" + AutoUpdateHours);
                sb.AppendLine("RealTimeMonitor=" + (RealTimeMonitor ? "1" : "0"));
                sb.AppendLine("AutoQuarantine=" + (AutoQuarantine ? "1" : "0"));
                sb.AppendLine("HashOnly=" + (HashOnly ? "1" : "0"));
                sb.AppendLine("MinimizeToTray=" + (MinimizeToTray ? "1" : "0"));
                sb.AppendLine("AutoStart=" + (AutoStart ? "1" : "0"));
                sb.AppendLine("LastUpdateUtc=" + LastUpdateUtc.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture));
                File.WriteAllText(FilePath(paths), sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        public DateTime EffectiveLastUpdate(RuntimePaths paths)
        {
            DateTime best = LastUpdateUtc;
            try
            {
                if (File.Exists(paths.MetaFile))
                {
                    foreach (string line in File.ReadAllLines(paths.MetaFile))
                    {
                        if (line.StartsWith("updated_utc=", StringComparison.OrdinalIgnoreCase))
                        {
                            DateTime dt;
                            if (DateTime.TryParse(line.Substring(12).Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
                            {
                                dt = dt.ToUniversalTime();
                                if (dt > best) best = dt;
                            }
                        }
                    }
                }
            }
            catch { }
            return best;
        }
    }
}
