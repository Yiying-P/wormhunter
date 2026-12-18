using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace WormHunter
{
    public sealed class QuarantineEntry
    {
        public string Id;
        public string TimeUtc;
        public string OriginalPath;
        public long Size;
        public string Sha256;
        public string Md5;
        public string Rule;
        public int Score;
        public string QFile;
        public string KeyHex;
        public string IvHex;
    }

    public sealed class QuarantineManager
    {
        private readonly RuntimePaths _paths;
        private static readonly byte[] Magic = new byte[] { (byte)'W', (byte)'H', (byte)'Q', (byte)'1' };
        private readonly object _sync = new object();

        public QuarantineManager(RuntimePaths paths) { _paths = paths; }

        public bool QuarantineFile(string path, Detection d, out string qid, out string error)
        {
            qid = ""; error = "";
            try
            {
                _paths.EnsureDirectories();
                string md5 = d.Md5, sha = d.Sha256;
                if (string.IsNullOrEmpty(md5) || string.IsNullOrEmpty(sha))
                    Hashing.HashFile(path, true, true, out md5, out sha);
                string baseId = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + sha.Substring(0, 8);
                string id = baseId;
                string qfile = id + ".qtn";
                string qpath = Path.Combine(_paths.QuarantineDir, qfile);
                int suffix = 1;
                while (File.Exists(qpath) || EntryExists(id))
                {
                    id = baseId + "-" + suffix;
                    qfile = id + ".qtn";
                    qpath = Path.Combine(_paths.QuarantineDir, qfile);
                    suffix++;
                }
                byte[] key = new byte[32];
                byte[] iv = new byte[16];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(key); rng.GetBytes(iv);
                }
                long size = new FileInfo(path).Length;
                using (FileStream inFs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan))
                using (FileStream outFs = new FileStream(qpath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20))
                using (RijndaelManaged aes = new RijndaelManaged())
                {
                    aes.KeySize = 256; aes.BlockSize = 128; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                    aes.Key = key; aes.IV = iv;
                    outFs.Write(Magic, 0, Magic.Length);
                    outFs.Write(iv, 0, iv.Length);
                    using (CryptoStream cs = new CryptoStream(outFs, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        byte[] buf = new byte[1 << 20];
                        int n;
                        while ((n = inFs.Read(buf, 0, buf.Length)) > 0) cs.Write(buf, 0, n);
                        cs.FlushFinalBlock();
                    }
                }
                try
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                }
                catch
                {
                    try { File.Delete(qpath); } catch { }
                    throw;
                }
                QuarantineEntry e = new QuarantineEntry();
                e.Id = id; e.TimeUtc = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                e.OriginalPath = path; e.Size = size; e.Sha256 = sha; e.Md5 = md5;
                e.Rule = d.Rule; e.Score = d.Score; e.QFile = qfile;
                e.KeyHex = Util.Hex(key); e.IvHex = Util.Hex(iv);
                lock (_sync) { AppendEntry(e); }
                qid = id;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private bool EntryExists(string id)
        {
            foreach (QuarantineEntry e in ReadEntries())
                if (string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private void AppendEntry(QuarantineEntry e)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(e.Id).Append('\t');
            sb.Append(e.TimeUtc).Append('\t');
            sb.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(e.OriginalPath))).Append('\t');
            sb.Append(e.Size).Append('\t');
            sb.Append(e.Sha256).Append('\t');
            sb.Append(e.Md5).Append('\t');
            sb.Append(e.Rule ?? "").Append('\t');
            sb.Append(e.Score).Append('\t');
            sb.Append(e.QFile).Append('\t');
            sb.Append(e.KeyHex).Append('\t');
            sb.Append(e.IvHex).Append('\n');
            File.AppendAllText(_paths.ManifestFile, sb.ToString(), new UTF8Encoding(false));
        }

        public List<QuarantineEntry> ReadEntries()
        {
            List<QuarantineEntry> list = new List<QuarantineEntry>();
            if (!File.Exists(_paths.ManifestFile)) return list;
            foreach (string line in File.ReadAllLines(_paths.ManifestFile, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                string[] p = line.Split('\t');
                if (p.Length < 11) continue;
                try
                {
                    QuarantineEntry e = new QuarantineEntry();
                    e.Id = p[0]; e.TimeUtc = p[1];
                    e.OriginalPath = Encoding.UTF8.GetString(Convert.FromBase64String(p[2]));
                    long.TryParse(p[3], out e.Size);
                    e.Sha256 = p[4]; e.Md5 = p[5]; e.Rule = p[6];
                    int.TryParse(p[7], out e.Score);
                    e.QFile = p[8]; e.KeyHex = p[9]; e.IvHex = p[10];
                    list.Add(e);
                }
                catch { }
            }
            return list;
        }

        private void WriteEntries(List<QuarantineEntry> list)
        {
            StringBuilder sb = new StringBuilder();
            foreach (QuarantineEntry e in list)
            {
                sb.Append(e.Id).Append('\t').Append(e.TimeUtc).Append('\t');
                sb.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(e.OriginalPath))).Append('\t');
                sb.Append(e.Size).Append('\t').Append(e.Sha256).Append('\t').Append(e.Md5).Append('\t');
                sb.Append((e.Rule ?? "").Replace("\t", " ")).Append('\t').Append(e.Score).Append('\t');
                sb.Append(e.QFile).Append('\t').Append(e.KeyHex).Append('\t').Append(e.IvHex).Append('\n');
            }
            string tmp = _paths.ManifestFile + ".tmp";
            File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
            if (File.Exists(_paths.ManifestFile)) File.Delete(_paths.ManifestFile);
            File.Move(tmp, _paths.ManifestFile);
        }

        public int List()
        {
            List<QuarantineEntry> list = ReadEntries();
            if (list.Count == 0) { Log.Info("隔离区为空。"); return 0; }
            Log.Plain("ID                             时间(UTC)              大小        原路径 / 规则");
            foreach (QuarantineEntry e in list)
            {
                Log.Plain(e.Id.PadRight(32) + " " + e.TimeUtc.PadRight(24) + " " + Util.FormatBytes(e.Size).PadRight(11) + " " + e.OriginalPath + "  [" + e.Rule + "]");
            }
            return 0;
        }

        public int Restore(string idOrAll, out int restored, out int failed)
        {
            restored = 0; failed = 0;
            List<QuarantineEntry> list = ReadEntries();
            List<QuarantineEntry> remaining = new List<QuarantineEntry>();
            bool all = string.Equals(idOrAll, "all", StringComparison.OrdinalIgnoreCase) || string.Equals(idOrAll, "*", StringComparison.Ordinal);
            bool matched = false;
            foreach (QuarantineEntry e in list)
            {
                bool pick = all || string.Equals(e.Id, idOrAll, StringComparison.OrdinalIgnoreCase)
                    || (e.Id.StartsWith(idOrAll, StringComparison.OrdinalIgnoreCase) && idOrAll.Length >= 4);
                if (!pick) { remaining.Add(e); continue; }
                matched = true;
                try
                {
                    string qpath = Path.Combine(_paths.QuarantineDir, e.QFile);
                    if (!File.Exists(qpath)) throw new FileNotFoundException("隔离文件不存在");
                    string dest = e.OriginalPath;
                    string dir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    if (File.Exists(dest))
                    {
                        dest = dest + ".restored";
                        int i = 2;
                        while (File.Exists(dest)) { dest = e.OriginalPath + ".restored" + i; i++; }
                    }
                    string tmp = dest + ".whrestore.tmp";
                    using (FileStream inFs = new FileStream(qpath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
                    using (FileStream outFs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
                    using (RijndaelManaged aes = new RijndaelManaged())
                    {
                        byte[] magic = new byte[4];
                        if (inFs.Read(magic, 0, 4) != 4 || magic[0] != Magic[0] || magic[1] != Magic[1] || magic[2] != Magic[2] || magic[3] != Magic[3])
                            throw new InvalidDataException("隔离文件头损坏");
                        byte[] iv = new byte[16];
                        if (inFs.Read(iv, 0, 16) != 16) throw new InvalidDataException("隔离文件 IV 损坏");
                        aes.KeySize = 256; aes.BlockSize = 128; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                        aes.Key = Util.FromHex(e.KeyHex); aes.IV = iv;
                        using (CryptoStream cs = new CryptoStream(inFs, aes.CreateDecryptor(), CryptoStreamMode.Read))
                        {
                            byte[] buf = new byte[1 << 20];
                            int n;
                            while ((n = cs.Read(buf, 0, buf.Length)) > 0) outFs.Write(buf, 0, n);
                        }
                    }
                    File.Move(tmp, dest);
                    File.Delete(qpath);
                    restored++;
                    Log.Ok("已恢复: " + dest);
                }
                catch (Exception ex)
                {
                    failed++;
                    remaining.Add(e);
                    Log.Error("恢复失败 " + e.Id + ": " + ex.Message);
                }
            }
            lock (_sync) { WriteEntries(remaining); }
            if (!matched) Log.Warn("未找到匹配的隔离 ID: " + idOrAll);
            return failed == 0 ? 0 : 1;
        }
    }
}
