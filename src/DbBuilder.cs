using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WormHunter
{
    public static class HashDbBuilder
    {
        private struct Rec
        {
            public ulong A, B, C, D;
        }

        private sealed class RecComparer : IComparer<Rec>
        {
            public int Compare(Rec x, Rec y)
            {
                if (x.A != y.A) return x.A < y.A ? -1 : 1;
                if (x.B != y.B) return x.B < y.B ? -1 : 1;
                if (x.C != y.C) return x.C < y.C ? -1 : 1;
                if (x.D != y.D) return x.D < y.D ? -1 : 1;
                return 0;
            }
        }

        private static readonly Regex HexToken = new Regex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{32,64}(?![0-9a-fA-F])", RegexOptions.Compiled);

        private static void ReplaceOutputWithRetry(string tmp, string outputPath)
        {
            Exception last = null;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                try
                {
                    if (File.Exists(outputPath))
                    {
                        FileAttributes attrs = File.GetAttributes(outputPath);
                        if ((attrs & FileAttributes.ReadOnly) != 0) File.SetAttributes(outputPath, attrs & ~FileAttributes.ReadOnly);
                        File.Delete(outputPath);
                    }
                    File.Move(tmp, outputPath);
                    return;
                }
                catch (IOException ex)
                {
                    last = ex;
                    Thread.Sleep(250 * (attempt + 1));
                }
                catch (UnauthorizedAccessException ex)
                {
                    last = ex;
                    Thread.Sleep(250 * (attempt + 1));
                }
            }
            throw new IOException("无法替换病毒库索引 " + outputPath + "：文件可能正被其他程序占用（请关闭重复打开的 WormHunter/WormHunterUI 窗口后重试）。" + (last == null ? "" : " 详情: " + last.Message), last);
        }

        public static void BuildIndex(bool sha256, List<string> textSources, string chunkDir, string outputPath, bool force, Action<string> log)
        {
            int size = sha256 ? 32 : 16;
            if (textSources == null || textSources.Count == 0)
            {
                log("没有可用的 " + (sha256 ? "SHA256" : "MD5") + " 文本源，保留现有索引。");
                return;
            }
            Directory.CreateDirectory(chunkDir);
            List<string> chunks = new List<string>();
            int sourceNo = 0;
            foreach (string source in textSources)
            {
                if (!File.Exists(source)) continue;
                sourceNo++;
                List<string> produced;
                string key = "src_" + Util.Hex(System.Security.Cryptography.MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(source.ToLowerInvariant()))).Substring(0, 16);
                if (MakeSourceChunks(source, sha256, chunkDir, key, force, log, out produced))
                {
                    chunks.AddRange(produced);
                }
                if (sourceNo % 20 == 0) log("已分块 " + sourceNo + "/" + textSources.Count + " 个文本源，当前 " + chunks.Count + " 个有序块");
            }
            if (chunks.Count == 0)
            {
                log("未解析到任何 " + (sha256 ? "SHA256" : "MD5") + " 哈希，保留现有索引。");
                return;
            }
            log("开始归并排序 " + chunks.Count + " 个块 -> " + outputPath);
            string tmp = outputPath + ".tmp";
            if (File.Exists(tmp)) File.Delete(tmp);
            MergeWithFanIn(chunks, tmp, size, 48, chunkDir, log);
            ReplaceOutputWithRetry(tmp, outputPath);
            long count = new FileInfo(outputPath).Length / size;
            log((sha256 ? "SHA256" : "MD5") + " 索引完成: " + count.ToString("N0") + " 条，文件 " + Util.FormatBytes(new FileInfo(outputPath).Length));
            CleanupMergeTemps(chunkDir);
        }

        private static string DoneFile(string chunkDir, string key)
        {
            return Path.Combine(chunkDir, key + ".done");
        }

        private static bool MakeSourceChunks(string source, bool sha256, string chunkDir, string key, bool force, Action<string> log, out List<string> chunks)
        {
            chunks = new List<string>();
            FileInfo fi = new FileInfo(source);
            string done = DoneFile(chunkDir, key);
            string stamp = fi.Length + "|" + fi.LastWriteTimeUtc.Ticks + "|" + (sha256 ? "s" : "m");
            if (!force && File.Exists(done))
            {
                string[] meta = File.ReadAllLines(done);
                if (meta.Length >= 2 && meta[0] == stamp)
                {
                    int count;
                    if (int.TryParse(meta[1], out count))
                    {
                        bool ok = true;
                        for (int i = 0; i < count; i++)
                        {
                            string c = Path.Combine(chunkDir, key + "_" + i.ToString("00000") + ".chunk");
                            if (!File.Exists(c)) { ok = false; break; }
                            chunks.Add(c);
                        }
                        if (ok) return chunks.Count > 0;
                        chunks.Clear();
                    }
                }
            }
            foreach (string old in Directory.GetFiles(chunkDir, key + "_*.chunk"))
            {
                try { File.Delete(old); } catch { }
            }
            int size = sha256 ? 32 : 16;
            const int BatchLimit = 1500000;
            List<Rec> batch = new List<Rec>(Math.Min(BatchLimit, 200000));
            int chunkNo = 0;
            using (FileStream fs = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            using (StreamReader reader = new StreamReader(fs, Encoding.ASCII, false, 1 << 20))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Length < 32 || line[0] == '#') continue;
                    // Fast path for plain hash lines.
                    string tok = null;
                    if ((line.Length == 32 && Util.IsHex32(line)) || (line.Length == 64 && Util.IsHex64(line)))
                    {
                        tok = line;
                    }
                    else
                    {
                        Match m = HexToken.Match(line);
                        if (!m.Success) continue;
                        tok = m.Value;
                    }
                    if ((!sha256 && tok.Length != 32) || (sha256 && tok.Length != 64)) continue;
                    Rec r = ParseRec(tok);
                    batch.Add(r);
                    if (batch.Count >= BatchLimit)
                    {
                        chunkNo = FlushChunk(batch, chunkDir, key, chunkNo, size);
                        batch.Clear();
                    }
                }
            }
            if (batch.Count > 0) chunkNo = FlushChunk(batch, chunkDir, key, chunkNo, size);
            for (int i = 0; i < chunkNo; i++) chunks.Add(Path.Combine(chunkDir, key + "_" + i.ToString("00000") + ".chunk"));
            File.WriteAllText(done, stamp + Environment.NewLine + chunkNo + Environment.NewLine, Encoding.ASCII);
            return chunks.Count > 0;
        }

        private static int FlushChunk(List<Rec> batch, string chunkDir, string key, int chunkNo, int size)
        {
            Rec[] arr = batch.ToArray();
            Array.Sort(arr, new RecComparer());
            string path = Path.Combine(chunkDir, key + "_" + chunkNo.ToString("00000") + ".chunk");
            using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
            using (BinaryWriter bw = new BinaryWriter(fs))
            {
                Rec prev = new Rec();
                bool hasPrev = false;
                for (int i = 0; i < arr.Length; i++)
                {
                    Rec r = arr[i];
                    if (hasPrev && r.A == prev.A && r.B == prev.B && r.C == prev.C && r.D == prev.D) continue;
                    WriteRec(bw, r, size);
                    prev = r;
                    hasPrev = true;
                }
            }
            return chunkNo + 1;
        }

        private static Rec ParseRec(string hex)
        {
            Rec r = new Rec();
            r.A = Convert.ToUInt64(hex.Substring(0, 16), 16);
            r.B = Convert.ToUInt64(hex.Substring(16, 16), 16);
            if (hex.Length == 64)
            {
                r.C = Convert.ToUInt64(hex.Substring(32, 16), 16);
                r.D = Convert.ToUInt64(hex.Substring(48, 16), 16);
            }
            return r;
        }

        private static void WriteRec(BinaryWriter bw, Rec r, int size)
        {
            WriteU64(bw, r.A);
            WriteU64(bw, r.B);
            if (size == 32)
            {
                WriteU64(bw, r.C);
                WriteU64(bw, r.D);
            }
        }

        private static void WriteU64(BinaryWriter bw, ulong v)
        {
            bw.Write((byte)(v >> 56));
            bw.Write((byte)(v >> 48));
            bw.Write((byte)(v >> 40));
            bw.Write((byte)(v >> 32));
            bw.Write((byte)(v >> 24));
            bw.Write((byte)(v >> 16));
            bw.Write((byte)(v >> 8));
            bw.Write((byte)v);
        }

        private static void MergeWithFanIn(List<string> inputs, string output, int hashSize, int fanIn, string chunkDir, Action<string> log)
        {
            List<string> current = new List<string>(inputs);
            int level = 0;
            while (current.Count > fanIn)
            {
                List<string> next = new List<string>();
                int groupNo = 0;
                for (int i = 0; i < current.Count; i += fanIn)
                {
                    List<string> group = current.GetRange(i, Math.Min(fanIn, current.Count - i));
                    string mid = Path.Combine(chunkDir, "merge_L" + level + "_G" + groupNo + ".bin");
                    MergeGroup(group, mid, hashSize);
                    next.Add(mid);
                    groupNo++;
                }
                log("归并层 " + level + ": " + current.Count + " -> " + next.Count + " 个中间文件");
                current = next;
                level++;
            }
            MergeGroup(current, output, hashSize);
        }

        private sealed class ChunkReader : IDisposable
        {
            private readonly FileStream _fs;
            private readonly int _hashSize;
            private readonly byte[] _buf;
            private int _pos, _len;

            public ChunkReader(string path, int hashSize)
            {
                _hashSize = hashSize;
                _fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
                _buf = new byte[Math.Max(hashSize * 4096, 1 << 16)];
            }

            public bool ReadHash(byte[] dest)
            {
                if (_len - _pos < _hashSize)
                {
                    int remain = _len - _pos;
                    if (remain > 0) Buffer.BlockCopy(_buf, _pos, _buf, 0, remain);
                    _len = remain;
                    _pos = 0;
                    while (_len < _hashSize)
                    {
                        int read = _fs.Read(_buf, _len, _buf.Length - _len);
                        if (read <= 0) return false;
                        _len += read;
                    }
                }
                Buffer.BlockCopy(_buf, _pos, dest, 0, _hashSize);
                _pos += _hashSize;
                return true;
            }

            public void Dispose() { _fs.Dispose(); }
        }

        private sealed class HeapItem
        {
            public byte[] Key;
            public int ReaderIndex;
        }

        private static int CompareKeys(byte[] a, byte[] b, int size)
        {
            for (int i = 0; i < size; i++)
            {
                int d = a[i] - b[i];
                if (d != 0) return d;
            }
            return 0;
        }

        private static void MergeGroup(List<string> inputs, string output, int hashSize)
        {
            List<ChunkReader> readers = new List<ChunkReader>();
            List<HeapItem> heap = new List<HeapItem>();
            FileStream outFs = null;
            try
            {
                foreach (string input in inputs)
                {
                    ChunkReader r = new ChunkReader(input, hashSize);
                    byte[] key = new byte[hashSize];
                    if (r.ReadHash(key))
                    {
                        readers.Add(r);
                        HeapItem item = new HeapItem();
                        item.Key = key;
                        item.ReaderIndex = readers.Count - 1;
                        heap.Add(item);
                    }
                    else r.Dispose();
                }
                // Heapify
                for (int i = heap.Count / 2 - 1; i >= 0; i--) SiftDown(heap, i, hashSize);
                outFs = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);
                byte[] prev = new byte[hashSize];
                bool hasPrev = false;
                while (heap.Count > 0)
                {
                    HeapItem top = heap[0];
                    byte[] key = top.Key;
                    if (!hasPrev || CompareKeys(prev, key, hashSize) != 0)
                    {
                        outFs.Write(key, 0, hashSize);
                        Buffer.BlockCopy(key, 0, prev, 0, hashSize);
                        hasPrev = true;
                    }
                    ChunkReader reader = readers[top.ReaderIndex];
                    if (!reader.ReadHash(top.Key))
                    {
                        int last = heap.Count - 1;
                        heap[0] = heap[last];
                        heap.RemoveAt(last);
                    }
                    if (heap.Count > 0) SiftDown(heap, 0, hashSize);
                }
            }
            finally
            {
                if (outFs != null) outFs.Dispose();
                foreach (ChunkReader r in readers) { try { r.Dispose(); } catch { } }
            }
        }

        private static void SiftDown(List<HeapItem> heap, int idx, int size)
        {
            int n = heap.Count;
            while (true)
            {
                int left = idx * 2 + 1;
                if (left >= n) break;
                int smallest = left;
                int right = left + 1;
                if (right < n && CompareKeys(heap[right].Key, heap[left].Key, size) < 0) smallest = right;
                if (CompareKeys(heap[smallest].Key, heap[idx].Key, size) < 0)
                {
                    HeapItem tmp = heap[idx];
                    heap[idx] = heap[smallest];
                    heap[smallest] = tmp;
                    idx = smallest;
                }
                else break;
            }
        }

        private static void CleanupMergeTemps(string chunkDir)
        {
            try
            {
                foreach (string f in Directory.GetFiles(chunkDir, "merge_*.bin"))
                {
                    try { File.Delete(f); } catch { }
                }
            }
            catch { }
        }
    }

    /// <summary>Streams a ClamAV .cvd file (512-byte header + gzip tar) and extracts hash lines
    /// from .hdb/.hsb/.mdb/.msb entries into two plain-text hash lists.</summary>
    public static class CvdExtractor
    {
        private sealed class LimitedStream : Stream
        {
            private readonly Stream _inner;
            private long _remaining;
            public LimitedStream(Stream inner, long length) { _inner = inner; _remaining = length; }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { return _remaining; } }
            public override long Position { get { return 0; } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_remaining <= 0) return 0;
                int want = (int)Math.Min(count, _remaining);
                int got = _inner.Read(buffer, offset, want);
                if (got > 0) _remaining -= got;
                return got;
            }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        public static void Extract(string cvdPath, string md5Out, string shaOut, Action<string> log)
        {
            if (!File.Exists(cvdPath)) { log("CVD 不存在，跳过: " + cvdPath); return; }
            using (FileStream md5Fs = new FileStream(md5Out, FileMode.Create, FileAccess.Write, FileShare.Read))
            using (StreamWriter md5W = new StreamWriter(md5Fs, Encoding.ASCII, 1 << 20))
            using (FileStream shaFs = new FileStream(shaOut, FileMode.Create, FileAccess.Write, FileShare.Read))
            using (StreamWriter shaW = new StreamWriter(shaFs, Encoding.ASCII, 1 << 20))
            {
                ExtractInternal(cvdPath, md5W, shaW);
            }
            log("已提取 ClamAV 哈希: " + Path.GetFileName(cvdPath));
        }

        private static void ExtractInternal(string cvdPath, TextWriter md5W, TextWriter shaW)
        {
            using (FileStream fs = new FileStream(cvdPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20))
            {
                if (fs.Length < 513) return;
                fs.Seek(512, SeekOrigin.Begin);
                using (GZipStream gz = new GZipStream(fs, CompressionMode.Decompress))
                {
                    byte[] header = new byte[512];
                    while (true)
                    {
                        if (!ReadExact(gz, header, 512)) break;
                        bool allZero = true;
                        for (int i = 0; i < 512; i++) { if (header[i] != 0) { allZero = false; break; } }
                        if (allZero) break;
                        string name = ReadCString(header, 0, 100);
                        string prefix = ReadCString(header, 345, 155);
                        if (prefix.Length > 0) name = prefix + "/" + name;
                        long size = ParseOctal(header, 124, 12);
                        char type = (char)header[156];
                        bool isFile = (type == '0' || type == '\0');
                        string baseName = name;
                        int slash = baseName.LastIndexOf('/');
                        if (slash >= 0) baseName = baseName.Substring(slash + 1);
                        string lower = baseName.ToLowerInvariant();
                        bool want = isFile && (lower.EndsWith(".hdb") || lower.EndsWith(".hsb") || lower.EndsWith(".mdb") || lower.EndsWith(".msb"));
                        if (want)
                        {
                            using (LimitedStream ls = new LimitedStream(gz, size))
                            using (StreamReader sr = new StreamReader(ls, Encoding.ASCII, false, 1 << 16, false))
                            {
                                string line;
                                while ((line = sr.ReadLine()) != null)
                                {
                                    if (line.Length == 0 || line[0] == '#') continue;
                                    string hash = ExtractHashFromSignatureLine(line);
                                    if (hash == null) continue;
                                    if (hash.Length == 32) { md5W.Write(hash); md5W.Write('\n'); }
                                    else if (hash.Length == 64) { shaW.Write(hash); shaW.Write('\n'); }
                                }
                            }
                            long pad = (512 - (size % 512)) % 512;
                            if (pad > 0) SkipBytes(gz, pad);
                        }
                        else
                        {
                            long skip = size + ((512 - (size % 512)) % 512);
                            SkipBytes(gz, skip);
                        }
                    }
                }
            }
        }

        private static string ExtractHashFromSignatureLine(string line)
        {
            string[] parts = line.Split(':');
            if (parts.Length < 2) return null;
            for (int i = 0; i < Math.Min(parts.Length, 3); i++)
            {
                string p = parts[i].Trim();
                if (Util.IsHash(p)) return p.ToLowerInvariant();
            }
            return null;
        }

        private static bool ReadExact(Stream s, byte[] buf, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, got, count - got);
                if (n <= 0) return false;
                got += n;
            }
            return true;
        }

        private static void SkipBytes(Stream s, long count)
        {
            byte[] buf = new byte[8192];
            while (count > 0)
            {
                int want = (int)Math.Min(buf.Length, count);
                int n = s.Read(buf, 0, want);
                if (n <= 0) return;
                count -= n;
            }
        }

        private static string ReadCString(byte[] buf, int offset, int max)
        {
            int end = offset;
            int limit = offset + max;
            while (end < limit && buf[end] != 0) end++;
            return Encoding.ASCII.GetString(buf, offset, end - offset);
        }

        private static long ParseOctal(byte[] buf, int offset, int len)
        {
            string s = Encoding.ASCII.GetString(buf, offset, len).Trim('\0', ' ');
            if (s.Length == 0) return 0;
            long v = 0;
            foreach (char c in s)
            {
                if (c < '0' || c > '7') break;
                v = (v << 3) + (c - '0');
            }
            return v;
        }
    }
}
