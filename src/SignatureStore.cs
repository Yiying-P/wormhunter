using System;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Text;
using System.Text.RegularExpressions;

namespace WormHunter
{
    /// <summary>
    /// Sorted, fixed-width raw hash file with binary search. Small files are kept in memory,
    /// large files are memory-mapped so a multi-hundred-MB signature index does not inflate
    /// the managed heap.
    /// </summary>
    public sealed unsafe class SortedHashIndex : IDisposable
    {
        private readonly string _path;
        private readonly int _hashSize;
        private byte[] _managed;
        private FileStream _mapStream;
        private MemoryMappedFile _mmf;
        private MemoryMappedViewAccessor _view;
        private byte* _viewBase;
        private byte* _ptr;
        private long _count;
        private const long InMemoryThreshold = 128L * 1024 * 1024;

        public long Count { get { return _count; } }
        public string PathOnDisk { get { return _path; } }
        public bool Exists { get { return _count > 0; } }

        public SortedHashIndex(string path, int hashSize)
        {
            _path = path;
            _hashSize = hashSize;
            if (!File.Exists(path)) return;
            long len = new FileInfo(path).Length;
            if (len == 0) return;
            if (len % hashSize != 0)
                throw new InvalidDataException("Hash index is corrupt (size is not a multiple of " + hashSize + "): " + path);
            _count = len / hashSize;
            if (len <= InMemoryThreshold)
            {
                _managed = File.ReadAllBytes(path);
                _count = _managed.Length / hashSize;
            }
            else
            {
                // FileShare.Delete lets a running GUI keep its current mapping while an update
                // (from this or another instance) atomically replaces md5.bin on disk.
                _mapStream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                _mmf = MemoryMappedFile.CreateFromFile(_mapStream, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true);
                _view = _mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
                _view.SafeMemoryMappedViewHandle.AcquirePointer(ref _viewBase);
                _ptr = _viewBase + _view.PointerOffset;
            }
        }

        private int CompareAt(long index, byte[] hash)
        {
            long off = index * _hashSize;
            if (_managed != null)
            {
                int o = (int)off;
                for (int i = 0; i < _hashSize; i++)
                {
                    int d = _managed[o + i] - hash[i];
                    if (d != 0) return d;
                }
                return 0;
            }
            else
            {
                byte* p = _ptr + off;
                for (int i = 0; i < _hashSize; i++)
                {
                    int d = p[i] - hash[i];
                    if (d != 0) return d;
                }
                return 0;
            }
        }

        public bool Contains(byte[] hash)
        {
            if (hash == null || hash.Length != _hashSize || _count == 0) return false;
            long lo = 0, hi = _count - 1;
            while (lo <= hi)
            {
                long mid = lo + ((hi - lo) >> 1);
                int cmp = CompareAt(mid, hash);
                if (cmp == 0) return true;
                if (cmp < 0) lo = mid + 1;
                else hi = mid - 1;
            }
            return false;
        }

        public void Dispose()
        {
            if (_ptr != null)
            {
                try { _view.SafeMemoryMappedViewHandle.ReleasePointer(); } catch { }
                _ptr = null;
                _viewBase = null;
            }
            if (_view != null) { try { _view.Dispose(); } catch { } _view = null; }
            if (_mmf != null) { try { _mmf.Dispose(); } catch { } _mmf = null; }
            if (_mapStream != null) { try { _mapStream.Dispose(); } catch { } _mapStream = null; }
            _managed = null;
            _count = 0;
        }
    }

    public sealed class SignatureMatch
    {
        public bool Found;
        public string Source;   // ClamAV / VirusShare / Custom / Unknown
        public string Kind;     // md5 / sha256
    }

    public sealed class SignatureDatabase : IDisposable
    {
        private readonly SortedHashIndex _md5;
        private readonly SortedHashIndex _sha256;
        private readonly Dictionary<string, string> _customMd5 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _customSha256 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly Regex HashRegex = new Regex(@"[0-9a-fA-F]{32,64}", RegexOptions.Compiled);

        public long Md5Count { get { return _md5 == null ? 0 : _md5.Count; } }
        public long Sha256Count { get { return _sha256 == null ? 0 : _sha256.Count; } }
        public long TotalCount { get { return Md5Count + Sha256Count + _customMd5.Count + _customSha256.Count; } }
        public bool HasAny { get { return TotalCount > 0; } }

        public SignatureDatabase(RuntimePaths paths)
        {
            _md5 = new SortedHashIndex(paths.Md5Bin, 16);
            _sha256 = new SortedHashIndex(paths.Sha256Bin, 32);
            LoadCustom(paths.CustomFile);
        }

        private void LoadCustom(string file)
        {
            if (!File.Exists(file)) return;
            foreach (string raw in File.ReadLines(file))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                Match m = HashRegex.Match(line);
                if (!m.Success) continue;
                string hash = m.Value.ToLowerInvariant();
                string name = line.Replace(m.Value, "").Trim(' ', '\t', ',', ':', '|', '-');
                if (name.Length == 0) name = "Custom.Signature";
                if (hash.Length == 32) _customMd5[hash] = "Custom:" + name;
                else if (hash.Length == 64) _customSha256[hash] = "Custom:" + name;
            }
        }

        public SignatureMatch Match(string md5Hex, string sha256Hex)
        {
            SignatureMatch result = new SignatureMatch();
            if (!string.IsNullOrEmpty(md5Hex) && md5Hex.Length == 32)
            {
                string m = md5Hex.ToLowerInvariant();
                string customName;
                if (_customMd5.TryGetValue(m, out customName))
                {
                    result.Found = true; result.Kind = "md5"; result.Source = customName; return result;
                }
                if (_md5 != null && _md5.Contains(Util.FromHex(m)))
                {
                    result.Found = true; result.Kind = "md5"; result.Source = "ClamAV/VirusShare Hash DB"; return result;
                }
            }
            if (!string.IsNullOrEmpty(sha256Hex) && sha256Hex.Length == 64)
            {
                string s = sha256Hex.ToLowerInvariant();
                string customName;
                if (_customSha256.TryGetValue(s, out customName))
                {
                    result.Found = true; result.Kind = "sha256"; result.Source = customName; return result;
                }
                if (_sha256 != null && _sha256.Contains(Util.FromHex(s)))
                {
                    result.Found = true; result.Kind = "sha256"; result.Source = "ClamAV/VirusShare Hash DB"; return result;
                }
            }
            return result;
        }

        public void Dispose()
        {
            if (_md5 != null) _md5.Dispose();
            if (_sha256 != null) _sha256.Dispose();
        }
    }
}
