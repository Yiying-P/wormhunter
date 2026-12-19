using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;

namespace WormHunter
{
    /// <summary>
    /// Offline Authenticode verification through WinVerifyTrust. Results are cached by
    /// path + size + mtime so repeated scans do not revalidate the same binary.
    /// </summary>
    public static class Authenticode
    {
        private static readonly ConcurrentDictionary<string, bool> Cache = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        public static bool IsValid(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists || fi.Length == 0) return false;
                string key = fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
                bool cached;
                if (Cache.TryGetValue(key, out cached)) return cached;
                bool result = Verify(fi.FullName);
                if (Cache.Count > 20000) Cache.Clear();
                Cache[key] = result;
                return result;
            }
            catch { return false; }
        }

        private static bool Verify(string path)
        {
            IntPtr pPath = IntPtr.Zero, pFile = IntPtr.Zero, pData = IntPtr.Zero;
            try
            {
                pPath = Marshal.StringToHGlobalUni(path);
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO();
                fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fileInfo.pcwszFilePath = pPath;
                pFile = Marshal.AllocHGlobal((int)fileInfo.cbStruct);
                Marshal.StructureToPtr(fileInfo, pFile, false);

                WINTRUST_DATA data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.dwUIChoice = 2;             // WTD_UI_NONE
                data.fdwRevocationChecks = 0;    // WTD_REVOKE_NONE
                data.dwUnionChoice = 1;          // WTD_CHOICE_FILE
                data.pFile = pFile;
                data.dwStateAction = 0;          // WTD_STATEACTION_IGNORE
                data.dwProvFlags = 0x10 | 0x1000; // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
                pData = Marshal.AllocHGlobal((int)data.cbStruct);
                Marshal.StructureToPtr(data, pData, false);

                Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                int hr = WinVerifyTrust(IntPtr.Zero, action, pData);
                return hr == 0;
            }
            catch { return false; }
            finally
            {
                if (pData != IntPtr.Zero) Marshal.FreeHGlobal(pData);
                if (pFile != IntPtr.Zero) Marshal.FreeHGlobal(pFile);
                if (pPath != IntPtr.Zero) Marshal.FreeHGlobal(pPath);
            }
        }
    }
}
