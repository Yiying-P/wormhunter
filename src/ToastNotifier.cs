using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace WormHunter
{
    /// <summary>
    /// Windows 10/11 Action Center toast notifications for an unpackaged Win32 app.
    /// A Start Menu shortcut carrying System.AppUserModel.ID is created once, then
    /// Windows.UI.Notifications is invoked through WinRT reflection so no Windows SDK
    /// reference is needed at build time. Falls back to NotifyIcon balloons in MainForm.
    /// </summary>
    public static class WindowsToast
    {
        public const string AppId = "WormHunter.WormRemover";
        public const string DisplayName = "WormHunter 蠕虫专杀";
        private static bool _shortcutReady = false;
        private static readonly object Sync = new object();
        public static string LastError = "";

        // ---------------- COM interop for the Start Menu shortcut ----------------

        [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
        private class ShellLink { }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cch, IntPtr pfd, uint fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cch);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cch);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cch);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cch, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
            void Resolve(IntPtr hwnd, uint fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct PROPERTYKEY
        {
            public Guid fmtid;
            public uint pid;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct PROPVARIANT
        {
            [FieldOffset(0)] public ushort vt;
            [FieldOffset(8)] public IntPtr ptr;
        }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
        private interface IPropertyStore
        {
            void GetCount(out uint cProps);
            void GetAt(uint iProp, out PROPERTYKEY pkey);
            void GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
            void SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
            void Commit();
        }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("0000010b-0000-0000-C000-000000000046")]
        private interface IPersistFile
        {
            void GetClassID(out Guid pClassID);
            [PreserveSig] int IsDirty();
            void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
            void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
            void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
            void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
        }

        public static bool EnsureShortcut()
        {
            lock (Sync)
            {
                if (_shortcutReady) return true;
                try
                {
                    string exe = ApplicationPath();
                    if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) { LastError = "找不到当前程序路径"; return false; }
                    string programs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs");
                    Directory.CreateDirectory(programs);
                    string lnk = Path.Combine(programs, "WormHunter.lnk");

                    IShellLinkW link = (IShellLinkW)new ShellLink();
                    link.SetPath(exe);
                    link.SetArguments("");
                    link.SetDescription(DisplayName);
                    link.SetIconLocation(exe, 0);
                    link.SetWorkingDirectory(Path.GetDirectoryName(exe));

                    PROPERTYKEY key = new PROPERTYKEY();
                    key.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
                    key.pid = 5; // PKEY_AppUserModel_ID
                    PROPVARIANT pv = new PROPVARIANT();
                    pv.vt = 31; // VT_LPWSTR
                    pv.ptr = Marshal.StringToCoTaskMemUni(AppId);
                    try
                    {
                        IPropertyStore store = (IPropertyStore)link;
                        store.SetValue(ref key, ref pv);
                        store.Commit();
                    }
                    finally
                    {
                        Marshal.FreeCoTaskMem(pv.ptr);
                    }
                    ((IPersistFile)link).Save(lnk, true);
                    Marshal.FinalReleaseComObject(link);

                    using (RegistryKey rk = Registry.CurrentUser.CreateSubKey(@"Software\Classes\AppUserModelId\" + AppId))
                    {
                        if (rk != null)
                        {
                            rk.SetValue("DisplayName", DisplayName, RegistryValueKind.String);
                            rk.SetValue("ShowInSettings", 1, RegistryValueKind.DWord);
                        }
                    }
                    _shortcutReady = true;
                    return true;
                }
                catch (Exception ex)
                {
                    LastError = ex.Message;
                    return false;
                }
            }
        }

        private static string ApplicationPath()
        {
            try
            {
                return ProcessPath();
            }
            catch { return ""; }
        }

        private static string ProcessPath()
        {
            using (System.Diagnostics.Process p = System.Diagnostics.Process.GetCurrentProcess())
                return p.MainModule.FileName;
        }

        public static bool Show(string title, string body)
        {
            try
            {
                if (!_shortcutReady && !EnsureShortcut())
                {
                    // Still try: some Windows builds allow toasts for a registered AppUserModelId.
                }
                string xml = BuildXml(title, body);
                Type mgr = Type.GetType("Windows.UI.Notifications.ToastNotificationManager, Windows, ContentType=WindowsRuntime");
                Type xmlType = Type.GetType("Windows.Data.Xml.Dom.XmlDocument, Windows, ContentType=WindowsRuntime");
                Type toastType = Type.GetType("Windows.UI.Notifications.ToastNotification, Windows, ContentType=WindowsRuntime");
                if (mgr == null || xmlType == null || toastType == null)
                {
                    LastError = "WinRT toast types unavailable";
                    return false;
                }
                MethodInfo create = mgr.GetMethod("CreateToastNotifier", new Type[] { typeof(string) });
                if (create == null) { LastError = "CreateToastNotifier not found"; return false; }
                object notifier = create.Invoke(null, new object[] { AppId });

                object xmlDoc = Activator.CreateInstance(xmlType);
                MethodInfo load = null;
                foreach (MethodInfo mi in xmlType.GetMethods())
                {
                    if (mi.Name == "LoadXml" && mi.GetParameters().Length == 1) { load = mi; break; }
                }
                if (load == null) { LastError = "XmlDocument.LoadXml not found"; return false; }
                load.Invoke(xmlDoc, new object[] { xml });

                object toast = Activator.CreateInstance(toastType, new object[] { xmlDoc });
                MethodInfo show = null;
                foreach (MethodInfo mi in notifier.GetType().GetMethods())
                {
                    if (mi.Name == "Show" && mi.GetParameters().Length == 1) { show = mi; break; }
                }
                if (show == null) { LastError = "ToastNotifier.Show not found"; return false; }
                show.Invoke(notifier, new object[] { toast });
                return true;
            }
            catch (Exception ex)
            {
                Exception inner = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                LastError = inner.Message;
                return false;
            }
        }

        private static string BuildXml(string title, string body)
        {
            if (title == null) title = DisplayName;
            if (body == null) body = "";
            if (title.Length > 120) title = title.Substring(0, 120);
            if (body.Length > 520) body = body.Substring(0, 517) + "...";
            StringBuilder sb = new StringBuilder();
            sb.Append("<toast duration=\"long\"><visual><binding template=\"ToastGeneric\">");
            sb.Append("<text>").Append(SecurityElement.Escape(title)).Append("</text>");
            sb.Append("<text>").Append(SecurityElement.Escape(body)).Append("</text>");
            sb.Append("</binding></visual></toast>");
            return sb.ToString();
        }
    }
}
