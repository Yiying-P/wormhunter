using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace WormHunter
{
    public static class GuiProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try { Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException); } catch { }
            bool minimized = false;
            if (args != null)
            {
                foreach (string a in args)
                    if (string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase)) minimized = true;
            }
            bool createdNew;
            using (Mutex single = new Mutex(true, "Local\\WormHunter_SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show("WormHunter 已在运行。\n请从系统托盘双击图标打开主界面，不要重复启动多个窗口。",
                        "WormHunter 蠕虫专杀", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }
                Application.Run(new MainForm(minimized));
            }
            return 0;
        }
    }

    internal sealed class ToastItem
    {
        public string Title;
        public string Body;
        public ToolTipIcon Icon;
    }

    public sealed class MainForm : Form
    {
        private static readonly Color Bg = Color.FromArgb(11, 18, 32);
        private static readonly Color HeaderBg = Color.FromArgb(17, 28, 49);
        private static readonly Color Card = Color.FromArgb(22, 34, 58);
        private static readonly Color Card2 = Color.FromArgb(30, 41, 59);
        private static readonly Color TextColor = Color.FromArgb(226, 232, 240);
        private static readonly Color Muted = Color.FromArgb(148, 163, 184);
        private static readonly Color Accent = Color.FromArgb(34, 197, 94);
        private static readonly Color Blue = Color.FromArgb(37, 99, 235);
        private static readonly Color Red = Color.FromArgb(220, 38, 38);
        private static readonly Color Amber = Color.FromArgb(245, 158, 11);

        private readonly RuntimePaths _paths;
        private readonly AppSettings _settings;
        private readonly bool _startMinimized;
        private SignatureDatabase _db;
        private readonly ReaderWriterLockSlim _dbLock = new ReaderWriterLockSlim();

        private Label _lblDbHeader;
        private Label _lblScanned;
        private Label _lblThreats;
        private Label _lblCleaned;
        private Label _lblSigCount;
        private Label _lblStatus;
        private Label _lblLastUpdate;
        private ProgressBar _progress;
        private TabControl _tabs;
        private TabPage _tabLive;
        private TabPage _tabQuarantine;
        private TabPage _tabSettings;
        private ListView _lvLive;
        private ListView _lvQuarantine;
        private Button _btnQuick, _btnFull, _btnClean, _btnUpdate, _btnStop, _btnRefreshQ, _btnRestoreAll, _btnUpdateNow;
        private Button _btnRestoreSelected, _btnSaveSettings, _btnOpenData;
        private CheckBox _chkRealtime, _chkAutoQuarantine, _chkHashOnly, _chkMinimize, _chkAutoStart;
        private ComboBox _cmbUpdate;

        private NotifyIcon _tray;
        private readonly Queue<ToastItem> _toastQueue = new Queue<ToastItem>();
        private System.Windows.Forms.Timer _toastTimer;
        private System.Windows.Forms.Timer _uiTimer;
        private System.Windows.Forms.Timer _autoUpdateTimer;
        private System.Windows.Forms.Timer _realtimeTimer;

        private readonly Dictionary<Detection, ListViewItem> _detectionRows = new Dictionary<Detection, ListViewItem>();
        private bool _exiting = false;
        private bool _scanRunning = false;
        private bool _manualScanActive = false;
        private bool _updateRunning = false;
        private bool _busy = false;
        private Scanner _currentScanner;
        private ScanReport _lastManualReport;
        private int _cleanedDisplayCount = 0;

        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly ConcurrentDictionary<string, DateTime> _pendingFiles = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private int _realtimeScanRunning = 0;

        public MainForm(bool startMinimized)
        {
            _startMinimized = startMinimized;
            _paths = RuntimePaths.Resolve(null);
            _paths.EnsureDirectories();
            _settings = AppSettings.Load(_paths);

            this.Text = "WormHunter 蠕虫专杀";
            this.ClientSize = new Size(1160, 740);
            this.MinimumSize = new Size(980, 640);
            this.BackColor = Bg;
            this.ForeColor = TextColor;
            this.Font = new Font("Microsoft YaHei UI", 9F);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Icon = LoadAppIcon();
            this.DoubleBuffered = true;

            BuildUi();
            try { WindowsToast.EnsureShortcut(); } catch { }
            LoadDatabase();
            BuildTray();
            LoadSettingsToUi();
            RefreshQuarantineList();

            _toastTimer = new System.Windows.Forms.Timer();
            _toastTimer.Interval = 2200;
            _toastTimer.Tick += ToastTimer_Tick;

            _uiTimer = new System.Windows.Forms.Timer();
            _uiTimer.Interval = 500;
            _uiTimer.Tick += UiTimer_Tick;
            _uiTimer.Start();

            _autoUpdateTimer = new System.Windows.Forms.Timer();
            _autoUpdateTimer.Interval = 300000;
            _autoUpdateTimer.Tick += delegate { CheckAutoUpdate(false); };
            _autoUpdateTimer.Start();

            _realtimeTimer = new System.Windows.Forms.Timer();
            _realtimeTimer.Interval = 1000;
            _realtimeTimer.Tick += RealtimeTimer_Tick;
            _realtimeTimer.Start();
            SetupRealtimeWatchers();

            this.Shown += MainForm_Shown;
            this.FormClosing += MainForm_FormClosing;
            this.FormClosed += MainForm_FormClosed;
        }

        private static Icon LoadAppIcon()
        {
            try
            {
                Icon icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (icon != null) return icon;
            }
            catch { }
            return SystemIcons.Shield;
        }

        // ------------------------------------------------------------------ UI

        private void BuildUi()
        {
            // Header
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 78;
            header.BackColor = HeaderBg;
            header.Padding = new Padding(22, 10, 22, 8);
            Label title = new Label();
            title.Text = "WormHunter 蠕虫专杀";
            title.Font = new Font("Microsoft YaHei UI", 19F, FontStyle.Bold);
            title.ForeColor = Color.White;
            title.AutoSize = true;
            title.Location = new Point(22, 10);
            Label sub = new Label();
            sub.Text = "实时查杀 · 隔离恢复 · Windows 通知 · 自动更新病毒库";
            sub.Font = new Font("Microsoft YaHei UI", 9F);
            sub.ForeColor = Muted;
            sub.AutoSize = true;
            sub.Location = new Point(25, 48);
            _lblDbHeader = new Label();
            _lblDbHeader.Text = "病毒库加载中...";
            _lblDbHeader.ForeColor = Muted;
            _lblDbHeader.TextAlign = ContentAlignment.MiddleRight;
            _lblDbHeader.Dock = DockStyle.Right;
            _lblDbHeader.Width = 430;
            _lblDbHeader.Font = new Font("Microsoft YaHei UI", 9F);
            header.Controls.Add(_lblDbHeader);
            header.Controls.Add(sub);
            header.Controls.Add(title);

            // Toolbar
            FlowLayoutPanel toolbar = new FlowLayoutPanel();
            toolbar.Dock = DockStyle.Top;
            toolbar.Height = 58;
            toolbar.BackColor = Color.FromArgb(15, 26, 46);
            toolbar.Padding = new Padding(14, 8, 14, 8);
            toolbar.WrapContents = false;
            _btnQuick = MakeButton("快速扫描", Accent, Color.FromArgb(6, 78, 59), 112, delegate { StartManualScan(true, false); });
            _btnFull = MakeButton("全盘扫描", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 112, delegate { StartManualScan(false, false); });
            _btnClean = MakeButton("查杀清理", Red, Color.FromArgb(127, 29, 29), 112, delegate { StartManualScan(true, true); });
            _btnUpdate = MakeButton("更新病毒库", Blue, Color.FromArgb(30, 64, 175), 122, delegate { StartUpdate(true); });
            _btnStop = MakeButton("停止", Color.FromArgb(71, 85, 105), Color.FromArgb(51, 65, 85), 78, delegate { StopScan(); });
            _btnStop.Enabled = false;
            _btnRefreshQ = MakeButton("刷新隔离区", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 110, delegate { RefreshQuarantineList(); });
            _btnRestoreAll = MakeButton("恢复全部隔离", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 122, delegate { RestoreAll(); });
            toolbar.Controls.AddRange(new Control[] { _btnQuick, _btnFull, _btnClean, _btnUpdate, _btnStop, _btnRefreshQ, _btnRestoreAll });

            // Stats
            TableLayoutPanel stats = new TableLayoutPanel();
            stats.Dock = DockStyle.Top;
            stats.Height = 86;
            stats.ColumnCount = 4;
            stats.RowCount = 1;
            stats.BackColor = Bg;
            stats.Padding = new Padding(8, 4, 8, 4);
            for (int i = 0; i < 4; i++) stats.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25F));
            _lblScanned = AddStatCard(stats, 0, "已扫描文件", "0");
            _lblThreats = AddStatCard(stats, 1, "发现项（确认/可疑）", "0");
            _lblCleaned = AddStatCard(stats, 2, "已处理", "0");
            _lblSigCount = AddStatCard(stats, 3, "病毒库签名", "0");

            // Progress + status
            Panel progressPanel = new Panel();
            progressPanel.Dock = DockStyle.Top;
            progressPanel.Height = 42;
            progressPanel.BackColor = Bg;
            progressPanel.Padding = new Padding(18, 8, 18, 6);
            _progress = new ProgressBar();
            _progress.Dock = DockStyle.Left;
            _progress.Width = 300;
            _progress.Style = ProgressBarStyle.Continuous;
            _progress.Value = 0;
            _lblStatus = new Label();
            _lblStatus.Dock = DockStyle.Fill;
            _lblStatus.Text = "就绪";
            _lblStatus.ForeColor = Muted;
            _lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            _lblStatus.Padding = new Padding(14, 0, 0, 0);
            progressPanel.Controls.Add(_lblStatus);
            progressPanel.Controls.Add(_progress);

            // Tabs
            _tabs = new TabControl();
            _tabs.Dock = DockStyle.Fill;
            _tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            _tabs.ItemSize = new Size(150, 34);
            _tabs.SizeMode = TabSizeMode.Fixed;
            _tabs.Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold);
            _tabs.DrawItem += Tabs_DrawItem;

            _tabLive = new TabPage("实时动态");
            _tabLive.BackColor = Bg;
            _tabLive.Padding = new Padding(8);
            _lvLive = new ListView();
            _lvLive.Dock = DockStyle.Fill;
            _lvLive.View = View.Details;
            _lvLive.FullRowSelect = true;
            _lvLive.HideSelection = false;
            _lvLive.MultiSelect = false;
            _lvLive.BackColor = Color.FromArgb(9, 15, 27);
            _lvLive.ForeColor = TextColor;
            _lvLive.BorderStyle = BorderStyle.None;
            _lvLive.Font = new Font("Microsoft YaHei UI", 9F);
            _lvLive.Columns.Add("时间", 72);
            _lvLive.Columns.Add("级别", 58);
            _lvLive.Columns.Add("类别", 76);
            _lvLive.Columns.Add("动作", 132);
            _lvLive.Columns.Add("对象", 300);
            _lvLive.Columns.Add("规则", 190);
            _lvLive.Columns.Add("说明", 370);
            _lvLive.DoubleClick += LvLive_DoubleClick;
            ContextMenuStrip liveMenu = new ContextMenuStrip();
            liveMenu.Items.Add("复制详情", null, delegate { CopySelectedDetection(); });
            liveMenu.Items.Add("打开所在位置", null, delegate { OpenSelectedDetection(); });
            liveMenu.Items.Add(new ToolStripSeparator());
            liveMenu.Items.Add("清空列表", null, delegate { _lvLive.Items.Clear(); _detectionRows.Clear(); });
            _lvLive.ContextMenuStrip = liveMenu;
            _tabLive.Controls.Add(_lvLive);

            _tabQuarantine = new TabPage("隔离区 (0)");
            _tabQuarantine.BackColor = Bg;
            _tabQuarantine.Padding = new Padding(8);
            Panel qbar = new Panel();
            qbar.Dock = DockStyle.Top;
            qbar.Height = 48;
            qbar.BackColor = Bg;
            _btnRestoreSelected = MakeButton("恢复选中", Accent, Color.FromArgb(6, 78, 59), 108, delegate { RestoreSelected(); });
            _btnRestoreSelected.Location = new Point(0, 4);
            Button btnOpenQ = MakeButton("打开隔离目录", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 126, delegate { OpenDirectory(_paths.QuarantineDir); });
            btnOpenQ.Location = new Point(116, 4);
            Button btnRefreshQ2 = MakeButton("刷新", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 78, delegate { RefreshQuarantineList(); });
            btnRefreshQ2.Location = new Point(250, 4);
            qbar.Controls.AddRange(new Control[] { _btnRestoreSelected, btnOpenQ, btnRefreshQ2 });
            _lvQuarantine = new ListView();
            _lvQuarantine.Dock = DockStyle.Fill;
            _lvQuarantine.View = View.Details;
            _lvQuarantine.FullRowSelect = true;
            _lvQuarantine.HideSelection = false;
            _lvQuarantine.MultiSelect = false;
            _lvQuarantine.BackColor = Color.FromArgb(9, 15, 27);
            _lvQuarantine.ForeColor = TextColor;
            _lvQuarantine.BorderStyle = BorderStyle.None;
            _lvQuarantine.Font = new Font("Microsoft YaHei UI", 9F);
            _lvQuarantine.Columns.Add("隔离时间", 130);
            _lvQuarantine.Columns.Add("大小", 80);
            _lvQuarantine.Columns.Add("原路径", 500);
            _lvQuarantine.Columns.Add("查杀规则", 230);
            _lvQuarantine.Columns.Add("隔离 ID", 190);
            _tabQuarantine.Controls.Add(_lvQuarantine);
            _tabQuarantine.Controls.Add(qbar);

            _tabSettings = new TabPage("设置与病毒库");
            _tabSettings.BackColor = Bg;
            _tabSettings.Padding = new Padding(6);
            BuildSettingsTab();

            _tabs.TabPages.Add(_tabLive);
            _tabs.TabPages.Add(_tabQuarantine);
            _tabs.TabPages.Add(_tabSettings);

            this.Controls.Add(_tabs);
            this.Controls.Add(progressPanel);
            this.Controls.Add(stats);
            this.Controls.Add(toolbar);
            this.Controls.Add(header);
        }

        private static Label AddStatCard(TableLayoutPanel parent, int col, string caption, string value)
        {
            Panel card = new Panel();
            card.Dock = DockStyle.Fill;
            card.BackColor = Card;
            card.Margin = new Padding(6, 2, 6, 2);
            card.Padding = new Padding(14, 8, 10, 6);
            Label val = new Label();
            val.Text = value;
            val.Font = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
            val.ForeColor = Color.White;
            val.AutoSize = false;
            val.Dock = DockStyle.Top;
            val.Height = 32;
            val.TextAlign = ContentAlignment.MiddleLeft;
            Label cap = new Label();
            cap.Text = caption;
            cap.Font = new Font("Microsoft YaHei UI", 8.5F);
            cap.ForeColor = Muted;
            cap.AutoSize = false;
            cap.Dock = DockStyle.Fill;
            cap.TextAlign = ContentAlignment.MiddleLeft;
            card.Controls.Add(cap);
            card.Controls.Add(val);
            parent.Controls.Add(card, col, 0);
            return val;
        }

        private Button MakeButton(string text, Color back, Color hover, int width, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.Width = width;
            b.Height = 36;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = hover;
            b.BackColor = back;
            b.ForeColor = Color.White;
            b.Font = new Font("Microsoft YaHei UI", 9.2F, FontStyle.Bold);
            b.Cursor = Cursors.Hand;
            b.Margin = new Padding(4, 2, 4, 2);
            b.TabStop = false;
            if (click != null) b.Click += click;
            return b;
        }

        private CheckBox MakeCheck(string text, int x, int y)
        {
            CheckBox c = new CheckBox();
            c.Text = text;
            c.AutoSize = true;
            c.ForeColor = TextColor;
            c.BackColor = Card;
            c.FlatStyle = FlatStyle.Flat;
            c.Location = new Point(x, y);
            c.Font = new Font("Microsoft YaHei UI", 9.2F);
            return c;
        }

        private void BuildSettingsTab()
        {
            TableLayoutPanel layout = new TableLayoutPanel();
            layout.Dock = DockStyle.Top;
            layout.AutoSize = true;
            layout.ColumnCount = 1;
            layout.Padding = new Padding(18, 14, 18, 18);
            layout.BackColor = Bg;
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            // --- auto update card ---
            Panel c1 = new Panel();
            c1.Dock = DockStyle.Top;
            c1.Height = 128;
            c1.BackColor = Card;
            c1.Margin = new Padding(0, 0, 0, 12);
            Label t1 = MakeCardTitle("自动更新病毒库", 16, 10);
            Label d1 = MakeCardText("后台自动拉取 ClamAV 与 VirusShare 哈希库；已有列表会跳过，只下载新增内容。", 16, 36);
            Label l1 = MakeCardText("更新频率", 16, 72);
            _cmbUpdate = new ComboBox();
            _cmbUpdate.DropDownStyle = ComboBoxStyle.DropDownList;
            _cmbUpdate.Location = new Point(96, 68);
            _cmbUpdate.Width = 170;
            _cmbUpdate.BackColor = Card2;
            _cmbUpdate.ForeColor = TextColor;
            _cmbUpdate.FlatStyle = FlatStyle.Flat;
            _cmbUpdate.Items.AddRange(new object[] { "关闭", "每 6 小时", "每 12 小时", "每 24 小时", "每 7 天" });
            _lblLastUpdate = MakeCardText("上次更新：未知", 286, 72);
            _btnUpdateNow = MakeButton("立即更新", Blue, Color.FromArgb(30, 64, 175), 100, delegate { StartUpdate(true); });
            _btnUpdateNow.Location = new Point(640, 64);
            _btnUpdateNow.Height = 32;
            c1.Controls.AddRange(new Control[] { t1, d1, l1, _cmbUpdate, _lblLastUpdate, _btnUpdateNow });

            // --- realtime card ---
            Panel c2 = new Panel();
            c2.Dock = DockStyle.Top;
            c2.Height = 162;
            c2.BackColor = Card;
            c2.Margin = new Padding(0, 0, 0, 12);
            Label t2 = MakeCardTitle("实时防护、准确性与 Windows 通知", 16, 10);
            _chkRealtime = MakeCheck("启用实时防护（监控桌面、下载、文档、临时目录、启动项与可移动磁盘）", 16, 36);
            _chkRealtime.BackColor = Card;
            _chkAutoQuarantine = MakeCheck("自动隔离：仅对病毒库哈希确认的文件生效；启发式“可疑”项只提示、不删除", 16, 60);
            _chkAutoQuarantine.BackColor = Card;
            _chkHashOnly = MakeCheck("仅哈希模式：关闭全部启发式规则，只按病毒库哈希判断（最高准确率）", 16, 84);
            _chkHashOnly.BackColor = Card;
            Label d2 = MakeCardText("“请勿打扰”会静音通知横幅，但记录仍会进入右侧通知中心；手动扫描阶段会暂停实时检查。", 16, 116);
            d2.Font = new Font("Microsoft YaHei UI", 8F);
            c2.Controls.AddRange(new Control[] { t2, _chkRealtime, _chkAutoQuarantine, _chkHashOnly, d2 });

            // --- tray card ---
            Panel c3 = new Panel();
            c3.Dock = DockStyle.Top;
            c3.Height = 130;
            c3.BackColor = Card;
            c3.Margin = new Padding(0, 0, 0, 12);
            Label t3 = MakeCardTitle("托盘、通知与开机启动", 16, 10);
            _chkMinimize = MakeCheck("关闭窗口时最小化到系统托盘（实时防护与自动更新继续运行）", 16, 38);
            _chkMinimize.BackColor = Card;
            _chkAutoStart = MakeCheck("开机自动启动 WormHunter（当前用户，启动后最小化到托盘）", 16, 64);
            _chkAutoStart.BackColor = Card;
            _btnSaveSettings = MakeButton("保存设置", Accent, Color.FromArgb(6, 78, 59), 108, delegate { SaveSettingsFromUi(); });
            _btnSaveSettings.Location = new Point(16, 90);
            _btnSaveSettings.Height = 30;
            Button btnNotifySettings = MakeButton("打开 Windows 通知设置", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 182, delegate { OpenUri("ms-settings:notifications"); });
            btnNotifySettings.Location = new Point(136, 90);
            btnNotifySettings.Height = 30;
            c3.Controls.AddRange(new Control[] { t3, _chkMinimize, _chkAutoStart, _btnSaveSettings, btnNotifySettings });

            // --- data card ---
            Panel c4 = new Panel();
            c4.Dock = DockStyle.Top;
            c4.Height = 150;
            c4.BackColor = Card;
            c4.Margin = new Padding(0, 0, 0, 12);
            Label t4 = MakeCardTitle("数据目录与关于", 16, 10);
            Label d4 = MakeCardText("数据目录：" + _paths.DataDir, 16, 38);
            Label d4b = MakeCardText("病毒库来源：ClamAV 官方镜像哈希 + VirusShare 全量 MD5 列表 + 自定义哈希。", 16, 60);
            Label d4c = MakeCardText("WormHunter " + VersionInfo.Version + "  ·  MIT License  ·  仅用于检测与清理已知威胁/蠕虫行为。", 16, 82);
            d4c.Font = new Font("Microsoft YaHei UI", 8F);
            d4c.ForeColor = Muted;
            _btnOpenData = MakeButton("打开数据目录", Color.FromArgb(51, 65, 85), Color.FromArgb(30, 41, 59), 122, delegate { OpenDirectory(_paths.DataDir); });
            _btnOpenData.Location = new Point(16, 108);
            _btnOpenData.Height = 30;
            c4.Controls.AddRange(new Control[] { t4, d4, d4b, d4c, _btnOpenData });

            layout.Controls.Add(c1, 0, 0);
            layout.Controls.Add(c2, 0, 1);
            layout.Controls.Add(c3, 0, 2);
            layout.Controls.Add(c4, 0, 3);

            Panel scroller = new Panel();
            scroller.Dock = DockStyle.Fill;
            scroller.AutoScroll = true;
            scroller.BackColor = Bg;
            scroller.Controls.Add(layout);
            _tabSettings.Controls.Add(scroller);
        }

        private static Label MakeCardTitle(string text, int x, int y)
        {
            Label l = new Label();
            l.Text = text;
            l.Font = new Font("Microsoft YaHei UI", 10.5F, FontStyle.Bold);
            l.ForeColor = Color.White;
            l.AutoSize = true;
            l.Location = new Point(x, y);
            return l;
        }

        private static Label MakeCardText(string text, int x, int y)
        {
            Label l = new Label();
            l.Text = text;
            l.ForeColor = Muted;
            l.AutoSize = true;
            l.Location = new Point(x, y);
            return l;
        }

        private void Tabs_DrawItem(object sender, DrawItemEventArgs e)
        {
            Rectangle rect = _tabs.GetTabRect(e.Index);
            bool selected = e.Index == _tabs.SelectedIndex;
            using (SolidBrush b = new SolidBrush(selected ? Card : HeaderBg))
                e.Graphics.FillRectangle(b, rect);
            using (SolidBrush b = new SolidBrush(selected ? Accent : Muted))
            using (StringFormat sf = new StringFormat())
            {
                sf.Alignment = StringAlignment.Center;
                sf.LineAlignment = StringAlignment.Center;
                e.Graphics.DrawString(_tabs.TabPages[e.Index].Text, _tabs.Font, b, rect, sf);
            }
        }

        // ------------------------------------------------------------------ lifecycle

        private void MainForm_Shown(object sender, EventArgs e)
        {
            if (_startMinimized)
            {
                this.Hide();
                this.ShowInTaskbar = false;
                this.WindowState = FormWindowState.Minimized;
            }
            this.BeginInvoke((Action)delegate { CheckAutoUpdate(true); });
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_exiting && _settings.MinimizeToTray && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                this.Hide();
                this.ShowInTaskbar = false;
                EnqueueToast("WormHunter 仍在后台运行", "实时防护与自动更新保持开启，双击托盘图标可恢复主界面。", false);
            }
        }

        private void MainForm_FormClosed(object sender, FormClosedEventArgs e)
        {
            DisposeRuntime();
        }

        private void DisposeRuntime()
        {
            try { _uiTimer.Stop(); _autoUpdateTimer.Stop(); _realtimeTimer.Stop(); _toastTimer.Stop(); } catch { }
            DisposeWatchers();
            if (_tray != null)
            {
                try { _tray.Visible = false; _tray.Dispose(); } catch { }
                _tray = null;
            }
            try { if (_db != null) { _db.Dispose(); _db = null; } } catch { }
        }

        private void ExitApplication()
        {
            _exiting = true;
            this.Close();
        }

        private void ShowMainWindow()
        {
            this.Show();
            this.ShowInTaskbar = true;
            if (this.WindowState == FormWindowState.Minimized) this.WindowState = FormWindowState.Normal;
            this.Activate();
            this.BringToFront();
        }

        // ------------------------------------------------------------------ tray & toasts

        private void BuildTray()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("打开主界面", null, delegate { ShowMainWindow(); });
            menu.Items.Add("快速扫描", null, delegate { ShowMainWindow(); StartManualScan(true, false); });
            menu.Items.Add("查杀清理", null, delegate { ShowMainWindow(); StartManualScan(true, true); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("更新病毒库", null, delegate { StartUpdate(true); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("退出", null, delegate { ExitApplication(); });
            _tray = new NotifyIcon();
            _tray.Icon = this.Icon ?? SystemIcons.Shield;
            _tray.Text = "WormHunter 蠕虫专杀";
            _tray.Visible = true;
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += delegate { ShowMainWindow(); };
        }

        private void EnqueueToast(string title, string body, bool warning)
        {
            if (_tray == null) return;
            if (title == null) title = "WormHunter";
            if (title.Length > 60) title = title.Substring(0, 60);
            if (body == null) body = "";
            body = body.Replace("\r", "");
            if (body.Length > 480) body = body.Substring(0, 477) + "...";
            ToastItem item = new ToastItem();
            item.Title = title; item.Body = body;
            item.Icon = warning ? ToolTipIcon.Warning : ToolTipIcon.Info;
            _toastQueue.Enqueue(item);
            while (_toastQueue.Count > 80) _toastQueue.Dequeue();
            if (!_toastTimer.Enabled) _toastTimer.Start();
        }

        private void ToastTimer_Tick(object sender, EventArgs e)
        {
            if (_toastQueue.Count == 0) { _toastTimer.Stop(); return; }
            ToastItem item = _toastQueue.Dequeue();
            bool shown = false;
            try { shown = WindowsToast.Show(item.Title, item.Body); } catch { shown = false; }
            if (!shown)
            {
                try
                {
                    string fallback = item.Body.Replace("\n", " | ");
                    if (fallback.Length > 235) fallback = fallback.Substring(0, 232) + "...";
                    if (_tray != null && _tray.Visible) _tray.ShowBalloonTip(8000, item.Title, fallback, item.Icon);
                }
                catch { }
            }
        }

        // ------------------------------------------------------------------ database

        private void LoadDatabase()
        {
            _dbLock.EnterWriteLock();
            try
            {
                if (_db != null) { try { _db.Dispose(); } catch { } }
                _db = new SignatureDatabase(_paths);
            }
            catch (Exception ex)
            {
                _db = null;
                _lblStatus.Text = "病毒库加载失败：" + ex.Message;
            }
            finally { _dbLock.ExitWriteLock(); }
            UpdateDbLabels();
        }

        private void UpdateDbLabels()
        {
            long md5 = _db == null ? 0 : _db.Md5Count;
            long sha = _db == null ? 0 : _db.Sha256Count;
            _lblSigCount.Text = md5 >= 1000000 ? (md5 / 1000000.0).ToString("0.00") + "M" : md5.ToString("N0");
            DateTime last = _settings.EffectiveLastUpdate(_paths);
            string lastText = last == DateTime.MinValue ? "未知" : last.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            _lblDbHeader.Text = "MD5 " + md5.ToString("N0") + "  |  SHA256 " + sha.ToString("N0") + "\n最近更新：" + lastText;
            if (_lblLastUpdate != null) _lblLastUpdate.Text = "上次更新：" + lastText;
        }

        // ------------------------------------------------------------------ settings

        private void LoadSettingsToUi()
        {
            int idx = 3;
            if (_settings.AutoUpdateHours <= 0) idx = 0;
            else if (_settings.AutoUpdateHours <= 6) idx = 1;
            else if (_settings.AutoUpdateHours <= 12) idx = 2;
            else if (_settings.AutoUpdateHours <= 24) idx = 3;
            else idx = 4;
            _cmbUpdate.SelectedIndex = idx;
            _chkRealtime.Checked = _settings.RealTimeMonitor;
            _chkAutoQuarantine.Checked = _settings.AutoQuarantine;
            _chkHashOnly.Checked = _settings.HashOnly;
            _chkMinimize.Checked = _settings.MinimizeToTray;
            _chkAutoStart.Checked = _settings.AutoStart;
        }

        private void SaveSettingsFromUi()
        {
            int[] hours = new int[] { 0, 6, 12, 24, 168 };
            int idx = _cmbUpdate.SelectedIndex;
            if (idx < 0 || idx >= hours.Length) idx = 3;
            _settings.AutoUpdateHours = hours[idx];
            _settings.RealTimeMonitor = _chkRealtime.Checked;
            _settings.AutoQuarantine = _chkAutoQuarantine.Checked;
            _settings.HashOnly = _chkHashOnly.Checked;
            _settings.MinimizeToTray = _chkMinimize.Checked;
            _settings.AutoStart = _chkAutoStart.Checked;
            _settings.Save(_paths);
            string err;
            if (ApplyAutoStart(_settings.AutoStart, out err))
                _lblStatus.Text = "设置已保存";
            else
                _lblStatus.Text = "设置已保存（开机启动设置失败：" + err + "）";
            SetupRealtimeWatchers();
            EnqueueToast("WormHunter 设置已保存", "自动更新：" + _cmbUpdate.SelectedItem + "；实时防护：" + (_settings.RealTimeMonitor ? "开启" : "关闭") + "；模式：" + (_settings.HashOnly ? "仅哈希" : "精准（哈希+强特征）"), false);
        }

        private bool ApplyAutoStart(bool enable, out string error)
        {
            error = "";
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (key == null) { error = "无法打开 Run 注册表键"; return false; }
                    if (enable)
                    {
                        string exe = Application.ExecutablePath;
                        key.SetValue("WormHunter", "\"" + exe + "\" --minimized", RegistryValueKind.String);
                    }
                    else
                    {
                        key.DeleteValue("WormHunter", false);
                    }
                }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
        }

        private void OpenDirectory(string dir)
        {
            try
            {
                Directory.CreateDirectory(dir);
                Process.Start("explorer.exe", "\"" + dir + "\"");
            }
            catch (Exception ex) { _lblStatus.Text = "打开目录失败：" + ex.Message; }
        }

        private void OpenUri(string uri)
        {
            try { Process.Start(uri); }
            catch (Exception ex) { _lblStatus.Text = "打开系统设置失败：" + ex.Message; }
        }

        // ------------------------------------------------------------------ scanning

        private void StartManualScan(bool quick, bool fix)
        {
            if (_busy || _scanRunning) return;
            if (_updateRunning) { _lblStatus.Text = "正在更新病毒库，请稍候再扫描。"; return; }
            if (_db == null) { _lblStatus.Text = "病毒库尚未就绪，请先更新病毒库。"; return; }
            _tabs.SelectedIndex = 0;
            _lvLive.Items.Clear();
            _detectionRows.Clear();
            _lastManualReport = null;
            _cleanedDisplayCount = 0;
            _lblScanned.Text = "0";
            _lblThreats.Text = "0";
            _lblCleaned.Text = "0";

            ScanOptions opts = new ScanOptions();
            opts.Quick = quick; opts.Fix = fix;
            opts.Threads = Math.Max(2, Math.Min(8, Environment.ProcessorCount));
            opts.MaxFileSize = 256L * 1024 * 1024;
            opts.Heuristics = !_settings.HashOnly;
            opts.Persistence = !_settings.HashOnly;
            opts.UseCache = true;
            opts.WriteLog = false; opts.Json = false;
            opts.DataDir = _paths.DataDir;

            Scanner scanner = new Scanner(opts, _paths, _db);
            HookReport(scanner.Report, true, fix);
            _currentScanner = scanner;
            _scanRunning = true;
            _manualScanActive = true;
            _progress.Style = ProgressBarStyle.Marquee;
            SetButtonsEnabled(false);
            _btnStop.Enabled = true;
            _lblStatus.Text = (fix ? "正在查杀" : "正在扫描") + (quick ? "（快速模式）..." : "（全盘模式）...");

            Task task = Task.Factory.StartNew(delegate()
            {
                _dbLock.EnterReadLock();
                try { scanner.Run(); }
                finally { _dbLock.ExitReadLock(); }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            task.ContinueWith(delegate(Task t)
            {
                this.BeginInvoke((Action)delegate { OnManualScanCompleted(t, scanner, fix); });
            });
        }

        private void StopScan()
        {
            if (_currentScanner != null && _scanRunning)
            {
                _currentScanner.Cancel();
                _lblStatus.Text = "正在停止扫描...";
                _btnStop.Enabled = false;
            }
        }

        private void OnManualScanCompleted(Task task, Scanner scanner, bool fix)
        {
            _scanRunning = false;
            _manualScanActive = false;
            _currentScanner = null;
            _progress.Style = ProgressBarStyle.Continuous;
            _progress.Value = 0;
            SetButtonsEnabled(true);
            _btnStop.Enabled = false;

            ScanReport report = scanner.Report;
            _lastManualReport = report;
            _lblScanned.Text = report.FilesScanned.ToString("N0");
            _lblThreats.Text = report.Detections.Count.ToString("N0");
            if (task.IsFaulted)
            {
                Exception ex = task.Exception;
                string msg = ex == null ? "未知错误" : (ex.GetBaseException() != null ? ex.GetBaseException().Message : ex.Message);
                _lblStatus.Text = "扫描失败：" + msg;
                EnqueueToast("WormHunter 扫描失败", msg, true);
                return;
            }
            int high = report.CountSeverity("High");
            int medium = report.CountSeverity("Medium");
            string summary = "扫描完成：检查 " + report.FilesScanned.ToString("N0") + " 个文件 / " + Util.FormatBytes(report.BytesScanned) + "，发现 " + report.Detections.Count + " 项（确认 " + high + "，可疑 " + medium + "），用时 " + report.Seconds.ToString("0.0") + " 秒";
            if (report.Fixed) summary += "；已处理 " + _cleanedDisplayCount + " 项";
            _lblStatus.Text = summary;
            if (high > 0 || (report.Fixed && _cleanedDisplayCount > 0))
            {
                EnqueueToast(fix ? "WormHunter 查杀完成" : "WormHunter 扫描完成", summary, high > 0);
            }
            RefreshQuarantineList();
        }

        private void HookReport(ScanReport report, bool manual, bool fixMode)
        {
            report.DetectionAdded += delegate(Detection d) { OnDetectionAdded(d, manual, fixMode); };
            report.ActionCompleted += delegate(Detection d) { OnActionCompleted(d, manual, fixMode); };
        }

        private void OnDetectionAdded(Detection d, bool manual, bool fixMode)
        {
            if (this.IsDisposed) return;
            if (this.InvokeRequired)
            {
                try { this.BeginInvoke((Action)delegate { OnDetectionAdded(d, manual, fixMode); }); } catch { }
                return;
            }
            AddRow(d);
            if (!manual && d.Severity == "High" && !fixMode)
            {
                EnqueueToast("WormHunter 发现高危项（未自动隔离）", BuildToastBody(d), true);
            }
        }

        private void OnActionCompleted(Detection d, bool manual, bool fixMode)
        {
            if (this.IsDisposed) return;
            if (this.InvokeRequired)
            {
                try { this.BeginInvoke((Action)delegate { OnActionCompleted(d, manual, fixMode); }); } catch { }
                return;
            }
            ListViewItem item;
            if (!_detectionRows.TryGetValue(d, out item)) item = AddRow(d);
            if (item != null && item.SubItems.Count >= 4) item.SubItems[3].Text = d.CleanAction ?? "";
            string action = d.CleanAction ?? "";
            if (IsCleanAction(action))
            {
                _cleanedDisplayCount++;
                _lblCleaned.Text = _cleanedDisplayCount.ToString("N0");
                EnqueueToast("WormHunter 已查杀威胁", BuildToastBody(d), true);
            }
            else if (action.StartsWith("隔离失败") || action.StartsWith("清理失败") || action.StartsWith("终止失败"))
            {
                if (d.Severity == "High") EnqueueToast("WormHunter 处理失败", BuildToastBody(d), true);
            }
            else if (!manual && fixMode && d.Severity == "High")
            {
                EnqueueToast("WormHunter 发现高危项（未自动处理）", BuildToastBody(d), true);
            }
        }

        private static bool IsCleanAction(string action)
        {
            if (string.IsNullOrEmpty(action)) return false;
            return action.StartsWith("已隔离") || action.StartsWith("已清理") || action.StartsWith("已终止") || action.StartsWith("已恢复");
        }

        private ListViewItem AddRow(Detection d)
        {
            if (d == null) return null;
            string sevText = string.Equals(d.Severity, "High", StringComparison.OrdinalIgnoreCase) ? "确认" :
                (string.Equals(d.Severity, "Medium", StringComparison.OrdinalIgnoreCase) ? "可疑" : (d.Severity ?? ""));
            ListViewItem item = new ListViewItem(DateTime.Now.ToString("HH:mm:ss"));
            item.SubItems.Add(sevText);
            item.SubItems.Add(d.Category ?? "");
            item.SubItems.Add(d.CleanAction ?? "");
            item.SubItems.Add(d.Target ?? "");
            item.SubItems.Add(d.Rule ?? "");
            item.SubItems.Add((d.Detail ?? "").Replace("\r", " ").Replace("\n", " "));
            item.Tag = d;
            if (string.Equals(d.Severity, "High", StringComparison.OrdinalIgnoreCase)) item.ForeColor = Color.FromArgb(248, 113, 113);
            else if (string.Equals(d.Severity, "Medium", StringComparison.OrdinalIgnoreCase)) item.ForeColor = Color.FromArgb(251, 191, 36);
            else item.ForeColor = Color.FromArgb(147, 197, 253);
            _lvLive.Items.Insert(0, item);
            _detectionRows[d] = item;
            while (_lvLive.Items.Count > 2000)
            {
                ListViewItem old = _lvLive.Items[_lvLive.Items.Count - 1];
                Detection oldD = old.Tag as Detection;
                if (oldD != null) _detectionRows.Remove(oldD);
                _lvLive.Items.RemoveAt(_lvLive.Items.Count - 1);
            }
            if (_lastManualReport == null && !_manualScanActive)
            {
                // Realtime detections also increment the displayed counters.
                _lblThreats.Text = (_lvLive.Items.Count).ToString("N0");
            }
            return item;
        }

        private string BuildToastBody(Detection d)
        {
            string target = d.Target ?? "";
            try
            {
                if (d.Category == "File" || d.Category == "Autorun")
                {
                    target = Path.GetFileName(target) + "  (" + target + ")";
                }
            }
            catch { }
            string action = string.IsNullOrEmpty(d.CleanAction) ? "已检出" : d.CleanAction;
            string detail = d.Detail ?? "";
            if (detail.Length > 180) detail = detail.Substring(0, 177) + "...";
            return action + "  |  " + d.Category + ": " + target + "\n规则: " + d.Rule + "\n说明: " + detail;
        }

        private void UiTimer_Tick(object sender, EventArgs e)
        {
            if (_updateRunning)
            {
                string pt = Updater.ProgressText;
                if (!string.IsNullOrEmpty(pt)) _lblStatus.Text = "正在更新病毒库：" + pt;
                return;
            }
            if (_scanRunning && _currentScanner != null)
            {
                ScanReport r = _currentScanner.Report;
                _lblScanned.Text = r.FilesScanned.ToString("N0");
                _lblThreats.Text = r.Detections.Count.ToString("N0");
                string mode = _currentScanner.CancelRequested ? "正在停止扫描..." : "正在扫描";
                _lblStatus.Text = mode + "：已检查 " + r.FilesScanned.ToString("N0") + " 个文件 / " + Util.FormatBytes(r.BytesScanned) + "，发现 " + r.Detections.Count + " 项";
            }
        }

        private void SetButtonsEnabled(bool enabled)
        {
            _btnQuick.Enabled = enabled;
            _btnFull.Enabled = enabled;
            _btnClean.Enabled = enabled;
            _btnUpdate.Enabled = enabled;
            _btnUpdateNow.Enabled = enabled;
        }

        private void CopySelectedDetection()
        {
            if (_lvLive.SelectedItems.Count == 0) return;
            Detection d = _lvLive.SelectedItems[0].Tag as Detection;
            if (d == null) return;
            string txt = "[" + d.Severity + "] " + d.Category + " | " + d.Target + " | " + d.Rule + " | " + d.CleanAction + " | " + d.Detail + " | SHA256=" + d.Sha256;
            try { Clipboard.SetText(txt); _lblStatus.Text = "已复制详情到剪贴板"; } catch { }
        }

        private void OpenSelectedDetection()
        {
            if (_lvLive.SelectedItems.Count == 0) return;
            Detection d = _lvLive.SelectedItems[0].Tag as Detection;
            if (d == null) return;
            try
            {
                if (d.Category == "File" && File.Exists(d.Target)) Process.Start("explorer.exe", "/select,\"" + d.Target + "\"");
                else _lblStatus.Text = "该项目不是现有文件，无法打开所在位置";
            }
            catch (Exception ex) { _lblStatus.Text = "打开失败：" + ex.Message; }
        }

        private void LvLive_DoubleClick(object sender, EventArgs e) { OpenSelectedDetection(); }

        // ------------------------------------------------------------------ quarantine

        private void RefreshQuarantineList()
        {
            try
            {
                QuarantineManager qm = new QuarantineManager(_paths);
                List<QuarantineEntry> list = qm.ReadEntries();
                _lvQuarantine.BeginUpdate();
                _lvQuarantine.Items.Clear();
                foreach (QuarantineEntry e in list)
                {
                    DateTime dt = DateTime.MinValue;
                    DateTime.TryParse(e.TimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt);
                    ListViewItem item = new ListViewItem(dt == DateTime.MinValue ? e.TimeUtc : dt.ToLocalTime().ToString("MM-dd HH:mm:ss"));
                    item.SubItems.Add(Util.FormatBytes(e.Size));
                    item.SubItems.Add(e.OriginalPath);
                    item.SubItems.Add(e.Rule);
                    item.SubItems.Add(e.Id);
                    item.Tag = e;
                    _lvQuarantine.Items.Add(item);
                }
                _lvQuarantine.EndUpdate();
                _tabQuarantine.Text = "隔离区 (" + list.Count + ")";
            }
            catch (Exception ex) { _lblStatus.Text = "读取隔离区失败：" + ex.Message; }
        }

        private void RestoreSelected()
        {
            if (_lvQuarantine.SelectedItems.Count == 0) { _lblStatus.Text = "请先在隔离区列表中选择一项"; return; }
            QuarantineEntry e = _lvQuarantine.SelectedItems[0].Tag as QuarantineEntry;
            if (e == null) return;
            RestoreEntries(e.Id);
        }

        private void RestoreAll()
        {
            if (MessageBox.Show(this, "确定要恢复隔离区中的全部文件吗？\r\n若原路径已有同名文件，将恢复为 .restored 副本。", "WormHunter 恢复隔离区", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            RestoreEntries("all");
        }

        private void RestoreEntries(string id)
        {
            if (_busy) return;
            _busy = true;
            SetButtonsEnabled(false);
            _progress.Style = ProgressBarStyle.Marquee;
            _lblStatus.Text = "正在恢复隔离文件...";
            Task.Factory.StartNew(delegate()
            {
                int restored, failed;
                int rc = new QuarantineManager(_paths).Restore(id, out restored, out failed);
                return new int[] { restored, failed };
            }).ContinueWith(delegate(Task<int[]> t)
            {
                this.BeginInvoke((Action)delegate
                {
                    _busy = false;
                    _progress.Style = ProgressBarStyle.Continuous;
                    _progress.Value = 0;
                    SetButtonsEnabled(true);
                    int restored = t.IsFaulted ? 0 : t.Result[0];
                    int failed = t.IsFaulted ? 0 : t.Result[1];
                    _lblStatus.Text = "隔离恢复完成：成功 " + restored + "，失败 " + failed;
                    if (restored > 0 || failed > 0) EnqueueToast("WormHunter 隔离恢复", "成功恢复 " + restored + " 个文件，失败 " + failed + " 个", failed > 0);
                    RefreshQuarantineList();
                });
            });
        }

        // ------------------------------------------------------------------ auto update

        private void CheckAutoUpdate(bool isStartup)
        {
            if (_updateRunning || _scanRunning) return;
            if (_db == null)
            {
                StartUpdate(false);
                return;
            }
            if (_settings.AutoUpdateHours <= 0 && !isStartup) return;
            DateTime last = _settings.EffectiveLastUpdate(_paths);
            bool due = last == DateTime.MinValue || (DateTime.UtcNow - last).TotalHours >= Math.Max(1, _settings.AutoUpdateHours);
            if (isStartup && _db.TotalCount == 0) due = true;
            if (due) StartUpdate(false);
        }

        private void StartUpdate(bool manual)
        {
            if (_updateRunning) return;
            if (_scanRunning || _manualScanActive || _busy)
            {
                if (manual) _lblStatus.Text = "当前有扫描/恢复任务进行中，请稍候再更新病毒库。";
                return;
            }
            if (!manual && _settings.AutoUpdateHours <= 0 && _db != null && _db.TotalCount > 0) return;
            _updateRunning = true;
            SetButtonsEnabled(false);
            _btnStop.Enabled = false;
            _progress.Style = ProgressBarStyle.Marquee;
            _lblStatus.Text = manual ? "正在更新病毒库（ClamAV + VirusShare）..." : "正在后台自动更新病毒库...";
            _tabs.SelectedIndex = 2;

            int jobs = 16; // downloads are network-bound; 16 concurrent lists works well for VirusShare
            UpdateOptions uo = new UpdateOptions();
            uo.DataDir = _paths.DataDir;
            uo.DoClamAv = true; uo.DoVirusShare = true; uo.Jobs = jobs;

            // Release the memory-mapped index before rebuilding: on Windows an open mapping
            // otherwise blocks replacing md5.bin with the freshly built index.
            _dbLock.EnterWriteLock();
            try
            {
                if (_db != null) { _db.Dispose(); _db = null; }
            }
            finally { _dbLock.ExitWriteLock(); }

            Task<int> task = Task.Factory.StartNew<int>(delegate
            {
                return Updater.Run(uo, _paths);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            task.ContinueWith(delegate(Task<int> t)
            {
                this.BeginInvoke((Action)delegate { OnUpdateCompleted(t, manual); });
            });
        }

        private void OnUpdateCompleted(Task<int> task, bool manual)
        {
            int rc = task.IsFaulted ? -1 : task.Result;
            _updateRunning = false;
            string taskError = "";
            if (task.IsFaulted && task.Exception != null)
                taskError = task.Exception.GetBaseException().Message;
            LoadDatabase();
            if (rc == 0 && _db != null)
            {
                _settings.LastUpdateUtc = DateTime.UtcNow;
                _settings.Save(_paths);
                UpdateDbLabels();
                _lblStatus.Text = "病毒库更新完成：MD5 " + _db.Md5Count.ToString("N0") + " 条，SHA256 " + _db.Sha256Count.ToString("N0") + " 条";
                EnqueueToast("WormHunter 病毒库更新完成", _lblStatus.Text, false);
            }
            else
            {
                string detail = !string.IsNullOrEmpty(Updater.LastError) ? Updater.LastError : taskError;
                if (string.IsNullOrEmpty(detail)) detail = "请检查网络连接或代理设置";
                if (detail.Length > 160) detail = detail.Substring(0, 157) + "...";
                _lblStatus.Text = "病毒库更新失败：" + detail;
                EnqueueToast("WormHunter 病毒库更新失败", detail + "。日志：logs\\update-*.log", true);
            }
            _progress.Style = ProgressBarStyle.Continuous;
            _progress.Value = 0;
            SetButtonsEnabled(true);
            _tabs.SelectedIndex = 0;
        }

        // ------------------------------------------------------------------ realtime monitor

        private void SetupRealtimeWatchers()
        {
            DisposeWatchers();
            if (!_settings.RealTimeMonitor)
            {
                _lblStatus.Text = "实时防护已关闭";
                return;
            }

            List<KeyValuePair<string, bool>> specs = new List<KeyValuePair<string, bool>>();
            string[] startup = FileWalker.StartupDirs();
            foreach (string s in startup) AddWatchSpec(specs, s, true);
            AddWatchSpec(specs, Path.GetTempPath(), true);
            AddWatchSpec(specs, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"), true);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), false);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), false);
            AddWatchSpec(specs, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp"), true);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), false);
            AddWatchSpec(specs, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), false);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), false);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), false);
            AddWatchSpec(specs, Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), false);
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if (d.DriveType == DriveType.Removable && d.IsReady) AddWatchSpec(specs, d.RootDirectory.FullName, true);
                }
            }
            catch { }

            foreach (KeyValuePair<string, bool> spec in specs)
            {
                try
                {
                    FileSystemWatcher w = new FileSystemWatcher();
                    w.Path = spec.Key;
                    w.IncludeSubdirectories = spec.Value;
                    w.Filter = "*.*";
                    w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime;
                    w.InternalBufferSize = 32768;
                    w.Created += OnWatchEvent;
                    w.Changed += OnWatchEvent;
                    w.Renamed += OnWatchRenamed;
                    w.EnableRaisingEvents = true;
                    _watchers.Add(w);
                }
                catch { }
            }
            _lblStatus.Text = _watchers.Count > 0 ? ("实时防护运行中（监控 " + _watchers.Count + " 个目录）") : "未找到可监控的实时防护目录";
        }

        private static void AddWatchSpec(List<KeyValuePair<string, bool>> specs, string dir, bool recursive)
        {
            if (string.IsNullOrEmpty(dir)) return;
            try
            {
                if (!Directory.Exists(dir)) return;
                string full = Path.GetFullPath(dir);
                foreach (KeyValuePair<string, bool> kv in specs)
                    if (string.Equals(kv.Key, full, StringComparison.OrdinalIgnoreCase)) return;
                specs.Add(new KeyValuePair<string, bool>(full, recursive));
            }
            catch { }
        }

        private void DisposeWatchers()
        {
            foreach (FileSystemWatcher w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
        }

        private void OnWatchEvent(object sender, FileSystemEventArgs e) { AddPendingFile(e.FullPath); }
        private void OnWatchRenamed(object sender, RenamedEventArgs e) { AddPendingFile(e.FullPath); }

        private void AddPendingFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (path.StartsWith(_paths.DataDir, StringComparison.OrdinalIgnoreCase)) return;
                string name = Path.GetFileName(path);
                if (string.IsNullOrEmpty(name) || name.StartsWith("~$")) return;
                string ext = (Path.GetExtension(path) ?? "").ToLowerInvariant();
                if (ext == ".tmp" || ext == ".log" || ext == ".part" || ext == ".crdownload" || ext == ".download" || ext == ".bak" || ext == ".swp") return;
                if (Directory.Exists(path)) return;
                _pendingFiles[path] = DateTime.UtcNow;
            }
            catch { }
        }

        private void RealtimeTimer_Tick(object sender, EventArgs e)
        {
            if (!_settings.RealTimeMonitor || _manualScanActive || _updateRunning || _db == null) return;
            if (_pendingFiles.IsEmpty) return;
            if (Interlocked.CompareExchange(ref _realtimeScanRunning, 1, 0) != 0) return;

            List<string> due = new List<string>();
            DateTime now = DateTime.UtcNow;
            foreach (KeyValuePair<string, DateTime> kv in _pendingFiles)
            {
                double age = (now - kv.Value).TotalMilliseconds;
                if (age < 1500) continue;
                if (!File.Exists(kv.Key))
                {
                    if (age > 5000) { DateTime rem; _pendingFiles.TryRemove(kv.Key, out rem); }
                    continue;
                }
                if (due.Count < 24) due.Add(kv.Key);
            }
            if (due.Count == 0) { Interlocked.Exchange(ref _realtimeScanRunning, 0); return; }
            foreach (string p in due) { DateTime rem; _pendingFiles.TryRemove(p, out rem); }

            ScanOptions opts = new ScanOptions();
            opts.Quick = false;
            opts.Fix = _settings.AutoQuarantine;
            opts.Persistence = false;
            opts.Heuristics = !_settings.HashOnly;
            opts.Threads = Math.Max(1, Math.Min(2, Environment.ProcessorCount / 2));
            opts.MaxFileSize = 64L * 1024 * 1024;
            opts.MaxSizeExplicit = true;
            opts.UseCache = true;
            opts.WriteLog = false;
            opts.DataDir = _paths.DataDir;
            opts.Paths.AddRange(due);
            Scanner scanner = new Scanner(opts, _paths, _db);
            HookReport(scanner.Report, false, opts.Fix);
            _lblStatus.Text = "实时防护：正在检查 " + due.Count + " 个新文件...";

            Task.Factory.StartNew(delegate()
            {
                _dbLock.EnterReadLock();
                try { scanner.Run(); }
                catch { }
                finally
                {
                    _dbLock.ExitReadLock();
                    Interlocked.Exchange(ref _realtimeScanRunning, 0);
                }
                try
                {
                    this.BeginInvoke((Action)delegate
                    {
                        if (!_busy && !_scanRunning && !_updateRunning)
                            _lblStatus.Text = "实时防护运行中（监控 " + _watchers.Count + " 个目录）";
                        RefreshQuarantineList();
                    });
                }
                catch { }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
    }
}
