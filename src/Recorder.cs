// AO NPC Recorder: one window that records this PC's own game traffic with pktmon (built into Windows) and
// reads NPC looks, positions and dialogs from it with the AoScout reader (built into this exe).
// Passive only: nothing is sent, nothing is injected, the game is not touched. Needs administrator (manifest).
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

static class Recorder
{
    // game client process names (without .exe) -> source label written into npc-looks.tsv
    static readonly string[][] Clients =
    {
        new[] { "Anarchy", "Anarchy Online capture" },
        new[] { "AnarchyOnline", "Anarchy Online capture" },
    };

    static string Home = AppDomain.CurrentDomain.BaseDirectory;
    static Form win; static Label status; static TextBox log; static Button startBtn, stopBtn, openBtn; static CheckBox auto, liveBox;
    static string stamp, recDir, outDir, label = "Anarchy Online capture";
    static bool recording, busy, sawClient;
    static int goneTicks;
    const string RuleName = "AO NPC Recorder (live preview)";
    static bool ruleAdded;
    static LiveCap live; static string liveDir; static DateTime lastLive; static volatile bool liveBusy;

    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        win = new Form { Text = "AO NPC Recorder", Width = 620, Height = 460, StartPosition = FormStartPosition.CenterScreen, Font = new Font("Segoe UI", 9.5f) };
        status = new Label { Dock = DockStyle.Top, Height = 54, Font = new Font("Segoe UI", 12f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 0, 0) };
        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 74, Padding = new Padding(6) };
        startBtn = new Button { Text = "Start recording", Width = 140, Height = 30 };
        stopBtn = new Button { Text = "Stop and read", Width = 140, Height = 30, Enabled = false };
        openBtn = new Button { Text = "Open results", Width = 120, Height = 30 };
        auto = new CheckBox { Text = "Automatic (start when the game opens, read when it closes)", AutoSize = true, Checked = true, Margin = new Padding(8, 8, 0, 0) };
        liveBox = new CheckBox { Text = "Live preview (results\\live refreshed every minute; asks to add a firewall rule)", AutoSize = true, Checked = false, Margin = new Padding(8, 4, 0, 0) };
        bar.Controls.AddRange(new Control[] { startBtn, stopBtn, openBtn, auto, liveBox });
        bar.SetFlowBreak(auto, true);
        log = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9f) };
        win.Controls.Add(log); win.Controls.Add(bar); win.Controls.Add(status);

        startBtn.Click += (s, e) => StartRec(null);
        stopBtn.Click += (s, e) => StopAndRead();
        liveBox.CheckedChanged += (s, e) =>
        {
            if (liveBox.Checked)
            {
                if (!AddRule()) { liveBox.Checked = false; return; }
                if (recording && live == null) StartLive();
            }
            else { if (live != null) { live.Stop(); live = null; } RemoveRule(); }
        };
        openBtn.Click += (s, e) => { string d = outDir ?? Path.Combine(Home, "results"); Directory.CreateDirectory(d); Process.Start("explorer.exe", "\"" + d + "\""); };
        win.FormClosing += (s, e) =>
        {
            if (busy) { e.Cancel = true; return; }
            if (recording && MessageBox.Show("A recording is running. Stop it and read it before closing?", "AO NPC Recorder", MessageBoxButtons.YesNo) == DialogResult.Yes)
            { e.Cancel = true; StopAndRead(); return; }
            if (recording) Pktmon("stop");
            if (live != null) live.Stop();
            RemoveRule();
        };
        var timer = new System.Windows.Forms.Timer { Interval = 2000 };
        timer.Tick += (s, e) => Tick();
        timer.Start();

        Log("Ready. Passive recording of this PC's own traffic; nothing is sent to any server.");
        Log("Watching for: " + string.Join(", ", Clients.Select(c => c[0] + ".exe")));
        Log("Tip: start the recording BEFORE you log in (Automatic does that when the game opens).");
        Pktmon("stop");   // a recording left running by a crash
        RemoveRule(true);   // a live-preview rule left by a crash
        SetStatus("Waiting for the game", Color.DimGray);
        Application.Run(win);
    }

    static string Running()
    {
        foreach (var c in Clients)
            if (Process.GetProcessesByName(c[0]).Length > 0) return c[1];
        return null;
    }

    static void Tick()
    {
        if (busy) return;
        string game = Running();
        if (recording && live != null && !liveBusy && (DateTime.Now - lastLive).TotalSeconds >= 60) ReadLive();
        if (!auto.Checked) return;
        if (game != null && !recording) { StartRec(game); sawClient = true; }
        if (recording)
        {
            if (game != null) { goneTicks = 0; sawClient = true; }
            else if (sawClient && ++goneTicks >= 15) StopAndRead();   // closed for 30 s (a relog keeps going)
        }
    }

    static void StartRec(string game)
    {
        if (recording || busy) return;
        label = game ?? Running() ?? "Anarchy Online capture";
        stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        recDir = Path.Combine(Home, "recordings", stamp);
        Directory.CreateDirectory(recDir);
        Pktmon("stop"); Pktmon("filter remove");
        Pktmon("filter add AONPC -t TCP");
        int rc = Pktmon("start --capture --comp nics --pkt-size 0 --log-mode multi-file --file-size 256 --file-name \"" + Path.Combine(recDir, "rec.etl") + "\"");
        if (rc != 0) { Log("Recording did NOT start (pktmon exit " + rc + "). Is this running as administrator?"); SetStatus("Recording failed", Color.Firebrick); return; }
        recording = true; goneTicks = 0; sawClient = game != null;
        if (liveBox.Checked) StartLive();
        startBtn.Enabled = false; stopBtn.Enabled = true;
        Log("Recording " + stamp + (game != null ? " (game open: " + game + ")" : ""));
        if (game != null) Log("If you were already logged in, log out to the character screen and log in again.");
        SetStatus("● Recording", Color.Firebrick);
    }

    static void StopAndRead()
    {
        if (!recording || busy) return;
        busy = true; recording = false;
        startBtn.Enabled = stopBtn.Enabled = false;
        SetStatus("Reading the recording...", Color.DarkOrange);
        Pktmon("stop"); Pktmon("filter remove");
        if (live != null) { live.Stop(); live = null; }
        string rd = recDir, st = stamp, lb = label;
        outDir = Path.Combine(Home, "results", st);
        new Thread(() =>
        {
            string summary;
            try
            {
                foreach (var etl in Directory.GetFiles(rd, "*.etl"))
                {
                    Pktmon("etl2pcap \"" + etl + "\" --out \"" + Path.ChangeExtension(etl, ".pcapng") + "\"");
                    if (File.Exists(Path.ChangeExtension(etl, ".pcapng"))) File.Delete(etl);
                }
                summary = Read(new[] { "--source=" + lb, outDir, rd });
            }
            catch (Exception ex) { summary = "Error: " + ex.Message; }
            win.BeginInvoke((Action)(() => Done(summary, rd)));
        }) { IsBackground = true }.Start();
    }

    static void Done(string summary, string rd)
    {
        Log(summary.Trim());
        Log("Results: " + outDir);
        busy = false; startBtn.Enabled = true;
        SetStatus("Done - waiting for the game", Color.SeaGreen);
        if (MessageBox.Show(win, "Done.\n\n" + summary.Trim() + "\n\nDelete the raw recording now?\n(The results stay. Keep it only if you were asked to.)",
                "AO NPC Recorder", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
        { try { Directory.Delete(rd, true); if (Directory.Exists(rd + "-live")) Directory.Delete(rd + "-live", true); Log("Raw recording deleted."); } catch (Exception ex) { Log("Could not delete: " + ex.Message); } }
        if (Directory.Exists(outDir)) Process.Start("explorer.exe", "\"" + outDir + "\"");
    }

    // live preview: a raw-socket copy of the traffic (LiveCap) read every minute into results\live
    static void StartLive()
    {
        liveDir = recDir + "-live"; lastLive = DateTime.Now;
        string outLive = Path.Combine(Home, "results", "live");
        try { if (Directory.Exists(outLive)) Directory.Delete(outLive, true); } catch { }
        try { live = LiveCap.Start(Path.Combine(liveDir, "stream"), Log); }
        catch (Exception ex) { live = null; Log("Live copy not started: " + ex.Message); }
    }

    static void ReadLive()
    {
        liveBusy = true; lastLive = DateTime.Now;
        var lc = live; string snapDir = Path.Combine(liveDir, stamp + "-live"), lb = label, outLive = Path.Combine(Home, "results", "live");
        new Thread(() =>
        {
            try
            {
                Directory.CreateDirectory(snapDir);
                lc.Snapshot(Path.Combine(snapDir, "live.pcapng"));
                string tmp = outLive + ".new";
                if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
                string sum = Read(new[] { "--source=" + lb, tmp, snapDir });
                if (Directory.Exists(outLive)) Directory.Delete(outLive, true);
                Directory.Move(tmp, outLive);
                string first = sum.Split('\n')[0];
                int k = first.IndexOf("NPC sightings");
                Log("Live: " + (k >= 0 ? first.Substring(k).Split(',')[0] : first.Trim()) + " so far (results\\live)");
            }
            catch (Exception ex) { Log("Live read failed: " + ex.Message); }
            finally { liveBusy = false; }
        }) { IsBackground = true }.Start();
    }

    // The live preview listens with a raw socket. Windows Firewall only hands it the incoming packets (what the server
    // sends) when this program is allowed in. The rule names this exe only and is removed when the box is cleared or
    // the window closes.
    static bool AddRule()
    {
        if (MessageBox.Show(win, "Live preview reads the game traffic while you play and refreshes results\\live every minute.\n\n" +
                "To see what the server sends, Windows Firewall must let this program receive incoming traffic. " +
                "It will add one rule, \"" + RuleName + "\", for this exe only, and remove it when you clear the box or close this window.\n\n" +
                "This program opens no port and sends nothing. Add the rule?", "AO NPC Recorder", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return false;
        RemoveRule(true);
        int rc = Netsh("advfirewall firewall add rule name=\"" + RuleName + "\" dir=in action=allow program=\"" + Application.ExecutablePath + "\" enable=yes profile=any protocol=any");
        if (rc != 0) { Log("Could not add the firewall rule (netsh exit " + rc + "). Live preview is off."); return false; }
        ruleAdded = true; Log("Firewall rule added: " + RuleName + " (removed when you clear the box or close this window).");
        return true;
    }

    static void RemoveRule(bool quiet = false)
    {
        if (!ruleAdded && !quiet) return;
        int rc = Netsh("advfirewall firewall delete rule name=\"" + RuleName + "\"");
        if (ruleAdded && rc == 0) Log("Firewall rule removed.");
        ruleAdded = false;
    }

    static int Netsh(string args)
    {
        var p = Process.Start(new ProcessStartInfo("netsh.exe", args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
        p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit();
        return p.ExitCode;
    }

    // runs the built-in AoScout reader and returns what it printed
    static string Read(string[] args)
    {
        var main = typeof(Recorder).Assembly.GetType("AoScout").GetMethod("Main", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        var old = Console.Out; var sw = new StringWriter();
        lock (typeof(Console)) { Console.SetOut(sw); try { main.Invoke(null, new object[] { args }); } finally { Console.SetOut(old); } }
        return sw.ToString();
    }

    static int Pktmon(string args)
    {
        var p = Process.Start(new ProcessStartInfo("pktmon.exe", args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
        p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit();
        return p.ExitCode;
    }

    static void SetStatus(string t, Color c) { status.Text = t; status.ForeColor = c; }
    static void Log(string m)
    {
        if (log.InvokeRequired) { log.BeginInvoke((Action)(() => Log(m))); return; }
        log.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + m.Replace("\n", "\r\n") + "\r\n");
    }
}
