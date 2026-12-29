using System; using System.Collections.Generic; using System.Diagnostics; using System.Net; using System.Net.Sockets; using System.Runtime.InteropServices; using System.Management; using System.Text; using System.Threading;
static class AppNames {
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr t, ref int size, bool sort, int af, int cls, int r);
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr t, ref int size, bool sort, int af, int cls, int r);
    class Seen { public string Name; public int Pid; public DateTime At; }
    static readonly Dictionary<int, string> details = new Dictionary<int, string>();
    static readonly Dictionary<string, Seen> recent = new Dictionary<string, Seen>();
    static string Name(int pid) { try { using (var p = Process.GetProcessById(pid)) return p.ProcessName + (pid == 4 ? "" : ".exe"); } catch { return null; } }
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid); [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder s, ref int size);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr[] info, int size, IntPtr got);
    static string Clean(string s) { return (s ?? "").Replace('\t', ' ').Replace('\n', ' ').Trim(); }
    static string Details(int pid, string name) {
        string path = "", about = "", parent = ""; var h = OpenProcess(0x1000, false, pid);
        if (h != IntPtr.Zero) try {
            var s = new StringBuilder(1024); int n = s.Capacity; if (QueryFullProcessImageName(h, 0, s, ref n)) path = s.ToString();
            var i = new IntPtr[6]; if (NtQueryInformationProcess(h, 0, i, 6 * IntPtr.Size, IntPtr.Zero) == 0) {
                int up = (int)i[5]; parent = Name(up) ?? "";
                // IDs get reused. A real parent is older than its child.
                try { using (var a = Process.GetProcessById(up)) using (var b = Process.GetProcessById(pid)) if (a.StartTime > b.StartTime) parent = ""; } catch (Exception) { parent = ""; }
            }
        } finally { CloseHandle(h); }
        try {
            if (name == "svchost.exe") using (var q = new ManagementObjectSearcher("SELECT DisplayName FROM Win32_Service WHERE ProcessId=" + pid)) using (var all = q.Get()) { var l = new List<string>(); foreach (var o in all) l.Add((string)o["DisplayName"]); about = string.Join(", ", l); }
            else if (path != "") about = FileVersionInfo.GetVersionInfo(path).FileDescription;
        } catch (Exception) { }
        return Clean(path) + "\t" + Clean(about) + "\t" + Clean(parent);
    }
    static void Scan() {
        lock (recent) {
            var names = new Dictionary<int, string>(); var now = DateTime.UtcNow; Read(true, names, now); Read(false, names, now);
            var old = new List<string>(); var used = new HashSet<int>(); foreach (var k in recent) if ((now - k.Value.At).TotalSeconds > 60) old.Add(k.Key); else used.Add(k.Value.Pid); foreach (var k in old) recent.Remove(k);
            var gone = new List<int>(); foreach (var k in details.Keys) if (!used.Contains(k)) gone.Add(k); foreach (var k in gone) details.Remove(k);
            foreach (var k in recent.Values) if (!details.ContainsKey(k.Pid)) details[k.Pid] = Details(k.Pid, k.Name);
        }
    }
    static void Read(bool tcp, Dictionary<int, string> names, DateTime now) {
        int size = 0; if (tcp) GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0); else GetExtendedUdpTable(IntPtr.Zero, ref size, false, 2, 1, 0);
        size += 4096; var p = Marshal.AllocHGlobal(size);
        try {
            if ((tcp ? GetExtendedTcpTable(p, ref size, false, 2, 5, 0) : GetExtendedUdpTable(p, ref size, false, 2, 1, 0)) != 0) return;
            int n = Marshal.ReadInt32(p), row = tcp ? 24 : 12, at = tcp ? 8 : 4, own = tcp ? 20 : 8;
            for (int i = 0; i < n; i++) {
                int o = 4 + i * row, raw = Marshal.ReadInt32(p, o + at), pid = Marshal.ReadInt32(p, o + own); if (pid == 0) continue;
                string name; if (!names.TryGetValue(pid, out name)) names[pid] = name = Name(pid); if (name == null) continue;
                recent[(tcp ? "TCP " : "UDP ") + ((raw & 255) << 8 | (raw >> 8 & 255))] = new Seen { Name = name, Pid = pid, At = now };
            }
        } finally { Marshal.FreeHGlobal(p); }
    }
    static string Tunnel(string what) {
        try { using (var s = new System.ServiceProcess.ServiceController("WireGuardTunnel$AppSandbox")) {
            var running = System.ServiceProcess.ServiceControllerStatus.Running; var stopped = System.ServiceProcess.ServiceControllerStatus.Stopped; var t = TimeSpan.FromSeconds(12);
            if (what == "ON" && s.Status != running) { s.Start(); s.WaitForStatus(running, t); }
            if (what == "OFF" && s.Status != stopped) { s.Stop(); s.WaitForStatus(stopped, t); }
            s.Refresh(); return s.Status == running ? "running" : "stopped"; } }
        catch (InvalidOperationException) { return "none"; } catch (Exception) { return "failed"; }
    }
    static void Main() {
        bool mine; var m = new Mutex(true, "GatekeeperAppNames", out mine); if (!mine) return;
        var l = new TcpListener(IPAddress.Any, 47811); l.Start();
        new Thread(() => { while (true) { try { Scan(); } catch (Exception) { } Thread.Sleep(500); } }) { IsBackground = true }.Start();
        while (true) try { using (var c = l.AcceptTcpClient()) {
            c.ReceiveTimeout = c.SendTimeout = 700; var s = c.GetStream(); var b = new byte[32]; int n = s.Read(b, 0, b.Length); string q = Encoding.ASCII.GetString(b, 0, n).Trim(), name = ""; if (q.StartsWith("INSPECT ")) name = Tunnel(q.Substring(8)); else Scan(); Seen f; lock (recent) if (recent.TryGetValue(q, out f)) name = f.Name + "\t" + (details.ContainsKey(f.Pid) ? details[f.Pid] : "");
            var o = Encoding.UTF8.GetBytes(name + "\n"); s.Write(o, 0, o.Length); } } catch (Exception) { Thread.Sleep(50); }
    }
}
