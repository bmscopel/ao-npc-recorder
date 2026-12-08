// Live copy of this PC's own TCP traffic, written as it arrives, so the reader can run while you still play.
// Uses a Windows raw socket with SIO_RCVALL (built into Windows, needs administrator like pktmon). Passive: it only
// receives copies of packets this PC already sends and gets; nothing is sent. pktmon keeps making the full recording;
// this file is only for the live preview (results\live). Packets on ports 80 and 443 (web, TLS) are not kept.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

sealed class LiveCap
{
    readonly List<Socket> socks = new List<Socket>();
    FileStream fs;
    readonly object gate = new object();
    volatile bool stop;
    public long Packets, Bytes;
    public string File_;

    public static LiveCap Start(string dir, Action<string> log)
    {
        var c = new LiveCap();
        Directory.CreateDirectory(dir);
        c.File_ = Path.Combine(dir, "live.pcapng");
        c.fs = new FileStream(c.File_, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
        c.Header();
        foreach (var ip in LocalIPv4())
        {
            try
            {
                var s = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                s.Bind(new IPEndPoint(ip, 0));
                s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                s.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
                s.ReceiveBufferSize = 8 << 20;
                c.socks.Add(s);
                var t = new Thread(() => c.Loop(s)) { IsBackground = true, Name = "live " + ip };
                t.Start();
            }
            catch (Exception ex) { log("Live copy: could not listen on " + ip + " (" + ex.Message + ")"); }
        }
        if (c.socks.Count == 0) { c.Stop(); return null; }
        log("Live copy on " + c.socks.Count + " network address(es): results\\live is refreshed every minute while you play.");
        return c;
    }

    static IEnumerable<IPAddress> LocalIPv4()
    {
        var seen = new HashSet<string>();
        foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork && seen.Add(ua.Address.ToString())) yield return ua.Address;
        }
    }

    void Loop(Socket s)
    {
        var buf = new byte[65535];
        while (!stop)
        {
            int n;
            try { n = s.Receive(buf); } catch { if (stop) return; Thread.Sleep(50); continue; }
            if (n < 40 || buf[0] >> 4 != 4 || buf[9] != 6) continue;          // IPv4 + TCP only
            int ihl = (buf[0] & 15) * 4; if (n < ihl + 20) continue;
            int sp = buf[ihl] << 8 | buf[ihl + 1], dp = buf[ihl + 2] << 8 | buf[ihl + 3];
            if (sp == 443 || dp == 443 || sp == 80 || dp == 80) continue;
            Write(buf, n);
        }
    }

    // pcapng: section header, one interface (link type 101 = raw IPv4, microsecond times), then one block per packet
    void Header()
    {
        var b = new MemoryStream(); var w = new BinaryWriter(b);
        w.Write(0x0A0D0D0A); w.Write(28); w.Write(0x1A2B3C4D); w.Write((ushort)1); w.Write((ushort)0); w.Write(-1L); w.Write(28);
        w.Write(1); w.Write(20); w.Write((ushort)101); w.Write((ushort)0); w.Write(65535); w.Write(20);
        fs.Write(b.ToArray(), 0, (int)b.Length); fs.Flush();
    }

    void Write(byte[] p, int n)
    {
        int pad = (4 - n % 4) % 4, len = 32 + n + pad;
        long us = (DateTime.UtcNow.Ticks - 621355968000000000L) / 10;
        var b = new byte[len];
        BitConverter.GetBytes(6).CopyTo(b, 0); BitConverter.GetBytes(len).CopyTo(b, 4); BitConverter.GetBytes(0).CopyTo(b, 8);
        BitConverter.GetBytes((uint)(us >> 32)).CopyTo(b, 12); BitConverter.GetBytes((uint)us).CopyTo(b, 16);
        BitConverter.GetBytes(n).CopyTo(b, 20); BitConverter.GetBytes(n).CopyTo(b, 24);
        Buffer.BlockCopy(p, 0, b, 28, n); BitConverter.GetBytes(len).CopyTo(b, len - 4);
        lock (gate) { if (fs == null) return; fs.Write(b, 0, len); fs.Flush(); Packets++; Bytes += n; }
    }

    // a copy of what is written so far (the reader needs a file nobody is writing to)
    public void Snapshot(string to)
    {
        lock (gate) { if (fs != null) fs.Flush(); }
        using (var src = new FileStream(File_, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (var dst = new FileStream(to, FileMode.Create, FileAccess.Write)) src.CopyTo(dst);
    }

    public void Stop()
    {
        stop = true;
        foreach (var s in socks) try { s.Close(); } catch { }
        lock (gate) { if (fs != null) { fs.Flush(); fs.Dispose(); fs = null; } }
    }
}
