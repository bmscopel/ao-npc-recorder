// AoScout: reads pcapng recordings of this PC's own Anarchy Online traffic and writes what the server sent about
// NPCs. It is a superset of npc-looks' AoLooks (same three files, same columns first) and adds:
//   - a time on every row (the capture time of the packet that carried it), and both directions of each connection;
//   - extra look and state fields per sighting: side, breed, sex, fatness, health, NPC family, pet type, robe,
//     movement mode (1 = stands still), run speed, natural weapons;
//   - npc-paths.tsv     the paths the server sends NPCs along (FollowTarget coordinate lists) and their moves;
//   - npc-corpses.tsv   every corpse with the NPC that died (corpse stats 415/416);
//   - npc-loot.tsv      the items in a corpse when its loot window opens (InventoryUpdate of a corpse);
//   - npc-vendors.tsv   a vendor's stock (ShopUpdate) with the vendor's name;
//   - npc-combat.tsv    NPC attacks, misses, damage and nanos cast (raw fields, the NPC named);
//   - npc-dialogs.tsv   also the answer the player chose, from the client half of the connection, matched by time;
//   - npc-weapons.tsv   each weapon an NPC carries (WeaponItemFullUpdate: owner, item ids 702/703, QL 701);
//   - a stream that has a gap or starts mid-connection is still read up to where it can be (raw inflate fallback).
// Only NPC data is written. Player characters are counted, never named; a player in a combat row is written "player".
// Field meanings for the extras follow modern-anarchy-online (MIT, github.com/dracul89/modern-anarchy-online,
// crates/mao-net/src/n3.rs: EntityInfo, creature_fields, corpse_stats, PATH_WALK/PATH_RUN). Message layouts come from
// the SmokeLounge AOtomation.Messaging sources (WTFPL), compiled in. Plain C# 5 / .NET Framework 4.8: one exe.
// Usage: AoScout.exe [--source=TEXT] <out folder> <recording.pcapng or folder>...
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using SmokeLounge.AOtomation.Messaging.GameData;
using SmokeLounge.AOtomation.Messaging.Messages;
using SmokeLounge.AOtomation.Messaging.Messages.N3Messages;
using SmokeLounge.AOtomation.Messaging.Serialization;

static class AoScout
{
    static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    static readonly byte[] Init = { 0xdf, 0xdf, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x10 };   // compression start
    const uint Scfu = 0x271B3A6B, Corpse = 0x4f474e05, KnuAnswer = 0x2103247d, KnuText = 0x5D70532A;

    class Seg { public uint Seq; public byte[] Data; public long Ts; }
    class Stream_ { public List<Seg> Segs = new List<Seg>(); public uint? Syn; }
    // bytes in order plus (offset, time) marks; Gap = true when a missing piece ended the stream early
    class Joined { public byte[] Data; public List<long> Off = new List<long>(); public List<long> Ts = new List<long>(); public bool Gap; }

    static uint U32(byte[] b, int o, bool le) { return le ? BitConverter.ToUInt32(b, o) : (uint)(b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3]); }
    static ushort U16(byte[] b, int o, bool le) { return le ? BitConverter.ToUInt16(b, o) : (ushort)(b[o] << 8 | b[o + 1]); }
    static int Be16(byte[] b, int o) { return (short)(b[o] << 8 | b[o + 1]); }
    static string San(string s) { return (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' '); }
    static string F(float v) { return v.ToString("0.0", Inv); }

    // ---- pcapng -> TCP segments per direction, with the capture time (microseconds) ----
    static void ReadPcapng(string path, Dictionary<string, Stream_> res)
    {
        byte[] d = File.ReadAllBytes(path);
        bool le = true; var links = new List<int>();
        int i = 0;
        while (i + 12 <= d.Length)
        {
            uint t = U32(d, i, le);
            if (t == 0x0A0D0D0A) { le = d[i + 8] == 0x4d; links.Clear(); }
            int len = (int)U32(d, i + 4, le);
            if (len < 12 || i + len > d.Length) break;
            if (t == 1) links.Add(U16(d, i + 8, le));
            else if (t == 6)
            {
                int iface = (int)U32(d, i + 8, le), cap = (int)U32(d, i + 20, le);
                long ts = (long)U32(d, i + 12, le) << 32 | U32(d, i + 16, le);
                int link = iface < links.Count ? links[iface] : 1;
                Tcp(d, i + 28, Math.Min(cap, len - 28), link, ts, res);
            }
            i += len;
        }
    }

    static int Find(byte[] b, byte[] pat, int from, int to)
    {
        to = Math.Min(to, b.Length - pat.Length);
        for (int i = from; i <= to; i++)
        {
            int k = 0; while (k < pat.Length && b[i + k] == pat[k]) k++;
            if (k == pat.Length) return i;
        }
        return -1;
    }

    static readonly byte[] Snap = { 0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00 };
    static void Tcp(byte[] d, int f, int n, int link, long ts, Dictionary<string, Stream_> res)
    {
        int off = 0;
        if (link == 1)
        {
            if (n < 14) return;
            int et = d[f + 12] << 8 | d[f + 13]; off = 14;
            if (et == 0x8100) { et = d[f + 16] << 8 | d[f + 17]; off = 18; }
            if (et != 0x0800)
            {
                int k = -1;   // 802.11 + LLC/SNAP (Wi-Fi as seen by pktmon)
                for (int j = 0; j < Math.Min(64, n - 8) && k < 0; j++)
                { int m = 0; while (m < 8 && d[f + j + m] == Snap[m]) m++; if (m == 8) k = j; }
                if (k < 0) return;
                off = k + 8;
            }
        }
        int ip = f + off;
        if (n - off < 20 || d[ip] >> 4 != 4 || d[ip + 9] != 6) return;
        int ihl = (d[ip] & 15) * 4, total = d[ip + 2] << 8 | d[ip + 3];
        int tcp = ip + ihl;
        if (tcp + 20 > f + n) return;
        int sport = d[tcp] << 8 | d[tcp + 1], dport = d[tcp + 2] << 8 | d[tcp + 3];
        if (sport == 443 || dport == 443) return;   // TLS (web, launchers): never readable
        string key = string.Format("{0}.{1}.{2}.{3}:{4}>{5}.{6}.{7}.{8}:{9}", d[ip + 12], d[ip + 13], d[ip + 14], d[ip + 15],
            sport, d[ip + 16], d[ip + 17], d[ip + 18], d[ip + 19], dport);
        uint seq = U32(d, tcp + 4, false);
        int hl = (d[tcp + 12] >> 4) * 4, plen = Math.Min(total, n - off) - ihl - hl;
        Stream_ s; if (!res.TryGetValue(key, out s)) res[key] = s = new Stream_();
        if ((d[tcp + 13] & 2) != 0) s.Syn = seq + 1;
        if (plen > 0) { var p = new byte[plen]; Buffer.BlockCopy(d, tcp + hl, p, 0, plen); s.Segs.Add(new Seg { Seq = seq, Data = p, Ts = ts }); }
    }

    static string Reverse(string key) { var p = key.Split('>'); return p[1] + ">" + p[0]; }

    // in-order bytes from the start (or the first piece seen), with a time mark per piece; stops at a missing piece
    static Joined Join(Stream_ s)
    {
        var j = new Joined();
        if (s.Segs.Count == 0) { j.Data = new byte[0]; return j; }
        var segs = s.Segs.OrderBy(x => x.Seq).ToList();
        uint pos = s.Syn ?? segs[0].Seq;
        var ms = new MemoryStream();
        foreach (var g in segs)
        {
            long end = (long)g.Seq + g.Data.Length;
            if (end <= pos) continue;
            if (g.Seq > pos) { j.Gap = true; break; }
            int skip = (int)(pos - g.Seq);
            j.Off.Add(ms.Length); j.Ts.Add(g.Ts);
            ms.Write(g.Data, skip, g.Data.Length - skip); pos = (uint)end;
        }
        j.Data = ms.ToArray();
        return j;
    }

    static long TimeAt(List<long> off, List<long> ts, long at)
    {
        if (off.Count == 0) return 0;
        int lo = 0, hi = off.Count - 1;
        while (lo < hi) { int mid = (lo + hi + 1) / 2; if (off[mid] <= at) lo = mid; else hi = mid - 1; }
        return ts[lo];
    }

    // WebSocket frames -> joined binary payload, keeping the time marks (by the frame's start in the raw stream)
    static Joined Unwrap(Joined raw)
    {
        byte[] b = raw.Data;
        var o = new Joined { Gap = raw.Gap };
        int i = 0;
        if (b.Length > 12 && (Encoding.ASCII.GetString(b, 0, 12) == "HTTP/1.1 101" || Encoding.ASCII.GetString(b, 0, 4) == "GET "))
        {
            i = Find(b, new byte[] { 13, 10, 13, 10 }, 0, 4096);
            if (i < 0) { o.Data = new byte[0]; return o; }
            i += 4;
        }
        var ms = new MemoryStream();
        while (i + 2 <= b.Length)
        {
            int start = i;
            int op = b[i] & 15; bool mask = (b[i + 1] & 0x80) != 0; long len = b[i + 1] & 0x7f; i += 2;
            if (len == 126) { if (i + 2 > b.Length) break; len = b[i] << 8 | b[i + 1]; i += 2; }
            else if (len == 127) { if (i + 8 > b.Length) break; len = 0; for (int k = 0; k < 8; k++) len = len << 8 | b[i + k]; i += 8; }
            byte[] key = null; if (mask) { if (i + 4 > b.Length) break; key = new byte[4]; Buffer.BlockCopy(b, i, key, 0, 4); i += 4; }
            if (len < 0 || i + len > b.Length) break;
            if (op == 0 || op == 2)
            {
                var p = new byte[len]; Buffer.BlockCopy(b, i, p, 0, (int)len);
                if (mask) for (int k = 0; k < p.Length; k++) p[k] ^= key[k & 3];
                o.Off.Add(ms.Length); o.Ts.Add(TimeAt(raw.Off, raw.Ts, start));
                ms.Write(p, 0, p.Length);
            }
            i += (int)len;
        }
        o.Data = ms.ToArray();
        return o;
    }

    static bool LooksWs(byte[] b)
    {
        if (b.Length > 12 && (Encoding.ASCII.GetString(b, 0, 12) == "HTTP/1.1 101" || Encoding.ASCII.GetString(b, 0, 4) == "GET ")) return true;
        // recorded from the middle: the stream starts at a WebSocket frame if three frames in a row line up
        int i = 0;
        for (int n = 0; n < 3; n++)
        {
            if (i + 2 > b.Length) return n > 0 && i == b.Length;
            int op = b[i] & 15; if ((b[i] & 0x70) != 0 || (op != 0 && op != 1 && op != 2 && op != 8 && op != 9 && op != 10)) return false;
            bool mask = (b[i + 1] & 0x80) != 0; long len = b[i + 1] & 0x7f; i += 2;
            if (len == 126) { if (i + 2 > b.Length) return false; len = b[i] << 8 | b[i + 1]; i += 2; }
            else if (len == 127) return false;
            if (mask) i += 4;
            i += (int)len;
            if (i > b.Length) return false;
        }
        return true;
    }

    // a stream that hands out one time-marked piece per read, so the inflated output can be timed per piece
    class MarkStream : Stream
    {
        readonly Joined j; readonly int start; int piece; long pos;
        public long CurrentTs;
        public MarkStream(Joined j, int start)
        {
            this.j = j; this.start = start; pos = start;
            piece = 0; while (piece + 1 < j.Off.Count && j.Off[piece + 1] <= start) piece++;
            CurrentTs = j.Ts.Count > 0 ? j.Ts[piece] : 0;
        }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (pos >= j.Data.Length) return 0;
            while (piece + 1 < j.Off.Count && j.Off[piece + 1] <= pos) piece++;
            long end = piece + 1 < j.Off.Count ? j.Off[piece + 1] : j.Data.Length;
            int n = (int)Math.Min(count, end - pos);
            Buffer.BlockCopy(j.Data, (int)pos, buffer, offset, n);
            pos += n; CurrentTs = j.Ts.Count > 0 ? j.Ts[piece] : 0;
            return n;
        }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return j.Data.Length; } }
        public override long Position { get { return pos; } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
        public override void Write(byte[] b, int o, int c) { throw new NotSupportedException(); }
    }

    // AO server stream: plaintext frames, compression start, one zlib stream. A stream recorded from the middle has no
    // start packet: then it is tried as raw deflate with an empty window (what was referenced before is lost, the rest reads).
    static Joined Inflate(Joined raw, out string how)
    {
        byte[] b = raw.Data;
        int k = Find(b, Init, 0, 65536);
        var o = new Joined { Gap = raw.Gap };
        var ms = new MemoryStream();
        int z;
        if (k >= 0)
        {
            for (int p = 0; p < raw.Off.Count && raw.Off[p] < k; p++) { o.Off.Add(raw.Off[p]); o.Ts.Add(raw.Ts[p]); }
            ms.Write(b, 0, k);
            z = k + 16 + 2;   // skip the 2-byte zlib header
            how = "from start";
        }
        else
        {
            if (Valid(b, 0) && Valid(b, Be16(b, 6))) { how = "plain"; return raw; }
            z = 0; how = "mid-stream";
        }
        if (z >= b.Length) { o.Data = ms.ToArray(); return o; }
        try
        {
            var src = new MarkStream(raw, z);
            Stream input = src;
            if (k < 0)
            {
                // an empty 32 KB window: a stored block of zeros, not written out
                var pre = new MemoryStream();
                pre.Write(new byte[] { 0x00, 0x00, 0x80, 0xff, 0x7f }, 0, 5); pre.Write(new byte[32768], 0, 32768);
                var both = new ConcatStream(pre, src);
                input = both;
            }
            using (var ds = new DeflateStream(input, CompressionMode.Decompress))
            {
                // One byte a read: DeflateStream (.NET Framework) only returns once the buffer asked for is full,
                // so a bigger one stamped up to 4 KB of messages with the time of the last packet in it.
                var buf = new byte[1]; int n; long skip = k < 0 ? 32768 : 0;
                while ((n = ds.Read(buf, 0, buf.Length)) > 0)
                {
                    int from = 0;
                    if (skip > 0) { int s = (int)Math.Min(skip, n); skip -= s; from = s; if (from >= n) continue; }
                    if (o.Ts.Count == 0 || o.Ts[o.Ts.Count - 1] != src.CurrentTs) { o.Off.Add(ms.Length); o.Ts.Add(src.CurrentTs); }
                    ms.Write(buf, from, n - from);
                }
            }
        }
        catch (Exception e) { if (Environment.GetEnvironmentVariable("AOSCOUT_DEBUG") != null) Console.WriteLine("inflate stopped: " + e.Message); }   // recording ended mid-block or a piece is missing: keep what was read
        o.Data = ms.ToArray();
        return o;
    }

    class ConcatStream : Stream
    {
        readonly Stream a, b; bool first = true;
        public ConcatStream(Stream a, Stream b) { this.a = a; this.b = b; a.Position = 0; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (first) { int n = a.Read(buffer, offset, count); if (n > 0) return n; first = false; }
            return b.Read(buffer, offset, count);
        }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
        public override void Write(byte[] x, int o, int c) { throw new NotSupportedException(); }
    }

    static bool Valid(byte[] b, int o)
    {
        if (o < 0 || o + 16 > b.Length) return false;
        int t = Be16(b, o + 2), s = Be16(b, o + 6);
        return (t == 1 || t == 5 || t == 10 || t == 11 || t == 14) && s >= 16 && s <= 30000;
    }

    // ---- state shared by the decoders ----
    static readonly Dictionary<int, string> NpcName = new Dictionary<int, string>();
    static readonly HashSet<int> Players = new HashSet<int>();
    // recording, playfield, owner instance, item id (702), high id (703), QL (701), item instance, time; one row per item instance
    class WRow { public string Rec, Time; public int Pf, Owner, Lo, Hi, Ql, Inst; }
    static readonly List<WRow> WeaponRows = new List<WRow>();
    static readonly List<string[]> NaturalRows = new List<string[]>();   // rec, pf, instance, time, weapons
    static readonly Dictionary<int, int> NpcPlayfield = new Dictionary<int, int>();
    static readonly Dictionary<int, string> CorpseOf = new Dictionary<int, string>();   // corpse instance -> "deadInstance\tname"
    static int curPf;

    static string Who(Identity id)
    {
        if (id == null) return "	";
        string n;
        if (NpcName.TryGetValue(id.Instance, out n)) return id.Instance + "	" + n;
        return "other	";   // a player or anything not announced as an NPC: never written by number
    }
    static bool IsNpc(Identity id) { return id != null && NpcName.ContainsKey(id.Instance); }
    static string Time(long us) { return us == 0 ? "" : new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(us * 10).ToString("yyyy-MM-dd HH:mm:ss.fff", Inv); }

    static int Main(string[] args)
    {
        string source = "AoScout capture";
        var opt = args.FirstOrDefault(x => x.StartsWith("--source=", StringComparison.OrdinalIgnoreCase));
        if (opt != null) { source = San(opt.Substring(9)); args = args.Where(x => x != opt).ToArray(); }
        if (args.Length < 2) { Console.WriteLine("Usage: AoScout.exe [--source=TEXT] <out folder> <recording.pcapng or folder>..."); return 1; }
        string outDir = args[0]; Directory.CreateDirectory(outDir);
        var ser = new MessageSerializer();

        // AoLooks' columns first, new ones after
        var sight = new StringBuilder("recording\tplayfield\tx\ty\tz\tinstance\tname\tlevel\tmonsterdata\tscale\thead\ttextures\tmeshes\ttime\tside\tbreed\tsex\tfatness\trace\thealth\thealth_max\tfamily\tpet_type\trobe\tmove_mode\trun_speed\tnatural_weapons\ttexture_overrides\n");
        var dialog = new StringBuilder("recording\tstream\torder\tkind\tnpc_instance\tnpc_name\ttext\ttime\n");
        var paths = new StringBuilder("recording\ttime\tplayfield\tinstance\tname\tkind\tmode\tx\ty\tz\tpoints\n");
        var corpses = new StringBuilder("recording\ttime\tplayfield\tcorpse_instance\tdead_instance\tdead_name\tcat_mesh\tscale\tbreed\tsex\tstats\n");
        var loot = new StringBuilder("recording\ttime\tcorpse_instance\tdead_instance\tdead_name\tslot\titem_low\titem_high\tql\n");
        var vendors = new StringBuilder("recording\ttime\tplayfield\tvendor_instance\tvendor_name\titem_low\titem_high\tql\n");
        var combat = new StringBuilder("recording\ttime\tplayfield\tkind\tsource_instance\tsource_name\ttarget_instance\ttarget_name\tfields\n");
        var looks = new Dictionary<string, Dictionary<string, int>>();
        int streams = 0, frames = 0, npcs = 0, players = 0, bad = 0, dlg = 0, gaps = 0, midStreams = 0;
        var counts = new SortedDictionary<string, int>();

        var groups = new List<KeyValuePair<string, string[]>>();
        foreach (string a in args.Skip(1))
        {
            if (!Directory.Exists(a)) { groups.Add(new KeyValuePair<string, string[]>(Path.GetFileNameWithoutExtension(a), new[] { a })); continue; }
            var dirs = Directory.GetFiles(a, "*.pcapng").Length > 0 ? new[] { a } : Directory.GetDirectories(a).OrderBy(x => x).ToArray();
            foreach (string dd in dirs)
            {
                var parts = Directory.GetFiles(dd, "*.pcapng").OrderBy(x => File.GetLastWriteTimeUtc(x)).ThenBy(x => x).ToArray();
                if (parts.Length > 0) groups.Add(new KeyValuePair<string, string[]>(Path.GetFileName(dd.TrimEnd(Path.DirectorySeparatorChar, '/')), parts));
            }
        }
        if (groups.Count == 0) { Console.WriteLine("No recordings found."); return 1; }

        foreach (var grp in groups)
        {
            string rec = grp.Key;
            var all = new Dictionary<string, Stream_>();
            foreach (string part in grp.Value)
                try { ReadPcapng(part, all); } catch (Exception e) { Console.WriteLine("{0}: cannot read ({1})", part, e.Message); }

            // client answers per connection, read first so the server side can be matched by time
            var answers = new List<Tuple<long, int, int, int>>();   // time, npc instance, answer index, packet number
            var serverKeys = new List<string>();
            foreach (var kv in all)
            {
                var j = Join(kv.Value);
                if (kv.Value.Segs.Count == 0) continue;
                // the server half: the side with the lower (service) port, or one that starts like an AO server stream
                int sp = int.Parse(kv.Key.Split('>')[0].Split(':')[1]), dp = int.Parse(kv.Key.Split('>')[1].Split(':')[1]);
                if (sp < dp) { if (j.Data.Length >= 16 && (LooksWs(j.Data) ? Unwrap(j).Data : j.Data).Length > 1000) serverKeys.Add(kv.Key); continue; }
                // a client half: AO frames among other traffic; only dialogue answers are read, by scanning
                // read packet by packet: an answer is one small frame inside one packet, and a missed outbound packet must not hide the rest
                // (always both: a short plain half can pass the WebSocket test by chance; masked WebSocket packets hold no plain frames, so nothing is counted twice)
                var halves = kv.Value.Segs.Select(g => new Joined { Data = g.Data, Off = new List<long> { 0 }, Ts = new List<long> { g.Ts } }).ToList();
                if (j.Data.Length >= 16 && LooksWs(j.Data)) halves.Add(Unwrap(j));
                foreach (var jj in halves)
                {
                byte[] c = jj.Data;
                for (int o = 0; o + 28 <= c.Length; o++)
                {
                    if (U32(c, o + 16, false) != KnuAnswer || Be16(c, o + 2) != 10) continue;
                    int sz = Be16(c, o + 6);
                    if (sz < 28 || o + sz > c.Length) continue;
                    // current AO: 28-byte head, byte, short, Identity target, int answer (0-based); the library's layout does not match
                    if (sz == 43) { AddAnswer(answers, TimeAt(jj.Off, jj.Ts, o), (int)U32(c, o + 35, false), (int)U32(c, o + 39, false), Be16(c, o)); continue; }
                    try
                    {
                        var m = ser.Deserialize(new MemoryStream(c, o, sz));
                        var an = m == null ? null : m.Body as KnuBotAnswerMessage;
                        if (an != null) AddAnswer(answers, TimeAt(jj.Off, jj.Ts, o), an.Target.Instance, an.Answer, Be16(c, o));
                    }
                    catch (Exception) { }
                }
                }
            }

            if (Environment.GetEnvironmentVariable("AOSCOUT_DEBUG") != null) foreach (var x in answers) Console.WriteLine("answer " + Time(x.Item1) + " npc " + x.Item2 + " #" + x.Item3);
            foreach (string key in serverKeys)
            {
                var j = Join(all[key]);
                if (j.Gap) gaps++;
                var w = LooksWs(j.Data) ? Unwrap(j) : j;
                string how;
                var z = Inflate(w, out how);
                if (how == "mid-stream") midStreams++;
                byte[] b = z.Data;
                if (Environment.GetEnvironmentVariable("AOSCOUT_DEBUG") != null) Console.WriteLine(key + " raw " + j.Data.Length + " ws " + w.Data.Length + " " + how + " -> " + b.Length + (j.Gap ? " gap" : ""));
                int i = 0;
                while (i < b.Length - 32 && !(Valid(b, i) && Valid(b, i + Be16(b, i + 6)))) i++;
                if (!Valid(b, i)) continue;
                streams++;
                string stream = key.Split('>')[0];
                var lastOptions = new Dictionary<int, Tuple<long, string[]>>();
                while (Valid(b, i))
                {
                    int size = Be16(b, i + 6);
                    if (i + size > b.Length) break;
                    frames++;
                    long ts = TimeAt(z.Off, z.Ts, i);
                    if (Be16(b, i + 2) == 10 && size > 20)
                    {
                        uint kind = U32(b, i + 16, false);
                        if (kind == Corpse)
                        {
                            var d = new byte[size - 28]; Buffer.BlockCopy(b, i + 28, d, 0, d.Length);
                            WriteCorpse(corpses, rec, ts, (int)U32(b, i + 24, false), d);
                            Count(counts, "CorpseFullUpdate");
                        }
                        else
                        {
                            N3Message m = null;
                            try { var msg = ser.Deserialize(new MemoryStream(b, i, size)); m = msg == null ? null : msg.Body as N3Message; }
                            catch (Exception) { if (kind == Scfu) bad++; } if (m == null && kind == KnuText) m = ParseKnuText(b, i, size); if (m == null && Environment.GetEnvironmentVariable("AOSCOUT_UNKNOWN") != null) Count(counts, "?0x" + kind.ToString("X8") + "@" + Be16(b, i + 2)); if (m == null && Environment.GetEnvironmentVariable("AOSCOUT_DUMP") == kind.ToString("X8")) Console.WriteLine("DUMP " + BitConverter.ToString(b, i, Math.Min(size, 400)));
                            if (m != null)
                            {
                                Count(counts, m.GetType().Name.Replace("Message", ""));
                                string t = Time(ts);
                                var s = m as SimpleCharFullUpdateMessage;
                                if (s != null)
                                {
                                    if ((s.Flags & SimpleCharFullUpdateFlags.IsNpc) == 0) { players++; Players.Add(s.Identity.Instance); }
                                    else { npcs++; Sighting(s, rec, t, sight, looks); }
                                }
                                else Other(m, rec, t, stream, i, ser, dialog, paths, loot, vendors, combat, lastOptions, answers, ref dlg);
                            }
                        }
                    }
                    i += size;
                }
            }
        }

        File.WriteAllText(Path.Combine(outDir, "npc-sightings.tsv"), sight.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-dialogs.tsv"), dialog.ToString(), new UTF8Encoding(false));
        var wsb = new StringBuilder("recording\tplayfield\tnpc_instance\tnpc_name\titem_id\titem_id_high\tql\titem_instance\ttime\n");
        var wseen = new HashSet<string>();
        foreach (var w in WeaponRows)
        {
            if (Players.Contains(w.Owner)) continue;   // a player's weapon: never written
            string wn; if (!NpcName.TryGetValue(w.Owner, out wn)) continue;   // owner never seen as an NPC: unknown, skip
            if (!wseen.Add(w.Rec + "|" + w.Owner + "|" + w.Inst + "|" + w.Lo)) continue;
            wsb.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\t{8}\n", w.Rec, w.Pf, w.Owner, San(wn), w.Lo, w.Hi, w.Ql, w.Inst, w.Time);
        }
        File.WriteAllText(Path.Combine(outDir, "npc-weapons.tsv"), wsb.ToString(), new UTF8Encoding(false));
        var nat = new StringBuilder("recording\tplayfield\tnpc_instance\tnpc_name\tnatural_weapons\ttime\n");
        var nseen = new HashSet<string>();
        foreach (var w in NaturalRows)
        {
            int own = int.Parse(w[2], Inv); string wn;
            if (Players.Contains(own) || !NpcName.TryGetValue(own, out wn) || !nseen.Add(w[0] + "|" + w[2] + "|" + w[4])) continue;
            nat.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\n", w[0], w[1], w[2], San(wn), w[4], w[3]);
        }
        File.WriteAllText(Path.Combine(outDir, "npc-natural-weapons.tsv"), nat.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-paths.tsv"), paths.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-corpses.tsv"), corpses.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-loot.tsv"), loot.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-vendors.tsv"), vendors.ToString(), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(outDir, "npc-combat.tsv"), combat.ToString(), new UTF8Encoding(false));
        WriteLooks(Path.Combine(outDir, "npc-looks.tsv"), looks, source);
        string sum = string.Format(Inv, "AO streams {0} (mid-stream {1}, cut by a gap {2}), frames {3}, NPC sightings {4}, players skipped {5}, decode failures {6}, NPC looks {7}, NPC dialog lines {8}\r\nmessages: {9}",
            streams, midStreams, gaps, frames, npcs, players, bad, looks.Count, dlg, string.Join(", ", counts.Select(kv => kv.Key + " " + kv.Value).ToArray()));
        File.WriteAllText(Path.Combine(outDir, "summary.txt"), sum + "\r\n");
        Console.WriteLine(sum);
        return 0;
    }

    static void Count(SortedDictionary<string, int> c, string k) { int v; c.TryGetValue(k, out v); c[k] = v + 1; }

    // a material name as sent: trailing spaces matter, so only the zero padding and the column separators go
    static string Mat(string m) { return (m ?? "").TrimEnd('\0').Replace('\t', ' ').Replace('|', ' ').Replace('\r', ' ').Replace('\n', ' '); }

    // The same client packet can be captured twice (a resend, or left-over bytes in a later segment). The client numbers its
    // packets (first two bytes), so one number to one NPC is one answer: keep the later copy. A copy counted twice would
    // push every following answer one step off.
    static void AddAnswer(List<Tuple<long, int, int, int>> answers, long ts, int npc, int answer, int number)
    {
        int k = answers.FindIndex(x => x.Item2 == npc && x.Item4 == number && Math.Abs(x.Item1 - ts) <= 60000000);
        if (k < 0) answers.Add(Tuple.Create(ts, npc, answer, number));
        else if (ts >= answers[k].Item1) answers[k] = Tuple.Create(ts, npc, answer, number);
    }

    static void Sighting(SimpleCharFullUpdateMessage s, string rec, string t, StringBuilder sight, Dictionary<string, Dictionary<string, int>> looks)
    {
        string name = San(s.Name);
        NpcName[s.Identity.Instance] = name;
        if (s.PlayfieldId.HasValue) { curPf = s.PlayfieldId.Value; NpcPlayfield[s.Identity.Instance] = curPf; }
        string tex = s.Textures == null ? "" : string.Join("|", s.Textures.Select(x => x.Place + ":" + x.Id).ToArray());
        string mesh = s.Meshes == null ? "" : string.Join("|", s.Meshes.Select(x => x.Position + ":" + x.Id + ":" + x.OverrideTextureId + ":" + x.Layer).ToArray());
        // the second texture list, by material name: clothes of humans (arms, legs, body, hands, feet) and skins of monsters.
        // "textures" is often all zero while the real outfit is here. material:texture:unknown1:unknown2, names kept exact
        string over = s.TextureOverrides == null ? "" : string.Join("|", s.TextureOverrides.Select(x => Mat(x.Material) + ":" + x.Texture + ":" + x.Unknown1 + ":" + x.Unknown2).ToArray());
        var c = s.Coordinates;
        uint av = s.Appearance == null ? 0 : s.Appearance.Value;
        var ni = s.CharacterInfo as SimpleNpcInfo;
        bool hasMs = s.Unknown1 != null && s.Unknown1.Length >= 13;
        string weapons = s.AttackWeapons == null ? "" : string.Join("|", s.AttackWeapons.Select(x => x.Unknown1 + ":" + x.Unknown2 + ":" + x.Unknown3 + ":" + x.Unknown4).ToArray());
        sight.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\t{8}\t{9}\t{10}\t{11}\t{12}\t{13}\t{14}\t{15}\t{16}\t{17}\t{18}\t{19}\t{20}\t{21}\t{22}\t{23}\t{24}\t{25}\t{26}\t{27}\n",
            rec, s.PlayfieldId, c == null ? "0" : F(c.X), c == null ? "0" : F(c.Y), c == null ? "0" : F(c.Z), s.Identity.Instance, name, s.Level,
            s.MonsterData, s.MonsterScale, s.HeadMesh, tex, mesh, t,
            av & 7, (av >> 5) & 7, (av >> 8) & 3, (av >> 3) & 3, av >> 10, s.Health - s.HealthDamage, s.Health,
            ni == null ? "" : ni.Family.ToString(Inv), ni == null ? "" : ni.UnknownData.ToString(Inv), s.VisibleTitle,
            hasMs ? s.Unknown1[12].ToString(Inv) : "", s.RunSpeedBase, weapons, over);
        string k = name + "\t" + s.MonsterData, v = s.HeadMesh + "\t" + tex + "\t" + mesh + "\t" + s.MonsterScale + "\t" + over;
        Dictionary<string, int> cnt; if (!looks.TryGetValue(k, out cnt)) looks[k] = cnt = new Dictionary<string, int>();
        int old; cnt.TryGetValue(v, out old); cnt[v] = old + 1;
    }

    // KnuBotAppendText on current AO ends right after the text (no trailing int), so the library's layout fails: read it by hand.
    // after the 28-byte frame head: byte, short, Identity target (type, instance), int, Int32 length, Latin-1 text
    static N3Message ParseKnuText(byte[] b, int i, int size)
    {
        if (size < 47) return null;
        int len = (int)U32(b, i + 43, false);
        if (len < 0 || 47 + len > size) return null;
        return new KnuBotAppendTextMessage {
            Identity = new Identity { Type = (IdentityType)(int)U32(b, i + 20, false), Instance = (int)U32(b, i + 24, false) },
            Unknown1 = (short)Be16(b, i + 29),
            Target = new Identity { Type = (IdentityType)(int)U32(b, i + 31, false), Instance = (int)U32(b, i + 35, false) },
            Unknown2 = (int)U32(b, i + 39, false),
            Text = Encoding.GetEncoding(28591).GetString(b, i + 47, len) };
    }

    static void Other(N3Message m, string rec, string t, string stream, int order, MessageSerializer ser, StringBuilder dialog, StringBuilder paths,
        StringBuilder loot, StringBuilder vendors, StringBuilder combat, Dictionary<int, Tuple<long, string[]>> lastOptions,
        List<Tuple<long, int, int, int>> answers, ref int dlg)
    {
        int pf = curPf;
        // ---- NPC weapons: the server sends each carried weapon item (owner, template ids 702/703, QL 701) ----
        var sw = m as SpecialAttackWeaponMessage;
        if (sw != null)
        {
            if (sw.Specials != null && sw.Specials.Length > 0)
                NaturalRows.Add(new[] { rec, "" + pf, "" + sw.Identity.Instance, t, string.Join("|", sw.Specials.Select(x => x.Unknown1 + ":" + x.Unknown2 + ":" + x.Unknown3 + ":" + San(x.Unknown4)).ToArray()) });
            return;
        }
        var wi = m as WeaponItemFullUpdateMessage;
        if (wi != null)
        {
            var st = new Dictionary<int, uint>();
            foreach (var x in wi.Stats ?? new GameTuple<CharacterStat, uint>[0]) st[(int)x.Value1] = x.Value2;
            uint lo, hi, ql;
            if (wi.Owner.Instance != 0 && st.TryGetValue(702, out lo) && lo > 0)
            {
                st.TryGetValue(703, out hi); st.TryGetValue(701, out ql);
                WeaponRows.Add(new WRow { Rec = rec, Pf = wi.PlayfieldId, Owner = wi.Owner.Instance, Lo = (int)lo, Hi = (int)(hi > 0 ? hi : lo), Ql = (int)ql, Inst = wi.Identity.Instance, Time = t });
            }
            return;
        }
        // ---- NPC dialog (AoLooks rows) and the chosen answer ----
        string kind = null, text = ""; Identity target = m.Identity;
        var a = m as KnuBotAppendTextMessage; var l = m as KnuBotAnswerListMessage;
        var op = m as KnuBotOpenChatWindowMessage; var cl = m as KnuBotCloseChatWindowMessage; var ch = m as ChatTextMessage;
        if (a != null) { kind = "text"; text = a.Text; target = a.Target; }
        else if (l != null) { kind = "options"; target = l.Target; text = l.DialogOptions == null ? "" : string.Join(" || ", l.DialogOptions.Select((d, n) => (n + 1) + ") " + d.Text).ToArray()); }
        else if (op != null) { kind = "open"; target = op.Target; }
        else if (cl != null) { kind = "close"; target = cl.Target; }
        else if (ch != null) { kind = "npc-says"; text = ch.Text; }
        if (kind != null)
        {
            int npc = NpcName.ContainsKey(m.Identity.Instance) ? m.Identity.Instance : target.Instance;
            string name; NpcName.TryGetValue(npc, out name);
            if (ch != null && name == null) return;   // chat from a player: skip
            // before this NPC's next line: the answer the player sent to its last options, if any (by time)
            Tuple<long, string[]> lo;
            if (kind != "options" && lastOptions.TryGetValue(npc, out lo))
            {
                // the server's times are per inflated chunk (coarse, seen up to ~12 s off), so take this NPC's next unused answer within 60 s, in order
                var ans = answers.Where(x => x.Item2 == npc && Math.Abs(x.Item1 - lo.Item1) <= 60000000).OrderBy(x => x.Item1).FirstOrDefault();
                if (ans != null && ans.Item3 >= 0 && ans.Item3 < lo.Item2.Length)
                {
                    dialog.AppendFormat(Inv, "{0}\t{1}\t{2}\tchosen\t{3}\t{4}\t{5}\t{6}\n", rec, stream, order, npc, name ?? "", (ans.Item3 + 1) + ") " + San(lo.Item2[ans.Item3]), Time(ans.Item1));
                    answers.Remove(ans);
                }
                lastOptions.Remove(npc);
            }
            if (l != null && l.DialogOptions != null)
                lastOptions[npc] = Tuple.Create(ParseTime(t), l.DialogOptions.Select(d => d.Text).ToArray());
            dialog.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\n", rec, stream, order, kind, npc, name ?? "", San(text), t);
            dlg++;
            return;
        }
        // ---- paths: FollowTarget (coordinate lists, walk 0x18 / run 0x19) and CharDCMove of NPCs ----
        var ft = m as FollowTargetMessage;
        if (ft != null && IsNpc(m.Identity))
        {
            var fc = ft.Info as FollowCoordinateInfo;
            var fp = ft.Info as FollowPositionInfo;
            var ftt = ft.Info as FollowTargetInfo;
            if (fc != null)
            {
                var pts = new List<string>();
                if (fc.CurrentCoordinates != null) pts.Add(F(fc.CurrentCoordinates.X) + "," + F(fc.CurrentCoordinates.Y) + "," + F(fc.CurrentCoordinates.Z));
                if (fc.Coordinates != null) pts.AddRange(fc.Coordinates.Select(p => F(p.X) + "," + F(p.Y) + "," + F(p.Z)));
                if (fc.EndCoordinates != null) pts.Add(F(fc.EndCoordinates.X) + "," + F(fc.EndCoordinates.Y) + "," + F(fc.EndCoordinates.Z));
                var e = fc.EndCoordinates;
                paths.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\tpath\t{4}\t{5}\t{6}\t{7}\t{8}\n", rec, t, pf, Who(m.Identity), fc.MoveMode,
                    e == null ? "" : F(e.X), e == null ? "" : F(e.Y), e == null ? "" : F(e.Z), string.Join(" ", pts.ToArray()));
            }
            else if (fp != null && fp.Coordinates != null)
                paths.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\tgoto\t{4}\t{5}\t{6}\t{7}\t\n", rec, t, pf, Who(m.Identity), fp.MoveType, F(fp.Coordinates.X), F(fp.Coordinates.Y), F(fp.Coordinates.Z));
            else if (ftt != null)
                paths.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\tfollow\t{4}\t{5}\t{6}\t{7}\t{8}\n", rec, t, pf, Who(m.Identity), ftt.MoveType, F(ftt.X), F(ftt.Y), F(ftt.Z), IsNpc(ftt.Target) ? "npc " + ftt.Target.Instance : "player");
            return;
        }
        var mv = m as CharDCMoveMessage;
        if (mv != null && IsNpc(m.Identity) && mv.Coordinates != null)
        {
            paths.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\tmove\t{4}\t{5}\t{6}\t{7}\t\n", rec, t, pf, Who(m.Identity), mv.MoveType, F(mv.Coordinates.X), F(mv.Coordinates.Y), F(mv.Coordinates.Z));
            return;
        }
        // ---- vendors ----
        var su = m as ShopUpdateMessage;
        if (su != null && su.VendingMachineSlots != null)
        {
            foreach (var slot in su.VendingMachineSlots.Where(x => x != null && x.ItemLowId != 0))
                vendors.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\n", rec, t, pf, Who(m.Identity), slot.ItemLowId, slot.ItemHighId, slot.Quality);
            return;
        }
        // ---- loot: the contents of a corpse ----
        var iu = m as InventoryUpdateMessage;
        if (iu != null && iu.BagIdentity != null && iu.BagIdentity.Type == IdentityType.Corpse && iu.Entries != null)
        {
            string dead; if (!CorpseOf.TryGetValue(iu.BagIdentity.Instance, out dead)) dead = "\t";
            foreach (var e in iu.Entries)
                loot.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\n", rec, t, iu.BagIdentity.Instance, dead, e.Slotnumber, e.LowId, e.HighId, e.Quality);
            return;
        }
        // ---- combat: rows only where an NPC is involved ----
        var at = m as AttackInfoMessage; var ms = m as MissedAttackInfoMessage; var hd = m as HealthDamageMessage; var cn = m as CastNanoSpellMessage;
        if (at != null && (IsNpc(m.Identity) || IsNpc(at.Target)))
            combat.AppendFormat(Inv, "{0}\t{1}\t{2}\tattack\t{3}\t{4}\t{5} {6} {7} {8} {9} {10}\n", rec, t, pf, Who(m.Identity), Who(at.Target), at.Unknown1, at.Unknown2, at.Unknown3, at.Unknown4, at.Unknown5, at.Unknown6);
        else if (ms != null && (IsNpc(m.Identity) || IsNpc(ms.Unknown3) || IsNpc(ms.Unknown4)))
            combat.AppendFormat(Inv, "{0}\t{1}\t{2}\tmiss\t{3}\t{4}\t{5} {6} {7}\n", rec, t, pf, Who(m.Identity), Who(ms.Unknown4), ms.Unknown1, ms.Unknown2, ms.Unknown5);
        else if (hd != null && (IsNpc(m.Identity) || IsNpc(hd.Target)))
            combat.AppendFormat(Inv, "{0}\t{1}\t{2}\tdamage\t{3}\t{4}\t{5} {6} {7} {8} {9}\n", rec, t, pf, Who(hd.Target), Who(m.Identity), hd.Unknown1, hd.Unknown2, hd.Unknown3, hd.Unknown4, hd.Unknown5);
        else if (cn != null && IsNpc(cn.Caster))
            combat.AppendFormat(Inv, "{0}\t{1}\t{2}\tnano\t{3}\t{4}\tnano {5}\n", rec, t, pf, Who(cn.Caster), Who(cn.Target), cn.NanoId);
    }

    static long ParseTime(string t)
    {
        DateTime d;
        if (DateTime.TryParseExact(t, "yyyy-MM-dd HH:mm:ss.fff", Inv, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out d))
            return (d - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / 10;
        return 0;
    }

    // modern-anarchy-online n3.rs corpse_stats: data at 9; +28 when that word is 0; +22; an x3f1 count; (stat, value) pairs
    static void WriteCorpse(StringBuilder o, string rec, long ts, int corpse, byte[] d)
    {
        Func<int, uint?> word = at => at + 4 <= d.Length ? (uint?)U32(d, at, false) : null;
        int p = 9;
        if (word(p) == 0) p += 28;
        p += 8 + 4 + 8 + 2;
        var stats = new List<KeyValuePair<uint, uint>>();
        uint? count = word(p);
        if (count.HasValue && count.Value % 0x3f1 == 0 && count.Value / 0x3f1 >= 1 && count.Value / 0x3f1 < 1000)
            for (int k = 0; k < (int)(count.Value / 0x3f1) - 1; k++)
            {
                uint? s = word(p + 4 + 8 * k), v = word(p + 8 + 8 * k);
                if (!s.HasValue || !v.HasValue) break;
                stats.Add(new KeyValuePair<uint, uint>(s.Value, v.Value));
            }
        Func<uint, string> get = st => stats.Where(x => x.Key == st).Select(x => x.Value.ToString(Inv)).FirstOrDefault() ?? "";
        string dead = get(416), name = "";
        int di; if (int.TryParse(dead, out di) && NpcName.ContainsKey(di)) name = NpcName[di];
        if (dead != "" && (int.TryParse(dead, out di) && Players.Contains(di))) { dead = "player"; name = ""; }
        CorpseOf[corpse] = dead + "\t" + name;
        o.AppendFormat(Inv, "{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\t{8}\t{9}\t{10}\n", rec, Time(ts), curPf, corpse, dead, name,
            get(42), get(360), get(4), get(59), dead == "player" ? "" : string.Join("|", stats.Select(x => x.Key + "=" + x.Value).ToArray()));
    }

    static void WriteLooks(string path, Dictionary<string, Dictionary<string, int>> looks, string source)
    {
        var o = new StringBuilder();
        o.Append("# NPC looks decoded from SimpleCharFullUpdate in own-traffic recordings (AoScout). key = |name; one look per\n");
        o.Append("# name and body, the most seen. texN = place N (0 hands,1 body,2 feet,3 arms,4 legs); mesh = pos:mesh:override:layer; override = material:texture:unknown1:unknown2.\n");
        o.Append("key\tstat\tvalue\tsource\n");
        foreach (var kv in looks.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            string[] nk = kv.Key.Split('\t');
            var best = kv.Value.OrderByDescending(x => x.Value).First();
            string[] p = best.Key.Split('\t');   // head, tex, mesh, scale
            string key = "|" + nk[0], src = source + "; seen " + kv.Value.Values.Sum() + "x";
            o.AppendFormat("{0}\t359\t{1}\t{2}\n", key, nk[1], src);
            if (p[3] != "" && p[3] != "0") o.AppendFormat("{0}\t360\t{1}\t{2}\n", key, p[3], src);
            if (p[0] != "") o.AppendFormat("{0}\t64\t{1}\t{2}\n", key, p[0], src);
            foreach (string t in p[1].Split(new[] { '|' }, StringSplitOptions.RemoveEmptyEntries))
            { string[] tv = t.Split(':'); if (tv[1] != "0") o.AppendFormat("{0}\ttex{1}\t{2}\t{3}\n", key, tv[0], tv[1], src); }
            foreach (string m in p[2].Split(new[] { '|' }, StringSplitOptions.RemoveEmptyEntries))
                if (m != "0:0:0:4") o.AppendFormat("{0}\tmesh\t{1}\t{2}\n", key, m, src);
            foreach (string v in p[4].Split(new[] { '|' }, StringSplitOptions.RemoveEmptyEntries)) o.AppendFormat("{0}\toverride\t{1}\t{2}\n", key, v, src);
        }
        File.WriteAllText(path, o.ToString(), new UTF8Encoding(false));
    }
}
