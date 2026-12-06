#if UFI_STANDALONE
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace UfiGateway
{
    internal static class GatewayDnsTests
    {
        private enum ReplyMode { Drop, Answer, ServerFailure, NotFound }

        private sealed class DnsStub : IDisposable
        {
            private readonly UdpClient socket;
            private readonly Thread thread;
            private readonly ReplyMode mode;
            private volatile bool stop;
            private int requests;

            internal DnsStub(ReplyMode replyMode)
            {
                mode = replyMode;
                socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Client.ReceiveTimeout = 100;
                thread = new Thread(Receive);
                thread.IsBackground = true;
                thread.Name = "Gateway DNS offline test";
                thread.Start();
            }

            internal int Port { get { return ((IPEndPoint)socket.Client.LocalEndPoint).Port; } }
            internal int Requests { get { return Interlocked.CompareExchange(ref requests, 0, 0); } }

            private void Receive()
            {
                while (!stop)
                {
                    try
                    {
                        IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                        byte[] query = socket.Receive(ref remote);
                        Interlocked.Increment(ref requests);
                        if (mode == ReplyMode.Drop) continue;
                        byte[] response = Response(query, mode);
                        socket.Send(response, response.Length, remote);
                    }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { return; }
                }
            }

            internal static byte[] Response(byte[] query, ReplyMode mode)
            {
                if (query == null || query.Length < 12) throw new ArgumentException("DNS query header required.");
                byte[] response = (byte[])query.Clone();
                response[2] = 0x81;
                response[3] = (byte)(0x80 | (mode == ReplyMode.ServerFailure ? 2 : mode == ReplyMode.NotFound ? 3 : 0));
                response[4] = 0; response[5] = 1;
                response[6] = 0; response[7] = (byte)(mode == ReplyMode.Answer ? 1 : 0);
                response[8] = response[9] = response[10] = response[11] = 0;
                if (mode != ReplyMode.Answer) return response;
                byte[] answer = new byte[] { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99 };
                byte[] result = new byte[query.Length + answer.Length];
                Buffer.BlockCopy(response, 0, result, 0, response.Length);
                Buffer.BlockCopy(answer, 0, result, query.Length, answer.Length);
                return result;
            }

            public void Dispose()
            {
                stop = true;
                socket.Close();
                thread.Join(1000);
            }
        }

        private sealed class UdpSink : IDisposable
        {
            private readonly UdpClient socket;
            private readonly Thread thread;
            private volatile bool stop;

            internal UdpSink()
            {
                socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Client.ReceiveTimeout = 100;
                thread = new Thread(Drain);
                thread.IsBackground = true;
                thread.Name = "Gateway UDP offline sink";
                thread.Start();
            }

            internal int Port { get { return ((IPEndPoint)socket.Client.LocalEndPoint).Port; } }

            private void Drain()
            {
                while (!stop)
                {
                    try
                    {
                        IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                        socket.Receive(ref remote);
                    }
                    catch (SocketException) { }
                    catch (ObjectDisposedException) { return; }
                }
            }

            public void Dispose()
            {
                stop = true;
                socket.Close();
                thread.Join(1000);
            }
        }

        private sealed class LoopbackTcpEcho : IDisposable
        {
            private readonly TcpListener listener;
            private readonly Socket server;
            private readonly Thread thread;
            private readonly object gate = new object();
            private Socket peer;
            private bool stop;

            internal LoopbackTcpEcho()
            {
                listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                server = listener.Server;
                thread = new Thread(Echo);
                thread.IsBackground = true;
                thread.Name = "Gateway TCP offline echo";
                thread.Start();
            }

            internal int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

            private void Echo()
            {
                try
                {
                    if (!server.Poll(30000000, SelectMode.SelectRead)) return;
                    using (Socket accepted = server.Accept())
                    {
                        lock (gate) { if (stop) return; peer = accepted; }
                        accepted.ReceiveTimeout = 5000; accepted.SendTimeout = 2000;
                        byte[] payload = new byte[4];
                        for (int read = 0; read < payload.Length; )
                        {
                            int n = accepted.Receive(payload, read, payload.Length - read, SocketFlags.None);
                            if (n == 0) return;
                            read += n;
                        }
                        for (int sent = 0; sent < payload.Length; )
                        {
                            int n = accepted.Send(payload, sent, payload.Length - sent, SocketFlags.None);
                            if (n == 0) return;
                            sent += n;
                        }
                    }
                }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
            }

            public void Dispose()
            {
                lock (gate) { stop = true; if (peer != null) peer.Close(); }
                listener.Stop();
                Check(thread.Join(1000), "dedicated loopback echo thread stopped");
            }
        }

        private static int assertions;
        private static void Check(bool condition, string message)
        {
            assertions++;
            if (!condition) throw new Exception("DNS SELFTEST: " + message);
        }

        private static byte[] Query()
        {
            byte[] qname = new byte[] { 7, 101, 120, 97, 109, 112, 108, 101, 4, 116, 101, 115, 116, 0 };
            byte[] query = new byte[12 + qname.Length + 4];
            query[0] = 0x12; query[1] = 0x34;
            query[2] = 1; query[5] = 1;
            Buffer.BlockCopy(qname, 0, query, 12, qname.Length);
            query[12 + qname.Length + 2] = 1;
            return query;
        }

        private static ushort Checksum(byte[] bytes, int start, int count)
        {
            uint sum = 0;
            int end = start + count, i;
            for (i = start; i + 1 < end; i += 2) sum += (uint)((bytes[i] << 8) | bytes[i + 1]);
            if (i < end) sum += (uint)(bytes[i] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
            return (ushort)~sum;
        }

        private static void Put16(byte[] bytes, int offset, int value)
        {
            bytes[offset] = (byte)(value >> 8); bytes[offset + 1] = (byte)value;
        }

        private static byte[] UdpFrame(string sourceIp, int sourcePort, string destinationIp, int destinationPort, byte[] payload)
        {
            byte[] segment = new byte[8 + payload.Length];
            Put16(segment, 0, sourcePort); Put16(segment, 2, destinationPort); Put16(segment, 4, segment.Length);
            Buffer.BlockCopy(payload, 0, segment, 8, payload.Length);
            byte[] frame = FrameIp(segment, 17, sourceIp, destinationIp);
            byte[] pseudo = new byte[12 + segment.Length];
            Buffer.BlockCopy(frame, 26, pseudo, 0, 8); pseudo[9] = 17; Put16(pseudo, 10, segment.Length);
            Buffer.BlockCopy(segment, 0, pseudo, 12, segment.Length);
            ushort sum = Checksum(pseudo, 0, pseudo.Length);
            if (sum == 0) sum = 0xffff;
            Put16(frame, 40, sum);
            return frame;
        }

        private static byte[] TcpSynFrame(string sourceIp, int sourcePort, string destinationIp, int destinationPort)
        {
            byte[] tcp = new byte[20]; Put16(tcp, 0, sourcePort); Put16(tcp, 2, destinationPort);
            tcp[4] = 0x10; tcp[7] = 0x01; tcp[12] = 0x50; tcp[13] = 0x02; Put16(tcp, 14, 4096);
            byte[] frame = FrameIp(tcp, 6, sourceIp, destinationIp);
            byte[] pseudo = new byte[12 + tcp.Length]; Buffer.BlockCopy(frame, 26, pseudo, 0, 8);
            pseudo[9] = 6; Put16(pseudo, 10, tcp.Length); Buffer.BlockCopy(tcp, 0, pseudo, 12, tcp.Length);
            Put16(frame, 50, Checksum(pseudo, 0, pseudo.Length));
            return frame;
        }

        private static uint U32(byte[] bytes, int offset)
        {
            return ((uint)bytes[offset] << 24) | ((uint)bytes[offset + 1] << 16) | ((uint)bytes[offset + 2] << 8) | bytes[offset + 3];
        }

        private static byte[] TcpAckFrame(byte[] syn, byte[] synAck, byte[] payload)
        {
            byte[] frame = new byte[syn.Length + payload.Length];
            Buffer.BlockCopy(syn, 0, frame, 0, syn.Length);
            Buffer.BlockCopy(payload, 0, frame, syn.Length, payload.Length);
            Put16(frame, 16, frame.Length - 14);
            Put16(frame, 24, 0); Put16(frame, 24, Checksum(frame, 14, 20));
            Buffer.BlockCopy(synAck, 42, frame, 38, 4);
            uint ack = unchecked(U32(synAck, 38) + 1u);
            for (int i = 0; i < 4; i++) frame[42 + i] = (byte)(ack >> (24 - 8 * i));
            frame[47] = 0x18; Put16(frame, 50, 0);
            int length = frame.Length - 34;
            byte[] pseudo = new byte[12 + length];
            Buffer.BlockCopy(frame, 26, pseudo, 0, 8); pseudo[9] = 6; Put16(pseudo, 10, length);
            Buffer.BlockCopy(frame, 34, pseudo, 12, length);
            Put16(frame, 50, Checksum(pseudo, 0, pseudo.Length));
            return frame;
        }

        private static byte[] FrameIp(byte[] payload, byte protocol, string source, string destination)
        {
            byte[] frame = new byte[34 + payload.Length];
            for (int i = 0; i < 6; i++) frame[i] = 0xff;
            Buffer.BlockCopy(payload == null ? new byte[6] : GatewayTestMac(), 0, frame, 6, 6);
            Put16(frame, 12, 0x0800); frame[14] = 0x45;
            Put16(frame, 16, 20 + payload.Length); frame[22] = 64; frame[23] = protocol;
            Buffer.BlockCopy(IPAddress.Parse(source).GetAddressBytes(), 0, frame, 26, 4);
            Buffer.BlockCopy(IPAddress.Parse(destination).GetAddressBytes(), 0, frame, 30, 4);
            Put16(frame, 24, Checksum(frame, 14, 20));
            Buffer.BlockCopy(payload, 0, frame, 34, payload.Length);
            return frame;
        }

        private static byte[] GatewayTestMac()
        {
            return new byte[] { 0x02, 0x00, 0x00, 0x44, 0x55, 0x66 };
        }

        private static byte[] TakeResponse(List<byte[]> output, object gate, int before, int waitMilliseconds)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(waitMilliseconds);
            while (DateTime.UtcNow < end)
            {
                lock (gate) if (output.Count > before) return output[before];
                Thread.Sleep(10);
            }
            return null;
        }

        private static int U16(byte[] bytes, int offset) { return (bytes[offset] << 8) | bytes[offset + 1]; }

        private static void CheckDnsReply(byte[] frame, int sourcePort, int expectedRcode)
        {
            Check(frame != null && frame.Length >= 54, "DNS reply arrived");
            Check(new IPAddress(new byte[] { frame[26], frame[27], frame[28], frame[29] }).Equals(IPAddress.Parse("192.168.5.1")), "reply originates from gateway IP");
            Check(new IPAddress(new byte[] { frame[30], frame[31], frame[32], frame[33] }).Equals(IPAddress.Parse("192.168.5.160")), "reply returns to phone IP");
            Check(U16(frame, 34) == 53 && U16(frame, 36) == sourcePort, "reply uses DNS source port and original client port");
            Check(U16(frame, 42) == 0x1234 && (frame[44] & 0x80) != 0 && (frame[45] & 15) == expectedRcode, "reply transaction id, QR and RCODE are preserved");
        }

        private static GatewayConfig Config(DnsStub primary, DnsStub fallback, int flowLimit)
        {
            return new GatewayConfig {
                PrivateIp = "192.168.5.1", PrivateMac = GatewayTestMac(), PublicIp = "127.0.0.1",
                DnsIp = "127.0.0.1", DnsFallbackIp = "127.0.0.1",
                DnsPort = primary.Port, DnsFallbackPort = fallback.Port,
                DnsTimeoutMilliseconds = 120, FlowLimit = flowLimit
            };
        }

        private static byte[] Ask(GatewayCore core, List<byte[]> output, object gate, int sourcePort)
        {
            int before; lock (gate) before = output.Count;
            Check(core.HandleFrame(UdpFrame("192.168.5.160", sourcePort, "192.168.5.1", 53, Query())), "DNS query consumed locally");
            return TakeResponse(output, gate, before, 2500);
        }

        private static void TestThreadPoolStarvation()
        {
            using (DnsStub primary = new DnsStub(ReplyMode.Answer))
            using (DnsStub fallback = new DnsStub(ReplyMode.Answer))
            using (LoopbackTcpEcho echo = new LoopbackTcpEcho())
            {
                object gate = new object(); List<byte[]> output = new List<byte[]>();
                using (GatewayCore core = new GatewayCore(Config(primary, fallback, 4), delegate(byte[] b) { lock (gate) output.Add(b); }, null))
                {
                    int minWorkers, minIo, maxWorkers, maxIo;
                    ThreadPool.GetMinThreads(out minWorkers, out minIo);
                    ThreadPool.GetMaxThreads(out maxWorkers, out maxIo);
                    int workers = Math.Max(2, Environment.ProcessorCount), queued = 0;
                    ManualResetEvent release = new ManualResetEvent(false);
                    CountdownEvent entered = new CountdownEvent(workers), exited = new CountdownEvent(workers);
                    try
                    {
                        Check(!Thread.CurrentThread.IsThreadPoolThread, "starvation test driver must not occupy a pool worker");
                        if (maxWorkers < workers) Check(ThreadPool.SetMaxThreads(workers, maxIo), "allow requested worker minimum");
                        Check(ThreadPool.SetMinThreads(workers, minIo), "set starvation worker minimum without changing I/O minimum");
                        Check(ThreadPool.SetMaxThreads(workers, maxIo), "cap starvation workers without changing I/O maximum");
                        for (int i = 0; i < workers; i++)
                        {
                            Check(ThreadPool.QueueUserWorkItem(delegate(object state) {
                                try { entered.Signal(); release.WaitOne(); }
                                finally { exited.Signal(); }
                            }), "queue blocking worker");
                            queued++;
                        }
                        Check(entered.Wait(10000), "all public workers entered their blocking callbacks");
                        int available, availableIo;
                        ThreadPool.GetAvailableThreads(out available, out availableIo);
                        Check(available == 0, "public worker pool is saturated before DNS or TCP traffic");

                        System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
                        Check(core.HandleFrame(UdpFrame("192.168.5.160", 40400, "192.168.5.1", 53, Query())), "starved DNS query consumed locally");
                        byte[] dns = TakeResponse(output, gate, 0, Math.Max(0, 2000 - (int)clock.ElapsedMilliseconds));
                        Check(dns != null && clock.ElapsedMilliseconds <= 2000, "loopback DNS must answer within two seconds while public workers remain blocked");
                        CheckDnsReply(dns, 40400, 0);

                        int before; lock (gate) before = output.Count;
                        byte[] syn = TcpSynFrame("192.168.5.160", 40401, "127.0.0.1", echo.Port);
                        clock.Restart();
                        Check(core.HandleFrame(syn), "starved loopback TCP SYN consumed");
                        byte[] synAck = TakeResponse(output, gate, before, Math.Max(0, 2000 - (int)clock.ElapsedMilliseconds));
                        Check(synAck != null && synAck.Length >= 54 && clock.ElapsedMilliseconds <= 2000 && synAck[23] == 6 &&
                            U16(synAck, 34) == echo.Port && U16(synAck, 36) == 40401 && (synAck[47] & 0x17) == 0x12 &&
                            U32(synAck, 42) == 0x10000002u, "new loopback TCP connection must receive SYN-ACK while public workers remain blocked");

                        byte[] payload = new byte[] { 112, 105, 110, 103 };
                        List<byte> echoed = new List<byte>();
                        lock (gate) before = output.Count;
                        clock.Restart();
                        Check(core.HandleFrame(TcpAckFrame(syn, synAck, payload)), "starved TCP ACK with short payload consumed");
                        while (echoed.Count < payload.Length && clock.ElapsedMilliseconds < 2000)
                        {
                            byte[] frame = TakeResponse(output, gate, before, Math.Max(0, 2000 - (int)clock.ElapsedMilliseconds));
                            if (frame == null) break;
                            before++;
                            if (frame.Length < 54 || frame[23] != 6 || U16(frame, 34) != echo.Port || U16(frame, 36) != 40401) continue;
                            int start = 34 + (frame[46] >> 4) * 4, end = 14 + U16(frame, 16);
                            Check(start >= 54 && start <= end && end <= frame.Length, "echo TCP payload bounds are valid");
                            for (int i = start; i < end; i++) echoed.Add(frame[i]);
                        }
                        Check(echoed.Count == payload.Length && clock.ElapsedMilliseconds <= 2000, "loopback TCP data must return within two seconds while public workers remain blocked");
                        for (int i = 0; i < payload.Length; i++) Check(echoed[i] == payload[i], "loopback TCP echo preserves payload bytes");
                    }
                    finally
                    {
                        release.Set();
                        for (int i = queued; i < workers; i++) exited.Signal();
                        bool restored = ThreadPool.SetMaxThreads(Math.Max(maxWorkers, workers), maxIo);
                        restored = ThreadPool.SetMinThreads(minWorkers, minIo) && restored;
                        restored = ThreadPool.SetMaxThreads(maxWorkers, maxIo) && restored;
                        bool drained = exited.Wait(5000);
                        // On timeout retain the events so late callbacks cannot access disposed handles.
                        if (drained) { entered.Dispose(); exited.Dispose(); release.Dispose(); }
                        Check(drained, "all blocking workers exited before disposing their synchronization objects");
                        Check(restored, "original ThreadPool worker and I/O limits restored");
                    }
                }
            }
        }

        private static void TestTimeoutFailover()
        {
            using (DnsStub primary = new DnsStub(ReplyMode.Drop))
            using (DnsStub fallback = new DnsStub(ReplyMode.Answer))
            {
                object gate = new object(); List<byte[]> output = new List<byte[]>(); GatewayConfig config = Config(primary, fallback, 1);
                using (GatewayCore core = new GatewayCore(config, delegate(byte[] b) { lock (gate) output.Add(b); }, null))
                using (UdpSink sink = new UdpSink())
                {
                    Check(core.HandleFrame(UdpFrame("192.168.5.160", 40100, "127.0.0.1", sink.Port, new byte[] { 1 })), "ordinary UDP flow consumes one shared slot");
                    DateTime deadline = DateTime.UtcNow.AddSeconds(1);
                    while (DateTime.UtcNow < deadline && !core.GetStats().Contains("udpFlows=1")) Thread.Sleep(5);
                    Check(core.GetStats().Contains("udpFlows=1"), "normal flow filled the configured test cap");
                    Check(core.HandleFrame(UdpFrame("192.168.5.160", 40101, "127.0.0.1", sink.Port, new byte[] { 2 })), "second UDP frame is safely consumed at the flow cap");
                    byte[] reply = Ask(core, output, gate, 40102);
                    CheckDnsReply(reply, 40102, 0);
                    Check(primary.Requests == 1 && fallback.Requests == 1, "only timed-out primary is retried once through secondary DNS");
                    string stats = core.GetStats();
                    Check(stats.Contains("flowLimit=1") && stats.Contains("udpRejected=1") && stats.Contains("dnsFallbacks=1"), "cap and DNS fallback counters are observable without client identity");
                }
            }
        }

        private static void TestServFailFailover()
        {
            using (DnsStub primary = new DnsStub(ReplyMode.ServerFailure))
            using (DnsStub fallback = new DnsStub(ReplyMode.Answer))
            {
                object gate = new object(); List<byte[]> output = new List<byte[]>();
                using (GatewayCore core = new GatewayCore(Config(primary, fallback, 4), delegate(byte[] b) { lock (gate) output.Add(b); }, null))
                {
                    byte[] reply = Ask(core, output, gate, 40200);
                    CheckDnsReply(reply, 40200, 0);
                    Check(primary.Requests == 1 && fallback.Requests == 1, "DNS SERVFAIL permits exactly one bounded fallback");
                    Check(core.GetStats().Contains("dnsServFailovers=1"), "DNS SERVFAIL fallback counter increments");
                }
            }
        }

        private static void TestNxDomainDoesNotFailOver()
        {
            using (DnsStub primary = new DnsStub(ReplyMode.NotFound))
            using (DnsStub fallback = new DnsStub(ReplyMode.Answer))
            {
                object gate = new object(); List<byte[]> output = new List<byte[]>();
                using (GatewayCore core = new GatewayCore(Config(primary, fallback, 4), delegate(byte[] b) { lock (gate) output.Add(b); }, null))
                {
                    byte[] reply = Ask(core, output, gate, 40300);
                    CheckDnsReply(reply, 40300, 3);
                    Check(primary.Requests == 1 && fallback.Requests == 0, "NXDOMAIN is a valid final answer, not a transient retry condition");
                    Check(core.GetStats().Contains("dnsFallbacks=0"), "valid negative DNS answer does not increment fallback");
                }
            }
        }

        internal static int Run()
        {
            assertions = 0;
            TestThreadPoolStarvation();
            TestTimeoutFailover();
            TestServFailFailover();
            TestNxDomainDoesNotFailOver();
            return assertions;
        }
    }
}
#endif
