using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace UfiGateway
{
    internal static class GatewayTests
    {
#if UFI_STANDALONE
        // Locally administered, unicast test addresses; never use identifiers from a capture.
        private static readonly byte[] ClientMac = { 0x02, 0x00, 0x00, 0x11, 0x22, 0x33 };
        private static readonly byte[] ServerMac = { 0x02, 0x00, 0x00, 0x44, 0x55, 0x66 };
#else
        private static readonly byte[] ClientMac = { 0x02, 0x00, 0x00, 0x11, 0x22, 0x33 };
        private static readonly byte[] ServerMac = { 0x02, 0x00, 0x00, 0x44, 0x55, 0x66 };
#endif
        private static int assertions;

        private static void Check(bool condition, string message)
        {
            assertions++;
            if (!condition) throw new Exception("SELFTEST: " + message);
        }

        private static ushort U16(byte[] b, int o) { return (ushort)((b[o] << 8) | b[o + 1]); }
        private static void Put16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
        private static ushort Checksum(byte[] b, int start, int count)
        {
            uint sum = 0;
            int end = start + count;
            int i;
            for (i = start; i + 1 < end; i += 2) sum += (uint)U16(b, i);
            if (i < end) sum += (uint)(b[i] << 8);
            while ((sum >> 16) != 0) sum = (sum & 65535) + (sum >> 16);
            return (ushort)~sum;
        }

        private static byte[] FrameIp(byte[] payload, byte protocol, string source, string destination, bool broadcast)
        {
            byte[] b = new byte[34 + payload.Length];
            for (int i = 0; i < 6; i++) b[i] = broadcast ? (byte)255 : ServerMac[i];
            Buffer.BlockCopy(ClientMac, 0, b, 6, 6);
            Put16(b, 12, 0x0800);
            b[14] = 0x45; Put16(b, 16, 20 + payload.Length); b[22] = 64; b[23] = protocol;
            Buffer.BlockCopy(IPAddress.Parse(source).GetAddressBytes(), 0, b, 26, 4);
            Buffer.BlockCopy(IPAddress.Parse(destination).GetAddressBytes(), 0, b, 30, 4);
            Put16(b, 24, Checksum(b, 14, 20));
            Buffer.BlockCopy(payload, 0, b, 34, payload.Length);
            return b;
        }

#if UFI_STANDALONE
        private const uint PhoneXid = 0x13572468u; // Synthetic DHCP transaction ID.
#else
        private const uint PhoneXid = 0x2468ACE0u;
#endif

        private static void AddIpOption(List<byte> options, byte code, IPAddress value)
        {
            options.Add(code); options.Add(4); options.AddRange(value.GetAddressBytes());
        }

        private static byte[] DhcpFrame(uint xid, int flags, List<byte> options)
        {
            byte[] udp = new byte[8 + 240 + options.Count];
            Put16(udp, 0, 68); Put16(udp, 2, 67); Put16(udp, 4, udp.Length);
            int h = 8;
            udp[h] = 1; udp[h + 1] = 1; udp[h + 2] = 6;
            Put16(udp, h + 4, (int)(xid >> 16)); Put16(udp, h + 6, (int)(xid & 0xffff));
            Put16(udp, h + 10, flags);
            Buffer.BlockCopy(ClientMac, 0, udp, h + 28, 6);
            udp[h + 236] = 99; udp[h + 237] = 130; udp[h + 238] = 83; udp[h + 239] = 99;
            options.CopyTo(udp, h + 240);
            return FrameIp(udp, 17, "0.0.0.0", "255.255.255.255", true);
        }

        private static byte[] Dhcp(byte type, string requested, bool serverId)
        {
            List<byte> options = new List<byte>(new byte[] { 0, 53, 1, type, 61, 7, 1 });
            options.AddRange(ClientMac);
            if (requested != null) AddIpOption(options, 50, IPAddress.Parse(requested));
            if (serverId) AddIpOption(options, 54, IPAddress.Parse("192.168.5.1"));
            options.AddRange(new byte[] { 55, 5, 1, 3, 6, 51, 54, 255 });
            return DhcpFrame(0x12345678u, 0x8000, options);
        }

        private static byte[] PhoneDhcp(byte type, IPAddress requested, IPAddress serverId)
        {
            List<byte> options = new List<byte>(new byte[] { 53, 1, type, 61, 7, 1 });
            options.AddRange(ClientMac);
            // Match the captured option length/order without retaining the phone's hostname.
            byte[] hostname = System.Text.Encoding.ASCII.GetBytes("offline-phone-fixture-01");
            options.Add(12); options.Add((byte)hostname.Length); options.AddRange(hostname);
            if (requested != null) AddIpOption(options, 50, requested);
            if (serverId != null) AddIpOption(options, 54, serverId);
            options.Add(255);
            byte[] frame = DhcpFrame(PhoneXid, 0, options);
            int udp = 14 + (frame[14] & 15) * 4;
            ushort sum = UdpChecksum(frame, udp, U16(frame, udp + 4));
            Put16(frame, udp + 6, sum == 0 ? 0xffff : sum);
            return frame;
        }

        private static Dictionary<int, byte[]> ReadOptions(byte[] frame)
        {
            Check(frame != null && frame.Length >= 42, "DHCP response has Ethernet, IPv4, and UDP headers");
            int ihl = (frame[14] & 15) * 4;
            int ipLength = U16(frame, 16);
            int udp = 14 + ihl;
            Check(ihl >= 20 && ipLength >= ihl + 8 + 240 && 14 + ipLength <= frame.Length,
                "DHCP response IPv4 bounds");
            int udpLength = U16(frame, udp + 4);
            Check(udpLength >= 8 + 240 && udpLength <= ipLength - ihl,
                "DHCP response UDP bounds");
            int bootp = udp + 8;
            Check(frame[bootp + 236] == 99 && frame[bootp + 237] == 130
                && frame[bootp + 238] == 83 && frame[bootp + 239] == 99,
                "DHCP response magic cookie");
            int start = bootp + 240;
            int end = udp + udpLength;
            Dictionary<int, byte[]> options = new Dictionary<int, byte[]>();
            bool sawEnd = false;
            while (start < end)
            {
                int code = frame[start++];
                if (code == 255) { sawEnd = true; break; }
                if (code == 0) continue;
                Check(start < end, "option length byte exists inside UDP payload");
                int len = frame[start++];
                Check(start + len <= end, "option value fits inside UDP payload");
                byte[] value = new byte[len];
                Buffer.BlockCopy(frame, start, value, 0, len);
                options[code] = value; start += len;
            }
            Check(sawEnd, "DHCP response has an end option");
            return options;
        }

        private static ushort UdpChecksum(byte[] frame, int udp, int length)
        {
            byte[] pseudo = new byte[12 + length];
            Buffer.BlockCopy(frame, 26, pseudo, 0, 8); pseudo[9] = 17; Put16(pseudo, 10, length);
            Buffer.BlockCopy(frame, udp, pseudo, 12, length);
            return Checksum(pseudo, 0, pseudo.Length);
        }

        private static void CheckIpUdp(byte[] frame, int sourcePort = 67, int destinationPort = 68)
        {
            Check(U16(frame, 12) == 0x0800, "DHCP frame is IPv4");
            int ihl = (frame[14] & 15) * 4;
            int len = U16(frame, 16);
            Check(len + 14 <= frame.Length && len >= ihl + 8, "DHCP IPv4 total length");
            Check(Checksum(frame, 14, ihl) == 0, "IPv4 checksum");
            int udp = 14 + ihl;
            int ulen = U16(frame, udp + 4);
            Check(frame[23] == 17 && ulen == len - ihl, "UDP length");
            if (U16(frame, udp + 6) != 0)
                Check(UdpChecksum(frame, udp, ulen) == 0, "UDP checksum");
            Check(U16(frame, udp) == sourcePort && U16(frame, udp + 2) == destinationPort,
                "DHCP UDP ports " + sourcePort + " to " + destinationPort);
        }

        private static void TestDhcp(GatewayCore core, List<byte[]> output)
        {
            int before = output.Count;
            Check(core.HandleFrame(Dhcp(1, "192.168.5.165", false)), "DISCOVER consumed");
            Check(output.Count == before + 1, "DISCOVER produces exactly one OFFER");
            byte[] offer = output[output.Count - 1];
            CheckIpUdp(offer);
            int bootp = 14 + (offer[14] & 15) * 4 + 8;
            Check(offer[bootp] == 2 && offer[bootp + 1] == 1 && offer[bootp + 2] == 6, "BOOTREPLY fields");
            Check(offer[bootp + 4] == 0x12 && offer[bootp + 5] == 0x34 && offer[bootp + 6] == 0x56 && offer[bootp + 7] == 0x78, "xid preserved");
            Check(offer[bootp + 10] == 0x80 && offer[bootp + 11] == 0, "broadcast flag preserved");
            CheckDhcpRecipient(offer, IPAddress.Broadcast, null);
            for (int i = 12; i < 16; i++) Check(offer[bootp + i] == 0, "ciaddr remains zero for DISCOVER");
            for (int i = 0; i < 6; i++) Check(offer[bootp + 28 + i] == ClientMac[i], "chaddr preserved");
            string ip = new IPAddress(new byte[] { offer[bootp + 16], offer[bootp + 17], offer[bootp + 18], offer[bootp + 19] }).ToString();
            Check(ip == "192.168.5.165", "valid requested address preserved");
            Dictionary<int, byte[]> options = ReadOptions(offer);
            Check(options.ContainsKey(53) && options[53].Length == 1 && options[53][0] == 2, "message is OFFER");
            foreach (int code in new int[] { 1, 3, 6, 51, 54, 58, 59 }) Check(options.ContainsKey(code), "DHCP option " + code);
            Check(new IPAddress(options[3]).ToString() == "192.168.5.1", "gateway option");
            Check(new IPAddress(options[6]).ToString() == "192.168.5.1", "DNS gateway option");
            before = output.Count;
            Check(core.HandleFrame(Dhcp(3, ip, true)), "REQUEST consumed");
            Check(output.Count == before + 1, "REQUEST produces one ACK");
            byte[] ack = output[output.Count - 1];
            CheckIpUdp(ack); options = ReadOptions(ack);
            Check(options[53][0] == 5, "message is ACK");
            CheckDhcpRecipient(ack, IPAddress.Broadcast, null);
            Check(new IPAddress(new byte[] { ack[bootp + 16], ack[bootp + 17], ack[bootp + 18], ack[bootp + 19] }).ToString() == ip, "ACK preserves OFFER address");
            byte[] corrupt = Dhcp(1, ip, false); corrupt[42 + 236] = 0;
            before = output.Count; core.HandleFrame(corrupt);
            Check(output.Count == before, "invalid DHCP cookie cannot produce a lease");
        }

        private static int BootpOffset(byte[] frame) { return 14 + (frame[14] & 15) * 4 + 8; }

        private static IPAddress AddressAt(byte[] frame, int offset)
        {
            return new IPAddress(new byte[] { frame[offset], frame[offset + 1], frame[offset + 2], frame[offset + 3] });
        }

        private static void CheckDhcpRecipient(byte[] frame, IPAddress expectedIp, byte[] expectedMac)
        {
            Check(AddressAt(frame, 30).Equals(expectedIp), "DHCP IPv4 destination must be " + expectedIp);
            for (int i = 0; i < 6; i++)
                Check(frame[i] == (expectedMac == null ? 0xff : expectedMac[i]), "DHCP Ethernet destination");
        }

        private static IPAddress IpOption(Dictionary<int, byte[]> options, int code)
        {
            byte[] value;
            Check(options.TryGetValue(code, out value) && value.Length == 4, "IPv4 DHCP option " + code);
            return new IPAddress(value);
        }

        private static Dictionary<int, byte[]> CheckPhoneDhcpFrame(byte[] frame, byte type)
        {
            bool reply = type == 2 || type == 5;
            Dictionary<int, byte[]> options = ReadOptions(frame);
            CheckIpUdp(frame, reply ? 67 : 68, reply ? 68 : 67);
            int h = BootpOffset(frame);
            Check(frame[h] == (reply ? 2 : 1) && frame[h + 1] == 1 && frame[h + 2] == 6,
                "phone BOOTP opcode and Ethernet address type/length");
            Check(U16(frame, h + 4) == (PhoneXid >> 16) && U16(frame, h + 6) == (PhoneXid & 0xffff),
                "phone transaction ID preserved");
            Check(U16(frame, h + 10) == 0 && AddressAt(frame, h + 12).Equals(IPAddress.Any),
                "phone broadcast flag clear and ciaddr zero");
            for (int i = 0; i < ClientMac.Length; i++) Check(frame[h + 28 + i] == ClientMac[i], "phone chaddr");
            byte[] value;
            Check(options.TryGetValue(53, out value) && value.Length == 1 && value[0] == type,
                "expected phone DHCP message type " + type);
            return options;
        }

        private static void TestPhoneDhcpWithoutRequestedAddress()
        {
            // Separate instance: no lease from the existing .165 test, and no upstream configured.
            GatewayConfig config = new GatewayConfig(); config.PrivateMac = ServerMac;
            List<byte[]> output = new List<byte[]>();
            using (GatewayCore core = new GatewayCore(config, output.Add, null))
            {
                byte[] discover = PhoneDhcp(1, null, null);
                Dictionary<int, byte[]> options = CheckPhoneDhcpFrame(discover, 1);
                Check(discover.Length == 321 && U16(discover, BootpOffset(discover) - 2) != 0,
                    "phone-shaped DISCOVER length and nonzero UDP checksum");
                Check(!options.ContainsKey(50) && !options.ContainsKey(54), "DISCOVER requests no address or server");
                Check(options.Count == 3 && options.ContainsKey(61) && options[61].Length == 7 &&
                    options.ContainsKey(12) && options[12].Length == 24, "phone DISCOVER option profile");
                Check(core.HandleFrame(discover), "no-hint DISCOVER consumed");
                Check(output.Count == 1, "no-hint DISCOVER produces exactly one OFFER");

                byte[] offer = output[0];
                options = CheckPhoneDhcpFrame(offer, 2);
                IPAddress offeredIp = AddressAt(offer, BootpOffset(offer) + 16);
                IPAddress server = IpOption(options, 54);
                Check(offeredIp.Equals(IPAddress.Parse("192.168.5.160")), "empty lease table offers first pool address");
                CheckDhcpRecipient(offer, offeredIp, ClientMac);
                Check(server.Equals(IPAddress.Parse(config.PrivateIp)), "OFFER names the private gateway");

                byte[] request = PhoneDhcp(3, offeredIp, server);
                options = CheckPhoneDhcpFrame(request, 3);
                IPAddress requestedIp = IpOption(options, 50);
                Check(requestedIp.Equals(offeredIp) && IpOption(options, 54).Equals(server),
                    "REQUEST selects the actual OFFER address and server");
                Check(core.HandleFrame(request), "OFFER-derived REQUEST consumed");
                Check(output.Count == 2, "OFFER-derived REQUEST produces exactly one ACK");

                byte[] ack = output[1];
                options = CheckPhoneDhcpFrame(ack, 5);
                IPAddress ackIp = AddressAt(ack, BootpOffset(ack) + 16);
                CheckDhcpRecipient(ack, offeredIp, ClientMac);
                Check(ackIp.Equals(requestedIp) && IpOption(options, 54).Equals(server),
                    "ACK confirms the selected address from the same server");
                Console.WriteLine("SELFTEST_PHONE_DHCP no_hint flags=0 offer=" + offeredIp +
                    " request=" + requestedIp + " ack=" + ackIp + " server=" + server + " (offline)");
            }
        }

        private static void TestArp(GatewayCore core, List<byte[]> output)
        {
            byte[] a = new byte[42];
            for (int i = 0; i < 6; i++) a[i] = 255;
            Buffer.BlockCopy(ClientMac, 0, a, 6, 6); Put16(a, 12, 0x0806);
            Put16(a, 14, 1); Put16(a, 16, 0x0800); a[18] = 6; a[19] = 4; Put16(a, 20, 1);
            Buffer.BlockCopy(ClientMac, 0, a, 22, 6);
            Buffer.BlockCopy(IPAddress.Parse("192.168.5.165").GetAddressBytes(), 0, a, 28, 4);
            Buffer.BlockCopy(IPAddress.Parse("192.168.5.1").GetAddressBytes(), 0, a, 38, 4);
            int before = output.Count;
            Check(core.HandleFrame(a), "gateway ARP consumed");
            Check(output.Count == before + 1, "ARP produces one response");
            byte[] r = output[output.Count - 1];
            Check(r.Length >= 42 && U16(r, 12) == 0x0806 && U16(r, 20) == 2, "ARP response opcode");
            for (int i = 0; i < 6; i++) { Check(r[i] == ClientMac[i], "ARP destination client"); Check(r[22 + i] == ServerMac[i], "ARP gateway MAC"); }
        }

        private static void TestMalformed(GatewayCore core, List<byte[]> output)
        {
            int before = output.Count;
            for (int len = 0; len < 34; len++)
            {
                byte[] b = new byte[len];
                if (len >= 14) { Put16(b, 12, 0x0800); if (len > 14) b[14] = 0x45; }
                core.HandleFrame(b);
            }
            byte[] shortIp = new byte[34]; Put16(shortIp, 12, 0x0800); shortIp[14] = 0x45;
            Put16(shortIp, 16, 1500); shortIp[23] = 17; core.HandleFrame(shortIp);
            Random random = new Random(271828);
            for (int i = 0; i < 512; i++)
            {
                byte[] b = new byte[random.Next(14, 256)]; random.NextBytes(b); Put16(b, 12, 0x88B5); core.HandleFrame(b);
            }
            Check(output.Count == before, "malformed and unsupported packets produce no output");
        }

        private static void TestPersistentMode()
        {
            Check(NdisRuntime.DeadlineTicks(5000L, 1000L, null) == Int64.MaxValue,
                "service has no deadline, not a longer test window");
            Check(NdisRuntime.DeadlineTicks(5000L, 1000L, 120) == 125000L, "explicit finite duration unchanged");
            bool invalid = false;
            try { NdisRuntime.DeadlineTicks(5000L, 1000L, 0); } catch (ArgumentOutOfRangeException) { invalid = true; }
            Check(invalid, "zero-second console run does not silently mean forever");
#if UFI_STANDALONE
            // Documentation networks only; same source-selection scenarios as the legacy fixtures.
            const string mask = "255.255.255.0", lease = "198.51.100.42", router = "198.51.100.1";
            const string first = "198.51.100.11", second = "198.51.100.12";
#else
            const string mask = "255.255.0.0", lease = "10.12.9.207", router = "10.12.0.1";
            const string first = "10.12.1.1", second = "10.12.1.2";
#endif
            Check(Program.SelectUpstream(new string[] { lease, "192.0.2.5" },
                new string[] { mask, "255.255.255.0" }, new string[] { router }) == lease,
                "upstream follows the actual AX101 subnet after a DHCP renewal");
            invalid = false;
            try { Program.SelectUpstream(new string[] { first, second }, new string[] { mask, mask }, new string[] { router }); }
            catch (InvalidOperationException) { invalid = true; }
            Check(invalid, "ambiguous upstream fails without touching interfaces");
            invalid = false;
            try { Program.SelectUpstream(new string[] { lease }, new string[] { mask }, new string[0]); }
            catch (InvalidOperationException) { invalid = true; }
            Check(invalid, "missing upstream gateway must wait, not guess");
        }

        private static readonly System.Reflection.BindingFlags Hidden =
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;

        private static System.Collections.IDictionary SeedRetryFlows(GatewayCore core, int count, int segments)
        {
            Type flowType = typeof(GatewayCore).GetNestedType("Flow", System.Reflection.BindingFlags.NonPublic);
            Type sentType = typeof(GatewayCore).GetNestedType("TcpSent", System.Reflection.BindingFlags.NonPublic);
            System.Collections.IDictionary flows = (System.Collections.IDictionary)
                typeof(GatewayCore).GetField("_flows", Hidden).GetValue(core);
            DateTime now = DateTime.UtcNow;
            for (int i = 0; i < count; i++)
            {
                object flow = Activator.CreateInstance(flowType, true);
                flowType.GetField("Key").SetValue(flow, "offline-retry-" + i);
                flowType.GetField("ClientMac").SetValue(flow, new byte[] { 2, 0, 0, 1, 2, 3 });
                flowType.GetField("ClientIp").SetValue(flow, 0xC0A805A0u);
                flowType.GetField("RemoteIp").SetValue(flow, 0xC0000201u);
                flowType.GetField("ClientPort").SetValue(flow, 20000 + i);
                flowType.GetField("RemotePort").SetValue(flow, 443);
                flowType.GetField("CreatedUtc").SetValue(flow, now);
                flowType.GetField("LastActivityUtc").SetValue(flow, now);
                flowType.GetField("Active").SetValue(flow, true);
                flowType.GetField("Connected").SetValue(flow, true);
                System.Collections.IList sent = (System.Collections.IList)flowType.GetField("Sent").GetValue(flow);
                for (int j = 0; j < segments; j++)
                {
                    object segment = Activator.CreateInstance(sentType, true);
                    sentType.GetField("Sequence").SetValue(segment, (uint)(1000 + j * 1360));
                    sentType.GetField("Flags").SetValue(segment, (byte)0x18);
                    byte[] payload = new byte[j == 24 ? 128 : 1360];
                    sentType.GetField("Payload").SetValue(segment, payload);
                    sentType.GetField("SequenceLength").SetValue(segment, payload.Length);
                    sentType.GetField("LastSentUtc").SetValue(segment, now.AddSeconds(-1));
                    sent.Add(segment);
                }
                flows.Add("offline-retry-" + i, flow);
            }
            return flows;
        }

        private static void TestTcpRetryBurst()
        {
            int attempts = 0, rejected = 0;
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            using (GatewayCore core = new GatewayCore(config, delegate(byte[] frame) {
                attempts++;
                if (attempts > 1024) { rejected++; throw new InvalidOperationException("Offline queue full."); }
            }, null))
            {
                System.Collections.IDictionary flows = SeedRetryFlows(core, 512, 25);
                core.Tick();
                Check(attempts == 512 && rejected == 0,
                    "512 flows retransmit only their oldest unacknowledged segment, without overflowing 1024-frame queue; attempts=" + attempts + "; rejected=" + rejected);
                int retries = 0;
                foreach (object flow in flows.Values)
                {
                    System.Collections.IList sent = (System.Collections.IList)flow.GetType().GetField("Sent").GetValue(flow);
                    foreach (object segment in sent) retries += (int)segment.GetType().GetField("Retries").GetValue(segment);
                }
                Check(retries == 512, "only the accepted oldest segments consume retry budget");
                foreach (object flow in flows.Values)
                {
                    System.Collections.IList sent = (System.Collections.IList)flow.GetType().GetField("Sent").GetValue(flow);
                    sent.RemoveAt(0); // Simulate acknowledgement of the oldest segment.
                }
                core.Tick();
                Check(attempts == 1024 && rejected == 0,
                    "acknowledging the oldest segment permits retransmission of the next gap");
                Check(core.GetStats().Contains("tcpRetransmitted=1024; tcpRetryDeferred=0"),
                    "retransmission counters report accepted frames only");
            }
        }

        private static void TestTcpRetryRejected(bool throwOnReject)
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            int attempts = 0;
            bool accept = false;
            Func<byte[], bool> sink = delegate(byte[] frame) {
                attempts++;
                if (accept) return true;
                if (throwOnReject) throw new InvalidOperationException("Offline queue full.");
                return false;
            };
            using (GatewayCore core = new GatewayCore(sink, config, null))
            {
                System.Collections.IDictionary flows = SeedRetryFlows(core, 1, 1);
                object flow = flows["offline-retry-0"];
                System.Collections.IList sent = (System.Collections.IList)flow.GetType().GetField("Sent").GetValue(flow);
                object segment = sent[0];
                DateTime original = (DateTime)segment.GetType().GetField("LastSentUtc").GetValue(segment);
                for (int i = 0; i < 12; i++) core.Tick();
                Check(attempts == 12 && flows.Count == 1,
                    "queue rejection does not falsely expire a TCP flow");
                Check((int)segment.GetType().GetField("Retries").GetValue(segment) == 0 &&
                    (DateTime)segment.GetType().GetField("LastSentUtc").GetValue(segment) == original,
                    "rejected retransmission preserves retry count and timestamp");
                Check(core.GetStats().Contains("tcpRetransmitted=0; tcpRetryDeferred=12"),
                    "backpressure is counted without reporting unsent frames as retransmitted");
                accept = true;
                core.Tick();
                Check(attempts == 13 && (int)segment.GetType().GetField("Retries").GetValue(segment) == 1,
                    "a deferred segment retries once queue capacity is available");
                core.Tick();
                Check(attempts == 13, "accepted retransmission restarts its timeout");
            }
        }

        private static void TestTcpRetryAcknowledgedDuringEmit()
        {
            System.Collections.IDictionary flows = null;
            int attempts = 0;
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            Func<byte[], bool> sink = delegate(byte[] frame) {
                attempts++;
                foreach (object flow in flows.Values)
                    ((System.Collections.IList)flow.GetType().GetField("Sent").GetValue(flow)).Clear();
                return true;
            };
            using (GatewayCore core = new GatewayCore(sink, config, null))
            {
                flows = SeedRetryFlows(core, 2, 1);
                core.Tick();
                Check(attempts == 1 && flows.Count == 2,
                    "ACK during emission cancels stale retries without closing flows");
            }
        }

        private static void TestTcpTimeoutReasonCounters()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            using (GatewayCore core = new GatewayCore(delegate(byte[] frame) { return true; }, config, null))
            {
                System.Collections.IDictionary flows = SeedRetryFlows(core, 2, 0);
                object connectFlow = flows["offline-retry-0"];
                object idleFlow = flows["offline-retry-1"];
                DateTime old = DateTime.UtcNow.AddSeconds(-130);
                connectFlow.GetType().GetField("Connected").SetValue(connectFlow, false);
                connectFlow.GetType().GetField("CreatedUtc").SetValue(connectFlow, DateTime.UtcNow.AddSeconds(-20));
                connectFlow.GetType().GetField("LastActivityUtc").SetValue(connectFlow, old);
                idleFlow.GetType().GetField("LastActivityUtc").SetValue(idleFlow, old);
                core.Tick();
                string stats = core.GetStats();
                Check(flows.Count == 0, "connect and idle timeout flows are removed");
                Check(stats.Contains("tcpConnectTimeouts=1; tcpIdleTimeouts=1; tcpRetryLimitClosures=0"),
                    "connect and idle timeouts have independent cumulative counters");
            }
        }

        private static void TestTcpRetryLimitClosure()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            int emitted = 0;
            using (GatewayCore core = new GatewayCore(delegate(byte[] frame) { emitted++; return true; }, config, null))
            {
                System.Collections.IDictionary flows = SeedRetryFlows(core, 1, 1);
                object flow = flows["offline-retry-0"];
                System.Collections.IList sent = (System.Collections.IList)flow.GetType().GetField("Sent").GetValue(flow);
                sent[0].GetType().GetField("Retries").SetValue(sent[0], 10);
                core.Tick();
                string stats = core.GetStats();
                Check(flows.Count == 0 && emitted == 1,
                    "retry-limit closure removes the stalled flow and sends one reset");
                Check(stats.Contains("tcpRetryLimitClosures=1") &&
                    stats.Contains("tcpConnectTimeouts=0; tcpIdleTimeouts=0"),
                    "retry-limit reset is distinguished from connect and idle timeouts");
            }
        }

        private static void TestTcpFailureKindCounters()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            string[] kinds = { "WorkerStart", "UpstreamConnect", "UpstreamSend", "UpstreamReceive" };
            string[] counters = { "tcpWorkerStartFailures=1", "tcpUpstreamConnectFailures=1",
                "tcpUpstreamSendFailures=1", "tcpUpstreamReceiveFailures=1" };
            using (GatewayCore core = new GatewayCore(delegate(byte[] frame) { return true; }, config, null))
            {
                System.Collections.IDictionary flows = SeedRetryFlows(core, kinds.Length, 0);
                Type kindType = typeof(GatewayCore).GetNestedType("TcpFlowFailureKind", System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo failFlow = typeof(GatewayCore).GetMethod("FailFlow", Hidden);
                for (int i = 0; i < kinds.Length; i++)
                {
                    object kind = Enum.Parse(kindType, kinds[i]);
                    failFlow.Invoke(core, new object[] { flows["offline-retry-" + i], "offline test", true, kind });
                }
                string stats = core.GetStats();
                for (int i = 0; i < counters.Length; i++)
                    Check(stats.Contains(counters[i]), "TCP flow failure category is reported without endpoint data: " + kinds[i]);
            }
        }

        private static void TestTcpClientResetCounter()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            using (GatewayCore core = new GatewayCore(delegate(byte[] frame) { return true; }, config, null))
            {
                const uint clientIp = 0xC0A805A0, remoteIp = 0xC0000201;
                const int clientPort = 20000, remotePort = 443;
                System.Collections.IDictionary flows = SeedRetryFlows(core, 1, 0);
                object flow = flows["offline-retry-0"];
                System.Reflection.MethodInfo flowKey = typeof(GatewayCore).GetMethod("FlowKey",
                    System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                string key = (string)flowKey.Invoke(null, new object[] { clientIp, clientPort, remoteIp, remotePort });
                flows.Remove("offline-retry-0");
                flow.GetType().GetField("Key").SetValue(flow, key);
                flows.Add(key, flow);
                System.Reflection.MethodInfo build = typeof(GatewayCore).GetMethod("BuildTcpFrame", Hidden);
                byte[] rst = (byte[])build.Invoke(core, new object[] {
                    new byte[] { 2, 0, 0, 1, 2, 3 }, clientIp, remoteIp,
                    clientPort, remotePort, 0U, 0U, (byte)0x04, null, false, 0
                });
                bool handled = core.HandleFrame(rst);
                Check(handled && flows.Count == 0 && core.GetStats().Contains("tcpClientResets=1"),
                    "client RST is counted separately from gateway-initiated flow closures");
            }
        }

        private static void TestTcpUpstreamFinCounter()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = new byte[] { 2, 0, 0, 4, 5, 6 } };
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                using (TcpClient client = new TcpClient())
                {
                    client.Connect(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
                    using (TcpClient peer = listener.AcceptTcpClient())
                    using (GatewayCore core = new GatewayCore(delegate(byte[] frame) { return true; }, config, null))
                    {
                        System.Collections.IDictionary flows = SeedRetryFlows(core, 1, 0);
                        object flow = flows["offline-retry-0"];
                        flow.GetType().GetField("Established").SetValue(flow, true);
                        flow.GetType().GetField("Socket").SetValue(flow, client.Client);
                        peer.Close();
                        System.Reflection.MethodInfo receive = typeof(GatewayCore).GetMethod("ReceiveFromSocketLoop", Hidden);
                        receive.Invoke(core, new object[] { flow });
                        Check(core.GetStats().Contains("tcpUpstreamFins=1"),
                            "normal upstream FIN is distinguished from a TCP reset/error");
                    }
                }
            }
            finally { listener.Stop(); }
        }

        private static void TestFlowAdmissionLimits()
        {
            GatewayConfig config = new GatewayConfig { PrivateMac = ServerMac, FlowLimit = 1024 };
            List<byte[]> output = new List<byte[]>();
            using (GatewayCore core = new GatewayCore(config, output.Add, null))
            {
                string stats = core.GetStats();
                Check(stats.Contains("flowLimit=1024") && stats.Contains("perClientFlowLimit=512"),
                    "default flow capacity is 1024 globally and 512 per client");

                System.Reflection.MethodInfo macKey = typeof(GatewayCore).GetMethod("MacKey", Hidden | System.Reflection.BindingFlags.Static);
                System.Reflection.MethodInfo canAdd = typeof(GatewayCore).GetMethod("HasClientFlowCapacityLocked", Hidden);
                System.Reflection.MethodInfo increment = typeof(GatewayCore).GetMethod("IncrementClientFlowCountLocked", Hidden);
                System.Reflection.MethodInfo decrement = typeof(GatewayCore).GetMethod("DecrementClientFlowCountLocked", Hidden);
                System.Collections.IDictionary counts = (System.Collections.IDictionary)
                    typeof(GatewayCore).GetField("_clientFlowCounts", Hidden).GetValue(core);
                byte[] first = ClientMac;
                byte[] second = { 2, 0, 0, 9, 8, 7 };
                string firstKey = (string)macKey.Invoke(null, new object[] { first });
                string secondKey = (string)macKey.Invoke(null, new object[] { second });

                Check((bool)canAdd.Invoke(core, new object[] { first }), "client has capacity before its first flow");
                increment.Invoke(core, new object[] { firstKey });
                Check((int)counts[firstKey] == 1, "accepted flow increments its client count");
                decrement.Invoke(core, new object[] { firstKey });
                Check(!counts.Contains(firstKey), "closed flow releases its client count");

                counts[firstKey] = 512;
                Check(!(bool)canAdd.Invoke(core, new object[] { first }), "client at 512 flows is capped");
                Check((bool)canAdd.Invoke(core, new object[] { second }), "another client retains independent capacity");
            }

            config.FlowLimit = 1025;
            bool rejected = false;
            try { using (new GatewayCore(config, output.Add, null)) { } }
            catch (ArgumentOutOfRangeException) { rejected = true; }
            Check(rejected, "configured global cap cannot exceed 1024");
        }

        private static void TestHealthReportThrottle()
        {
            long next = 0, interval = 15 * System.Diagnostics.Stopwatch.Frequency;
            Check(!GatewayWindowsService.HealthReportDue(null, 0, ref next), "null is not a health summary");
            Check(!GatewayWindowsService.HealthReportDue("TCP connect failed: endpoint", 0, ref next),
                "per-flow details never enter the health event path");
            Check(!GatewayWindowsService.HealthReportDue("DHCP ACK client", 0, ref next),
                "client details never enter the health event path");
            Check(GatewayWindowsService.HealthReportDue("NDIS_1S core=tcpFlows=0", 0, ref next),
                "first numeric health snapshot is retained");
            Check(!GatewayWindowsService.HealthReportDue("NDIS_1S core=tcpFlows=0", interval - 1, ref next),
                "per-second snapshots are throttled");
            Check(GatewayWindowsService.HealthReportDue("NDIS_1S core=tcpFlows=0", interval, ref next),
                "next health snapshot is retained after 15 seconds");
            Check(GatewayWindowsService.HealthReportDue("NDIS_FINAL core=tcpFlows=0", interval, ref next),
                "final numeric snapshot is retained even inside the throttle window");
        }

        public static int Run()
        {
            try
            {
                int flowAdmissionAssertions = assertions;
                TestFlowAdmissionLimits();
                Console.WriteLine("SELFTEST_FLOW_ADMISSION_PASS assertions=" + (assertions - flowAdmissionAssertions));
#if UFI_STANDALONE
                int prior = assertions;
                GatewaySettingsTests.Run(Check);
                assertions += GatewayDnsTests.Run();
                Console.WriteLine("STANDALONE_SELFTEST_PASS assertions=" + (assertions - prior));
#endif
                int retryAssertions = assertions;
                TestTcpRetryBurst();
                TestTcpRetryRejected(false);
                TestTcpRetryRejected(true);
                TestTcpRetryAcknowledgedDuringEmit();
                int closeAssertions = assertions;
                TestTcpTimeoutReasonCounters();
                TestTcpRetryLimitClosure();
                TestTcpFailureKindCounters();
                TestTcpClientResetCounter();
                TestTcpUpstreamFinCounter();
                Console.WriteLine("SELFTEST_TCP_CLOSE_DIAGNOSTICS_PASS assertions=" + (assertions - closeAssertions));
                Console.WriteLine("SELFTEST_TCP_RETRY_PASS assertions=" + (assertions - retryAssertions) +
                    " flows=512 outstanding_segments=12800 burst=512 capacity=1024 (offline)");
                TestHealthReportThrottle();
                TestPersistentMode();
                List<byte[]> output = new List<byte[]>();
                GatewayConfig c = new GatewayConfig(); c.PrivateMac = ServerMac;
                c.PrivateIp = "192.168.5.1"; c.PublicIp = "192.0.2.1"; c.DnsIp = "192.0.2.53";
                using (GatewayCore core = new GatewayCore(c, delegate(byte[] b) { output.Add(b); }, delegate(string s) { Console.WriteLine("TEST_LOG " + s); }))
                {
                    TestArp(core, output);
                    TestDhcp(core, output);
                    TestMalformed(core, output);
                    Console.WriteLine("SELFTEST_STATS " + core.GetStats());
                }
                TestPhoneDhcpWithoutRequestedAddress();
                Console.WriteLine("SELFTEST_PASS assertions=" + assertions + " (offline; no NDIS calls; no external connections)");
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.ToString()); return 1; }
        }
    }
}
