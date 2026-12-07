using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace UfiGateway
{
    public sealed class GatewayConfig
    {
        public string PrivateIp = "192.168.5.1";
        public string PublicIp;
        public string DnsIp;
        public string DnsFallbackIp;
        public int DnsPort = 53;
        public int DnsFallbackPort = 53;
        public int DnsTimeoutMilliseconds = 700;
        public int FlowLimit = 1024;
        public byte[] PrivateMac;
    }

    public sealed class GatewayCore : IDisposable
    {
        private const int EthernetHeaderLength = 14;
        private const int Ipv4HeaderLength = 20;
        private const int TcpMss = 1360;
        private const int TcpWindowLimit = 65535;
        private const int DefaultMaximumFlows = 1024;
        private const int MaximumFlowsPerClient = 512;
        private const int MaximumConcurrentDnsQueries = 8;
        private const int MaximumDnsMessageLength = 4096;
        private const int SocketWorkerStackSize = 128 * 1024;
        private const int MaximumUdpPayload = 65507;
        private const int MaximumUdpQueueBytes = 65536;
        private const int DhcpLeaseSeconds = 3600;
        private const uint PoolFirst = 0xC0A805A0;
        private const uint PoolLast = 0xC0A805FE;
        private const uint SubnetMask = 0xFFFFFF00;
        private const uint SubnetBase = 0xC0A80500;

        private enum TcpFlowFailureKind
        {
            WorkerStart,
            UpstreamConnect,
            UpstreamSend,
            UpstreamReceive
        }

        private readonly object _sync = new object();
        private readonly object _emitSync = new object();
        private readonly object _logSync = new object();
        private readonly Dictionary<string, Flow> _flows = new Dictionary<string, Flow>();
        private readonly Dictionary<string, int> _clientFlowCounts = new Dictionary<string, int>();
        private readonly Dictionary<string, DhcpLease> _leases = new Dictionary<string, DhcpLease>();
        private readonly Dictionary<string, UdpFlow> _udpFlows = new Dictionary<string, UdpFlow>();
        private readonly Dictionary<string, DnsQuery> _dnsQueries = new Dictionary<string, DnsQuery>();
        private readonly Func<byte[], bool> _emit;
        private readonly Action<string> _log;
        private readonly byte[] _privateMac;
        private readonly uint _privateIp;
        private readonly IPAddress _publicAddress;
        private readonly IPAddress _dnsAddress;
        private readonly IPAddress _dnsFallbackAddress;
        private readonly int _dnsPort;
        private readonly int _dnsFallbackPort;
        private readonly int _dnsTimeoutMilliseconds;
        private readonly int _flowLimit;
        private readonly Random _random;
        private int _ipId;
        private int _flowPeak;
        private long _tcpLimitRejected;
        private long _udpLimitRejected;
        private long _tcpClientLimitRejected;
        private long _udpClientLimitRejected;
        private long _udpQueueRejected;
        private long _dnsLimitRejected;
        private long _dnsFallbacks;
        private long _dnsServFailovers;
        private long _dnsTimeouts;
        private long _disposedDnsQueries;
        private bool _disposed;

        private long _tcpRetransmitted;
        private long _tcpRetryDeferred;
        private long _tcpClientResets;
        private long _tcpConnectTimeouts;
        private long _tcpIdleTimeouts;
        private long _tcpRetryLimitClosures;
        private long _tcpWorkerStartFailures;
        private long _tcpUpstreamConnectFailures;
        private long _tcpUpstreamSendFailures;
        private long _tcpUpstreamReceiveFailures;
        private long _tcpUpstreamFins;
        private long _socketWorkersActive;
        private long _socketWorkersStarted;
        private long _socketWorkerStartFailures;

        private static Func<byte[], bool> WrapEmitter(Action<byte[]> emit)
        {
            if (emit == null) throw new ArgumentNullException("emit");
            return delegate(byte[] frame) { emit(frame); return true; };
        }

        public GatewayCore(GatewayConfig config, Action<byte[]> emit, Action<string> log)
            : this(WrapEmitter(emit), config, log)
        {
        }

        internal GatewayCore(Func<byte[], bool> emit, GatewayConfig config, Action<string> log)
        {
            if (config == null) throw new ArgumentNullException("config");
            if (emit == null) throw new ArgumentNullException("emit");
            if (config.PrivateMac == null || config.PrivateMac.Length != 6)
                throw new ArgumentException("GatewayConfig.PrivateMac must contain exactly six bytes.", "config");

            IPAddress privateAddress;
            if (!IPAddress.TryParse(config.PrivateIp, out privateAddress) ||
                privateAddress.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("GatewayConfig.PrivateIp must be an IPv4 address.", "config");

            _publicAddress = ParseOptionalIpv4(config.PublicIp, "PublicIp");
            _dnsAddress = ParseOptionalIpv4(config.DnsIp, "DnsIp");
            _dnsFallbackAddress = ParseOptionalIpv4(config.DnsFallbackIp, "DnsFallbackIp");
            if (_dnsAddress == null && _dnsFallbackAddress != null)
                throw new ArgumentException("A fallback DNS server requires a primary DNS server.", "config");
            if (_dnsAddress != null && _dnsFallbackAddress != null && _dnsAddress.Equals(_dnsFallbackAddress) && config.DnsPort == config.DnsFallbackPort)
                _dnsFallbackAddress = null;
            if (config.DnsPort < 1 || config.DnsPort > 65535 || config.DnsFallbackPort < 1 || config.DnsFallbackPort > 65535)
                throw new ArgumentOutOfRangeException("config", "DNS ports must be valid UDP ports.");
            if (config.DnsTimeoutMilliseconds < 100 || config.DnsTimeoutMilliseconds > 5000)
                throw new ArgumentOutOfRangeException("config", "DNS timeout must be between 100 and 5000 ms.");
            if (config.FlowLimit < 1 || config.FlowLimit > DefaultMaximumFlows)
                throw new ArgumentOutOfRangeException("config", "FlowLimit must be between 1 and 1024.");
            _dnsPort = config.DnsPort;
            _dnsFallbackPort = config.DnsFallbackPort;
            _dnsTimeoutMilliseconds = config.DnsTimeoutMilliseconds;
            _flowLimit = config.FlowLimit;
            _privateIp = Ipv4ToUInt32(privateAddress);
            _privateMac = (byte[])config.PrivateMac.Clone();
            _emit = emit;
            _log = log;
            _random = new Random(unchecked(Environment.TickCount ^ GetHashCode()));
        }

        public bool HandleFrame(byte[] frame)
        {
            if (frame == null || frame.Length < EthernetHeaderLength) return false;

            try
            {
                ushort etherType = ReadUInt16(frame, 12);
                if (etherType == 0x0806) return HandleArp(frame);
                if (etherType != 0x0800) return false;
                if (frame.Length < EthernetHeaderLength + Ipv4HeaderLength) return false;

                int ipOffset = EthernetHeaderLength;
                int versionAndLength = frame[ipOffset];
                if ((versionAndLength >> 4) != 4) return false;

                uint sourceIp = ReadUInt32(frame, ipOffset + 12);
                byte protocol = frame[ipOffset + 9];
                if (!IsDownstreamSource(sourceIp) && sourceIp != 0) return false;

                int ipHeaderLength = (versionAndLength & 15) * 4;
                int totalLength = ReadUInt16(frame, ipOffset + 2);
                if (ipHeaderLength < Ipv4HeaderLength || totalLength < ipHeaderLength ||
                    totalLength > frame.Length - EthernetHeaderLength)
                    return IsHandledProtocol(protocol, sourceIp);

                if (Checksum(frame, ipOffset, ipHeaderLength) != 0)
                    return IsHandledProtocol(protocol, sourceIp);

                ushort fragment = ReadUInt16(frame, ipOffset + 6);
                if ((fragment & 0x3FFF) != 0)
                    return IsHandledProtocol(protocol, sourceIp);

                ParsedIpv4 ip = new ParsedIpv4();
                ip.Source = sourceIp;
                ip.Destination = ReadUInt32(frame, ipOffset + 16);
                ip.Protocol = protocol;
                ip.Offset = ipOffset;
                ip.HeaderLength = ipHeaderLength;
                ip.TotalLength = totalLength;
                ip.PayloadOffset = ipOffset + ipHeaderLength;
                ip.PayloadLength = totalLength - ipHeaderLength;
                ip.SourceMac = CopyBytes(frame, 6, 6);

                if (sourceIp == 0)
                {
                    if (protocol == 17) return HandleUdp(frame, ip);
                    return false;
                }
                if (!IsDownstreamSource(sourceIp)) return false;

                if (protocol == 6) return HandleTcp(frame, ip);
                if (protocol == 17) return HandleUdp(frame, ip);
                if (protocol == 1) return HandleIcmp(frame, ip);
                return false;
            }
            catch (Exception ex)
            {
                SafeLog("frame processing error: " + ex.Message);
                return false;
            }
        }

        public void Tick()
        {
            List<byte[]> output = new List<byte[]>();
            List<Socket> closeSockets = new List<Socket>();
            List<string> messages = new List<string>();
            List<TcpRetry> retransmissions = new List<TcpRetry>();
            DateTime now = DateTime.UtcNow;

            lock (_sync)
            {
                if (_disposed) return;

                List<Flow> expired = new List<Flow>();
                foreach (Flow flow in _flows.Values)
                {
                    bool connectTimeout = !flow.Connected &&
                        (now - flow.CreatedUtc).TotalSeconds >= 15.0;
                    bool idleTimeout = (now - flow.LastActivityUtc).TotalSeconds >= 120.0;
                    bool retryLimit = false;

                    if (!connectTimeout && !idleTimeout && flow.Sent.Count > 0)
                    {
                        // Recover the oldest gap instead of flooding the queue with the whole window.
                        TcpSent sent = flow.Sent[0];
                        if ((now - sent.LastSentUtc).TotalMilliseconds >= 500.0)
                        {
                            if (sent.Retries >= 10) retryLimit = true;
                            else retransmissions.Add(new TcpRetry {
                                Flow = flow, Sent = sent, Sequence = sent.Sequence,
                                LastSentUtc = sent.LastSentUtc,
                                Frame = BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                    flow.RemotePort, flow.ClientPort, sent.Sequence, flow.ClientNext,
                                    sent.Flags, sent.Payload, (sent.Flags & 0x02) != 0,
                                    GetAdvertisedWindow(flow))
                            });
                        }
                    }

                    if (connectTimeout || idleTimeout || retryLimit)
                    {
                        if (connectTimeout)
                            Interlocked.Increment(ref _tcpConnectTimeouts);
                        else if (retryLimit)
                            Interlocked.Increment(ref _tcpRetryLimitClosures);
                        else
                            Interlocked.Increment(ref _tcpIdleTimeouts);

                        if (flow.Connected)
                            output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                                0x14, null, false, GetAdvertisedWindow(flow)));
                        else
                            output.Add(BuildUntrackedReset(flow.ClientMac, flow.ClientIp, flow.RemoteIp,
                                flow.ClientPort, flow.RemotePort, flow.ClientIss, 0, 0x02, 0));
                        messages.Add("TCP flow closed: " + FlowDescription(flow) +
                            (connectTimeout ? " (connect timeout)" :
                             retryLimit ? " (retransmit limit)" : " (idle timeout)"));
                        expired.Add(flow);
                    }
                }

                for (int i = 0; i < expired.Count; i++)
                {
                    Socket socket = RemoveFlowLocked(expired[i]);
                    if (socket != null) closeSockets.Add(socket);
                }

                List<UdpFlow> expiredUdp = new List<UdpFlow>();
                foreach (UdpFlow flow in _udpFlows.Values)
                {
                    if ((now - flow.LastActivityUtc).TotalSeconds >= 120.0)
                        expiredUdp.Add(flow);
                }
                for (int i = 0; i < expiredUdp.Count; i++)
                {
                    Socket socket = RemoveUdpFlowLocked(expiredUdp[i]);
                    if (socket != null) closeSockets.Add(socket);
                    // Normal UDP flows are expired silently to avoid logging arbitrary remote endpoints.
                }

                List<string> expiredLeases = new List<string>();
                foreach (KeyValuePair<string, DhcpLease> pair in _leases)
                {
                    if (pair.Value.ExpiresUtc <= now) expiredLeases.Add(pair.Key);
                }
                for (int i = 0; i < expiredLeases.Count; i++) _leases.Remove(expiredLeases[i]);
            }

            CloseSockets(closeSockets);
            EmitFrames(output);
            for (int i = 0; i < retransmissions.Count; i++)
            {
                TcpRetry retry = retransmissions[i];
                lock (_sync)
                {
                    if (_disposed || !RetryIsCurrent(retry)) continue;
                }
                // Never hold the flow lock while invoking the external frame sink.
                if (!TryEmitFrame(retry.Frame))
                {
                    Interlocked.Increment(ref _tcpRetryDeferred);
                    continue;
                }
                Interlocked.Increment(ref _tcpRetransmitted);
                lock (_sync)
                {
                    if (!RetryIsCurrent(retry)) continue;
                    retry.Sent.Retries++;
                    retry.Sent.LastSentUtc = DateTime.UtcNow;
                }
            }
            for (int i = 0; i < messages.Count; i++) SafeLog(messages[i]);
        }

        private bool TryStartSocketWorker(ThreadStart work)
        {
            try
            {
                // Flow/query admission bounds these workers. Blocking sockets must not starve the shared pool.
                Thread thread = new Thread(delegate()
                {
                    Interlocked.Increment(ref _socketWorkersActive);
                    try { work(); }
                    catch (Exception ex) { SafeLog("Socket worker failed: " + ex.GetType().Name); }
                    finally { Interlocked.Decrement(ref _socketWorkersActive); }
                }, SocketWorkerStackSize);
                thread.IsBackground = true;
                thread.Name = "UfiGateway socket I/O";
                thread.Start();
                Interlocked.Increment(ref _socketWorkersStarted);
                return true;
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _socketWorkerStartFailures);
                SafeLog("Socket worker could not start: " + ex.GetType().Name);
                return false;
            }
        }

        private static bool RetryIsCurrent(TcpRetry retry)
        {
            return retry.Flow.Active && retry.Flow.Sent.Count > 0 &&
                Object.ReferenceEquals(retry.Flow.Sent[0], retry.Sent) &&
                retry.Sent.Sequence == retry.Sequence && retry.Sent.LastSentUtc == retry.LastSentUtc;
        }

        public string GetStats()
        {
            lock (_sync)
            {
                return String.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "tcpFlows={0}; udpFlows={1}; totalFlows={2}; peakFlows={3}; flowLimit={4}; tcpRejected={5}; udpRejected={6}; dnsFlows={7}; dnsRejected={8}; dnsFallbacks={9}; dnsServFailovers={10}; dnsTimeouts={11}; dnsCancelled={12}; leases={13}; disposed={14}; tcpRetransmitted={15}; tcpRetryDeferred={16}; socketWorkersActive={17}; socketWorkersStarted={18}; socketWorkerStartFailures={19}; tcpClientResets={20}; tcpConnectTimeouts={21}; tcpIdleTimeouts={22}; tcpRetryLimitClosures={23}; tcpWorkerStartFailures={24}; tcpUpstreamConnectFailures={25}; tcpUpstreamSendFailures={26}; tcpUpstreamReceiveFailures={27}; tcpUpstreamFins={28}; tcpClientLimitRejected={29}; udpClientLimitRejected={30}; perClientFlowLimit={31}",
                    _flows.Count, _udpFlows.Count, _flows.Count + _udpFlows.Count, _flowPeak, _flowLimit,
                    Interlocked.Read(ref _tcpLimitRejected), Interlocked.Read(ref _udpLimitRejected),
                    _dnsQueries.Count, Interlocked.Read(ref _dnsLimitRejected), Interlocked.Read(ref _dnsFallbacks),
                    Interlocked.Read(ref _dnsServFailovers), Interlocked.Read(ref _dnsTimeouts),
                    Interlocked.Read(ref _disposedDnsQueries), _leases.Count, _disposed ? "true" : "false",
                    Interlocked.Read(ref _tcpRetransmitted), Interlocked.Read(ref _tcpRetryDeferred),
                    Interlocked.Read(ref _socketWorkersActive), Interlocked.Read(ref _socketWorkersStarted),
                    Interlocked.Read(ref _socketWorkerStartFailures), Interlocked.Read(ref _tcpClientResets),
                    Interlocked.Read(ref _tcpConnectTimeouts), Interlocked.Read(ref _tcpIdleTimeouts),
                    Interlocked.Read(ref _tcpRetryLimitClosures), Interlocked.Read(ref _tcpWorkerStartFailures),
                    Interlocked.Read(ref _tcpUpstreamConnectFailures), Interlocked.Read(ref _tcpUpstreamSendFailures),
                    Interlocked.Read(ref _tcpUpstreamReceiveFailures), Interlocked.Read(ref _tcpUpstreamFins),
                    Interlocked.Read(ref _tcpClientLimitRejected), Interlocked.Read(ref _udpClientLimitRejected),
                    MaximumFlowsPerClient);
            }
        }

        private void RecordFlowPeakLocked()
        {
            int total = _flows.Count + _udpFlows.Count;
            if (total > _flowPeak) _flowPeak = total;
        }

        public void Dispose()
        {
            List<Socket> sockets = new List<Socket>();
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;

                foreach (Flow flow in _flows.Values)
                {
                    flow.Active = false;
                    if (flow.Socket != null) sockets.Add(flow.Socket);
                }
                _flows.Clear();
                _clientFlowCounts.Clear();
                _leases.Clear();

                foreach (UdpFlow flow in _udpFlows.Values)
                {
                    flow.Active = false;
                    if (flow.Socket != null) sockets.Add(flow.Socket);
                }
                _udpFlows.Clear();
                Monitor.PulseAll(_sync);
            }
            CloseSockets(sockets);
        }

        private bool HandleDnsQuery(byte[] frame, ParsedIpv4 ip, int sourcePort, int dataOffset, int dataLength)
        {
            if (dataLength < 12) return true;
            if (_dnsAddress == null)
            {
                SafeLog("DNS query to gateway dropped: DnsIp is not configured.");
                return true;
            }
            DnsQuery query;
            lock (_sync)
            {
                if (_dnsQueries.Count >= MaximumConcurrentDnsQueries)
                {
                    Interlocked.Increment(ref _dnsLimitRejected);
                    return true;
                }
                query = new DnsQuery();
                query.Key = Ipv4ToString(ip.Source) + ":" + sourcePort + ">" + Interlocked.Increment(ref _ipId);
                query.ClientMac = ip.SourceMac;
                query.ClientIp = ip.Source;
                query.ClientPort = sourcePort;
                query.Payload = CopyBytes(frame, dataOffset, dataLength);
                _dnsQueries.Add(query.Key, query);
            }
            if (!TryStartSocketWorker(delegate() { RunDnsQuery(query); }))
            {
                lock (_sync) _dnsQueries.Remove(query.Key);
                Interlocked.Increment(ref _dnsLimitRejected);
            }
            return true;
        }

        private void RunDnsQuery(DnsQuery query)
        {
            try
            {
                byte[] response = SendDnsQuery(_dnsAddress, _dnsPort, query.Payload);
                bool timedOut = response == null;
                if (timedOut) Interlocked.Increment(ref _dnsTimeouts);
                if ((timedOut || (response != null && (response[3] & 0x0F) == 2)) && _dnsFallbackAddress != null)
                {
                    Interlocked.Increment(ref _dnsFallbacks);
                    if (!timedOut) Interlocked.Increment(ref _dnsServFailovers);
                    byte[] fallback = SendDnsQuery(_dnsFallbackAddress, _dnsFallbackPort, query.Payload);
                    if (fallback != null) response = fallback;
                }
                if (response == null) return;
                byte[] udp = BuildUdpSegment(_privateIp, query.ClientIp, 53, query.ClientPort, response);
                EmitFrames(BuildIpv4Frames(query.ClientMac, _privateIp, query.ClientIp, 17, udp));
            }
            catch (Exception ex) { SafeLog("DNS query failed: " + ex.Message); }
            finally { lock (_sync) _dnsQueries.Remove(query.Key); }
        }

        private byte[] SendDnsQuery(IPAddress server, int port, byte[] payload)
        {
            Socket socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(_publicAddress, 0));
                socket.Connect(new IPEndPoint(server, port));
                socket.Send(payload);
                socket.ReceiveTimeout = _dnsTimeoutMilliseconds;
                byte[] buffer = new byte[MaximumDnsMessageLength];
                int received = socket.Receive(buffer);
                if (received <= 0) return null;
                byte[] response = new byte[received];
                Buffer.BlockCopy(buffer, 0, response, 0, received);
                return response;
            }
            catch (SocketException) { return null; }
            finally { CloseSocket(socket); }
        }

        private bool HandleArp(byte[] frame)
        {
            if (frame.Length < 42) return false;
            int offset = EthernetHeaderLength;
            if (ReadUInt16(frame, offset) != 1 || ReadUInt16(frame, offset + 2) != 0x0800 ||
                frame[offset + 4] != 6 || frame[offset + 5] != 4 ||
                ReadUInt16(frame, offset + 6) != 1)
                return false;

            uint senderIp = ReadUInt32(frame, offset + 14);
            uint targetIp = ReadUInt32(frame, offset + 24);
            if (targetIp != _privateIp || (senderIp != 0 && !IsDownstreamSource(senderIp))) return false;

            byte[] senderMac = CopyBytes(frame, offset + 8, 6);
            byte[] ethernetSource = CopyBytes(frame, 6, 6);
            if (!BytesEqual(senderMac, ethernetSource)) return true;

            byte[] reply = new byte[42];
            CopyBytes(_privateMac, 0, 6).CopyTo(reply, 0);
            senderMac.CopyTo(reply, 0);
            _privateMac.CopyTo(reply, 6);
            WriteUInt16(reply, 12, 0x0806);
            WriteUInt16(reply, 14, 1);
            WriteUInt16(reply, 16, 0x0800);
            reply[18] = 6;
            reply[19] = 4;
            WriteUInt16(reply, 20, 2);
            _privateMac.CopyTo(reply, 22);
            WriteUInt32(reply, 28, _privateIp);
            senderMac.CopyTo(reply, 32);
            WriteUInt32(reply, 38, senderIp);
            EmitFrame(reply);
            return true;
        }

        private bool HandleIcmp(byte[] frame, ParsedIpv4 ip)
        {
            if (ip.PayloadLength < 8) return true;
            if (Checksum(frame, ip.PayloadOffset, ip.PayloadLength) != 0) return true;
            if (ip.Destination != _privateIp || frame[ip.PayloadOffset] != 8 ||
                frame[ip.PayloadOffset + 1] != 0)
                return false;

            byte[] icmp = CopyBytes(frame, ip.PayloadOffset, ip.PayloadLength);
            icmp[0] = 0;
            icmp[2] = 0;
            icmp[3] = 0;
            WriteUInt16(icmp, 2, Checksum(icmp, 0, icmp.Length));
            EmitFrames(BuildIpv4Frames(ip.SourceMac, _privateIp, ip.Source, 1, icmp));
            return true;
        }

        private bool HandleUdp(byte[] frame, ParsedIpv4 ip)
        {
            if (ip.PayloadLength < 8) return true;
            int udpOffset = ip.PayloadOffset;
            int udpLength = ReadUInt16(frame, udpOffset + 4);
            if (udpLength < 8 || udpLength != ip.PayloadLength) return true;

            int sourcePort = ReadUInt16(frame, udpOffset);
            int destinationPort = ReadUInt16(frame, udpOffset + 2);
            ushort incomingChecksum = ReadUInt16(frame, udpOffset + 6);
            if (incomingChecksum != 0 &&
                ChecksumWithPseudoHeader(ip.Source, ip.Destination, 17,
                    frame, udpOffset, udpLength) != 0)
                return ip.Source == 0 || IsDownstreamSource(ip.Source);

            if (sourcePort == 68 && destinationPort == 67)
                return HandleDhcp(frame, ip, udpOffset, udpLength);
            if (ip.Source == 0) return false;

            int dataLength = udpLength - 8;
            int dataOffset = udpOffset + 8;
            if (dataLength > MaximumUdpPayload) return true;

            if (destinationPort == 53 && ip.Destination == _privateIp)
                return HandleDnsQuery(frame, ip, sourcePort, dataOffset, dataLength);

            uint remoteAddress = ip.Destination;
            if (destinationPort == 53 && ip.Destination == _privateIp && _dnsAddress == null)
            {
                SafeLog("DNS query to gateway dropped: DnsIp is not configured.");
                return true;
            }
            if (destinationPort == 53 && _dnsAddress != null)
                remoteAddress = Ipv4ToUInt32(_dnsAddress);
            string key = UdpFlowKey(ip.Source, sourcePort, ip.Destination,
                destinationPort, remoteAddress);
            UdpFlow flow;
            bool startWorker = false;
            lock (_sync)
            {
                if (_disposed) return true;
                if (!_udpFlows.TryGetValue(key, out flow))
                {
                    if (_flows.Count + _udpFlows.Count >= _flowLimit)
                    {
                        Interlocked.Increment(ref _udpLimitRejected);
                        return true;
                    }
                    if (!HasClientFlowCapacityLocked(ip.SourceMac))
                    {
                        Interlocked.Increment(ref _udpClientLimitRejected);
                        return true;
                    }
                    if (_publicAddress == null)
                    {
                        SafeLog("UDP datagram dropped: PublicIp is not configured.");
                        return true;
                    }
                    flow = new UdpFlow();
                    flow.Key = key;
                    flow.ClientKey = MacKey(ip.SourceMac);
                    flow.ClientMac = ip.SourceMac;
                    flow.ClientIp = ip.Source;
                    flow.ClientPort = sourcePort;
                    flow.ReplyIp = ip.Destination;
                    flow.RemoteIp = remoteAddress;
                    flow.RemotePort = destinationPort;
                    flow.LastActivityUtc = DateTime.UtcNow;
                    flow.Active = true;
                    _udpFlows.Add(key, flow);
                    IncrementClientFlowCountLocked(flow.ClientKey);
                    RecordFlowPeakLocked();
                    startWorker = true;
                }

                if (flow.Pending.Count >= 128 || flow.PendingBytes + dataLength > MaximumUdpQueueBytes)
                {
                    Interlocked.Increment(ref _udpQueueRejected);
                    return true;
                }
                flow.ClientMac = ip.SourceMac;
                flow.LastActivityUtc = DateTime.UtcNow;
                flow.Pending.Enqueue(CopyBytes(frame, dataOffset, dataLength));
                flow.PendingBytes += dataLength;
                Monitor.PulseAll(_sync);
            }

            if (startWorker &&
                !TryStartSocketWorker(delegate() { RunUdpFlow(flow); }))
                RemoveUdpFlow(flow, "Socket worker could not start for UDP worker");
            return true;
        }

        private bool HandleDhcp(byte[] frame, ParsedIpv4 ip, int udpOffset, int udpLength)
        {
            if ((ip.Source != 0 || ip.Destination != 0xFFFFFFFF) &&
                (ip.Destination & SubnetMask) != SubnetBase)
                return true;
            int bootpOffset = udpOffset + 8;
            int bootpLength = udpLength - 8;
            if (bootpLength < 240) return true;
            if (frame[bootpOffset] != 1 || frame[bootpOffset + 1] != 1 ||
                frame[bootpOffset + 2] != 6 ||
                frame[bootpOffset + 236] != 99 || frame[bootpOffset + 237] != 130 ||
                frame[bootpOffset + 238] != 83 || frame[bootpOffset + 239] != 99)
                return true;

            byte messageType = 0;
            uint requestedAddress = 0;
            uint serverIdentifier = 0;
            bool hasRequestedAddress = false;
            bool hasServerIdentifier = false;
            int optionOffset = bootpOffset + 240;
            int optionEnd = bootpOffset + bootpLength;
            bool optionsValid = true;
            while (optionOffset < optionEnd)
            {
                byte code = frame[optionOffset++];
                if (code == 0) continue;
                if (code == 255) break;
                if (optionOffset >= optionEnd)
                {
                    optionsValid = false;
                    break;
                }
                int optionLength = frame[optionOffset++];
                if (optionLength > optionEnd - optionOffset)
                {
                    optionsValid = false;
                    break;
                }
                if (code == 53 && optionLength == 1) messageType = frame[optionOffset];
                else if (code == 50 && optionLength == 4)
                {
                    requestedAddress = ReadUInt32(frame, optionOffset);
                    hasRequestedAddress = true;
                }
                else if (code == 54 && optionLength == 4)
                {
                    serverIdentifier = ReadUInt32(frame, optionOffset);
                    hasServerIdentifier = true;
                }
                optionOffset += optionLength;
            }
            if (!optionsValid || messageType == 0) return true;
            if (messageType != 1 && messageType != 3 && messageType != 8) return false;
            if (hasServerIdentifier && serverIdentifier != _privateIp) return false;

            byte[] clientHardware = CopyBytes(frame, bootpOffset + 28, 6);
            string hardwareKey = MacKey(clientHardware);
            uint clientAddress = ReadUInt32(frame, bootpOffset + 12);
            uint assignedAddress = 0;
            bool hasLease = messageType != 8;
            DateTime now = DateTime.UtcNow;

            if (hasLease)
            {
                uint preferred = hasRequestedAddress ? requestedAddress : clientAddress;
                lock (_sync)
                {
                    if (_disposed) return true;
                    assignedAddress = AllocateLeaseLocked(hardwareKey, preferred, now);
                }
                if (assignedAddress == 0)
                {
                    SafeLog("DHCP request dropped: address pool is exhausted.");
                    return true;
                }
            }

            byte responseType = messageType == 1 ? (byte)2 : (byte)5;
            byte[] reply = BuildDhcpReply(frame, bootpOffset, bootpLength,
                responseType, hasLease ? assignedAddress : 0);
            uint destination = 0xFFFFFFFF;
            byte[] destinationMac = BroadcastMac();
            // On this directly attached subnet a client with BROADCAST clear can receive
            // yiaddr at its own Ethernet address before it has configured the lease.
            if (ReadUInt32(frame, bootpOffset + 24) == 0 && BytesEqual(clientHardware, ip.SourceMac))
            {
                if (IsDownstreamSource(clientAddress) && clientAddress != SubnetBase &&
                    clientAddress != (SubnetBase | ~SubnetMask) && clientAddress != _privateIp)
                    destination = clientAddress;
                else if (clientAddress == 0 && assignedAddress != 0 &&
                    (ReadUInt16(frame, bootpOffset + 10) & 0x8000) == 0)
                    destination = assignedAddress;
                if (destination != 0xFFFFFFFF) destinationMac = clientHardware;
            }
            EmitFrames(BuildIpv4Frames(destinationMac, _privateIp, destination, 17,
                BuildUdpSegment(_privateIp, destination, 67, 68, reply)));
            SafeLog("DHCP " + (responseType == 2 ? "OFFER" : "ACK") +
                " queued to " + hardwareKey + (hasLease ? " for " + Ipv4ToString(assignedAddress) : " (INFORM)") +
                " xid=" + ReadUInt32(frame, bootpOffset + 4).ToString("X8") +
                " flags=" + ReadUInt16(frame, bootpOffset + 10).ToString("X4") + " dst=" + Ipv4ToString(destination));
            return true;
        }

        private bool HandleTcp(byte[] frame, ParsedIpv4 ip)
        {
            if (ip.PayloadLength < 20) return true;
            int tcpOffset = ip.PayloadOffset;
            int tcpHeaderLength = ((frame[tcpOffset + 12] >> 4) & 15) * 4;
            if (tcpHeaderLength < 20 || tcpHeaderLength > ip.PayloadLength) return true;
            if (ChecksumWithPseudoHeader(ip.Source, ip.Destination, 6,
                frame, tcpOffset, ip.PayloadLength) != 0) return true;

            int sourcePort = ReadUInt16(frame, tcpOffset);
            int destinationPort = ReadUInt16(frame, tcpOffset + 2);
            uint sequence = ReadUInt32(frame, tcpOffset + 4);
            uint acknowledgement = ReadUInt32(frame, tcpOffset + 8);
            byte flags = (byte)(frame[tcpOffset + 13] & 0x3F);
            ushort advertisedWindow = ReadUInt16(frame, tcpOffset + 14);
            int payloadOffset = tcpOffset + tcpHeaderLength;
            int payloadLength = ip.PayloadLength - tcpHeaderLength;

            if (ip.Destination == _privateIp && destinationPort == 8080)
            {
                EmitFrame(BuildUntrackedReset(ip.SourceMac, ip.Source, ip.Destination,
                    sourcePort, destinationPort, sequence, acknowledgement, flags, payloadLength));
                SafeLog("Legacy gateway port 8080 request reset; no listener is created.");
                return true;
            }

            string key = FlowKey(ip.Source, sourcePort, ip.Destination, destinationPort);
            List<byte[]> output = new List<byte[]>();
            Socket closeSocket = null;
            bool startConnect = false;
            bool startSender = false;
            bool resetUnknown = false;
            bool duplicateSyn = false;
            string logMessage = null;

            lock (_sync)
            {
                if (_disposed) return true;
                Flow flow;
                if (!_flows.TryGetValue(key, out flow))
                {
                    if ((flags & 0x04) != 0) return true;
                    if ((flags & 0x02) != 0 && (flags & 0x10) == 0)
                    {
                        if (_flows.Count + _udpFlows.Count >= _flowLimit)
                        {
                            Interlocked.Increment(ref _tcpLimitRejected);
                            output.Add(BuildUntrackedReset(ip.SourceMac, ip.Source, ip.Destination,
                                sourcePort, destinationPort, sequence, acknowledgement, flags, payloadLength));
                            logMessage = "TCP flow rejected at configured capacity.";
                        }
                        else if (!HasClientFlowCapacityLocked(ip.SourceMac))
                        {
                            Interlocked.Increment(ref _tcpClientLimitRejected);
                            output.Add(BuildUntrackedReset(ip.SourceMac, ip.Source, ip.Destination,
                                sourcePort, destinationPort, sequence, acknowledgement, flags, payloadLength));
                            logMessage = "TCP flow rejected at per-client capacity.";
                        }
                        else if (_publicAddress == null)
                        {
                            output.Add(BuildUntrackedReset(ip.SourceMac, ip.Source, ip.Destination,
                                sourcePort, destinationPort, sequence, acknowledgement, flags, payloadLength));
                            logMessage = "TCP connection reset: PublicIp is not configured.";
                        }
                        else
                        {
                            flow = new Flow();
                            flow.Key = key;
                            flow.ClientKey = MacKey(ip.SourceMac);
                            flow.ClientMac = ip.SourceMac;
                            flow.ClientIp = ip.Source;
                            flow.ClientPort = sourcePort;
                            flow.RemoteIp = ip.Destination;
                            flow.RemotePort = destinationPort;
                            flow.ClientIss = sequence;
                            flow.ClientNext = unchecked(sequence + 1);
                            flow.ClientWindow = advertisedWindow;
                            flow.ServerIss = NextRandomUInt32Locked();
                            flow.ServerNext = flow.ServerIss;
                            flow.ServerAcked = flow.ServerIss;
                            flow.CreatedUtc = DateTime.UtcNow;
                            flow.LastActivityUtc = flow.CreatedUtc;
                            flow.Active = true;
                            _flows.Add(key, flow);
                            IncrementClientFlowCountLocked(flow.ClientKey);
                            RecordFlowPeakLocked();
                            startConnect = true;
                            logMessage = "TCP connect started: " + FlowDescription(flow);
                        }
                    }
                    else
                    {
                        output.Add(BuildUntrackedReset(ip.SourceMac, ip.Source, ip.Destination,
                            sourcePort, destinationPort, sequence, acknowledgement, flags, payloadLength));
                        resetUnknown = true;
                    }
                }
                else
                {
                    flow.LastActivityUtc = DateTime.UtcNow;
                    flow.ClientMac = ip.SourceMac;
                    flow.ClientWindow = advertisedWindow;

                    if ((flags & 0x04) != 0)
                    {
                        Interlocked.Increment(ref _tcpClientResets);
                        closeSocket = RemoveFlowLocked(flow);
                        logMessage = "TCP flow reset by client: " + FlowDescription(flow);
                    }
                    else if ((flags & 0x02) != 0)
                    {
                        if (sequence == flow.ClientIss && !flow.SynAckSent)
                        {
                            // Connect is still pending; keep the existing half-open flow.
                        }
                        else if (sequence == flow.ClientIss && flow.SynAckSent)
                        {
                            for (int i = 0; i < flow.Sent.Count; i++)
                            {
                                if ((flow.Sent[i].Flags & 0x02) != 0)
                                {
                                    flow.Sent[i].LastSentUtc = DateTime.UtcNow;
                                    flow.Sent[i].Retries++;
                                    break;
                                }
                            }
                            output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                flow.RemotePort, flow.ClientPort, flow.ServerIss, flow.ClientNext,
                                0x12, null, true, GetAdvertisedWindow(flow)));
                            duplicateSyn = true;
                        }
                        else
                        {
                            output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                flow.RemotePort, flow.ClientPort, 0, flow.ClientNext,
                                0x14, null, false, GetAdvertisedWindow(flow)));
                        }
                    }
                    else
                    {
                        if ((flags & 0x10) != 0)
                        {
                            ProcessTcpAcknowledgementLocked(flow, acknowledgement, output);
                            Monitor.PulseAll(_sync);
                        }

                        bool acknowledgeClient = false;
                        if (flow.Established && (flags & 0x10) != 0)
                        {
                            int acceptedLength = 0;
                            int payloadSkip = 0;
                            bool sequenceGap = false;

                            if (payloadLength > 0)
                            {
                                if (SequenceGreaterThan(sequence, flow.ClientNext))
                                {
                                    sequenceGap = true;
                                    acknowledgeClient = true;
                                }
                                else if (SequenceLessThan(sequence, flow.ClientNext))
                                {
                                    uint overlap = unchecked(flow.ClientNext - sequence);
                                    if (overlap >= (uint)payloadLength)
                                    {
                                        payloadSkip = payloadLength;
                                        acknowledgeClient = true;
                                    }
                                    else
                                    {
                                        payloadSkip = (int)overlap;
                                    }
                                }

                                if (!sequenceGap)
                                {
                                    int remaining = payloadLength - payloadSkip;
                                    int available = TcpWindowLimit - flow.PendingToSocketBytes;
                                    if (available < 0) available = 0;
                                    acceptedLength = remaining < available ? remaining : available;
                                    if (acceptedLength > 0)
                                    {
                                        byte[] data = CopyBytes(frame, payloadOffset + payloadSkip, acceptedLength);
                                        flow.PendingToSocket.Enqueue(data);
                                        flow.PendingToSocketBytes += acceptedLength;
                                        flow.ClientNext = unchecked(flow.ClientNext + (uint)acceptedLength);
                                        acknowledgeClient = true;
                                    }
                                    if (acceptedLength < remaining) acknowledgeClient = true;
                                }
                            }

                            if ((flags & 0x01) != 0)
                            {
                                uint finSequence = unchecked(sequence + (uint)payloadLength);
                                if (payloadSkip + acceptedLength == payloadLength &&
                                    finSequence == flow.ClientNext && !flow.ClientFinReceived)
                                {
                                    flow.ClientNext = unchecked(flow.ClientNext + 1);
                                    flow.ClientFinReceived = true;
                                    acknowledgeClient = true;
                                }
                                else if (SequenceLessThan(finSequence, flow.ClientNext))
                                {
                                    acknowledgeClient = true;
                                }
                            }

                            if (acknowledgeClient)
                                output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                    flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                                    0x10, null, false, GetAdvertisedWindow(flow)));

                            if ((flow.PendingToSocket.Count > 0 || flow.ClientFinReceived) &&
                                flow.Connected && !flow.SendWorkerActive)
                            {
                                flow.SendWorkerActive = true;
                                startSender = true;
                            }
                        }
                        else if (payloadLength > 0 || (flags & 0x01) != 0)
                        {
                            if (flow.Established)
                            {
                                output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                                    flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                                    0x10, null, false, GetAdvertisedWindow(flow)));
                            }
                        }

                        Socket completedSocket = RemoveIfFullyClosedLocked(flow);
                        if (completedSocket != null) closeSocket = completedSocket;
                    }
                }
            }

            if (closeSocket != null) CloseSocket(closeSocket);
            EmitFrames(output);
            if (startConnect)
            {
                Flow flow;
                lock (_sync)
                {
                    if (!_flows.TryGetValue(key, out flow)) flow = null;
                }
                if (flow != null && !TryStartSocketWorker(delegate() { StartConnect(flow); }))
                    FailFlow(flow, "Socket worker could not start for TCP connect worker", true, TcpFlowFailureKind.WorkerStart);
            }
            if (startSender)
            {
                Flow flow;
                lock (_sync)
                {
                    if (!_flows.TryGetValue(key, out flow)) flow = null;
                }
                if (flow != null && !TryStartSocketWorker(delegate() { SendToSocketLoop(flow); }))
                    FailFlow(flow, "Socket worker could not start for TCP send worker", true, TcpFlowFailureKind.WorkerStart);
            }
            if (logMessage != null) SafeLog(logMessage);
            if (resetUnknown) SafeLog("TCP packet without a matching SYN received a reset.");
            if (duplicateSyn) SafeLog("TCP duplicate SYN retransmitted SYN-ACK.");
            return true;
        }

        private void ProcessTcpAcknowledgementLocked(Flow flow, uint acknowledgement, List<byte[]> output)
        {
            if (SequenceGreaterThan(acknowledgement, flow.ServerNext)) return;
            if (SequenceGreaterThan(acknowledgement, flow.ServerAcked))
            {
                flow.ServerAcked = acknowledgement;
                while (flow.Sent.Count > 0)
                {
                    TcpSent sent = flow.Sent[0];
                    uint end = unchecked(sent.Sequence + (uint)sent.SequenceLength);
                    if (SequenceGreaterThanOrEqual(acknowledgement, end))
                    {
                        flow.Sent.RemoveAt(0);
                        continue;
                    }

                    if (SequenceGreaterThan(acknowledgement, sent.Sequence))
                    {
                        uint consumedValue = unchecked(acknowledgement - sent.Sequence);
                        int consumed = consumedValue > Int32.MaxValue ? 0 : (int)consumedValue;
                        if ((sent.Flags & 0x02) != 0)
                        {
                            if (consumed >= 1) flow.Sent.RemoveAt(0);
                            break;
                        }
                        if (sent.Payload != null && consumed > 0)
                        {
                            if (consumed >= sent.Payload.Length)
                            {
                                flow.Sent.RemoveAt(0);
                                continue;
                            }
                            sent.Payload = CopyBytes(sent.Payload, consumed, sent.Payload.Length - consumed);
                            sent.Sequence = acknowledgement;
                            sent.SequenceLength -= consumed;
                            sent.LastSentUtc = DateTime.UtcNow;
                        }
                    }
                    break;
                }
            }

            if (flow.SynAckSent && SequenceGreaterThanOrEqual(acknowledgement,
                unchecked(flow.ServerIss + 1)))
                flow.Established = true;

            PumpUpstreamLocked(flow, output);
        }

        private void PumpUpstreamLocked(Flow flow, List<byte[]> output)
        {
            if (!flow.Active || !flow.Connected || !flow.Established) return;
            int maximumWindow = flow.ClientWindow;
            if (maximumWindow > TcpWindowLimit) maximumWindow = TcpWindowLimit;
            int outstanding = GetOutstandingPayloadBytes(flow);

            while (flow.PendingFromSocket.Count > 0 && outstanding < maximumWindow)
            {
                int allowed = maximumWindow - outstanding;
                if (allowed > TcpMss) allowed = TcpMss;
                PendingChunk chunk = flow.PendingFromSocket.Peek();
                int available = chunk.Data.Length - chunk.Offset;
                int take = available < allowed ? available : allowed;
                if (take <= 0) break;

                byte[] payload = CopyBytes(chunk.Data, chunk.Offset, take);
                chunk.Offset += take;
                flow.PendingFromSocketBytes -= take;
                if (chunk.Offset >= chunk.Data.Length) flow.PendingFromSocket.Dequeue();

                TcpSent sent = new TcpSent();
                sent.Sequence = flow.ServerNext;
                sent.Flags = 0x18;
                sent.Payload = payload;
                sent.SequenceLength = payload.Length;
                sent.LastSentUtc = DateTime.UtcNow;
                flow.Sent.Add(sent);
                output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                    flow.RemotePort, flow.ClientPort, sent.Sequence, flow.ClientNext,
                    sent.Flags, sent.Payload, false, GetAdvertisedWindow(flow)));
                flow.ServerNext = unchecked(flow.ServerNext + (uint)payload.Length);
                outstanding += payload.Length;
            }

            if (flow.ServerFinPending && !flow.ServerFinSent && flow.PendingFromSocket.Count == 0 &&
                outstanding < maximumWindow)
            {
                TcpSent fin = new TcpSent();
                fin.Sequence = flow.ServerNext;
                fin.Flags = 0x11;
                fin.Payload = null;
                fin.SequenceLength = 1;
                fin.LastSentUtc = DateTime.UtcNow;
                flow.Sent.Add(fin);
                output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                    flow.RemotePort, flow.ClientPort, fin.Sequence, flow.ClientNext,
                    fin.Flags, null, false, GetAdvertisedWindow(flow)));
                flow.ServerNext = unchecked(flow.ServerNext + 1);
                flow.ServerFinSent = true;
            }
            Monitor.PulseAll(_sync);
        }

        private void StartConnect(Flow flow)
        {
            Socket socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                socket.NoDelay = true;
                socket.SendTimeout = 10000;
                socket.ReceiveTimeout = 1000;
                socket.Bind(new IPEndPoint(_publicAddress, 0));

                lock (_sync)
                {
                    if (_disposed || !flow.Active || !_flows.ContainsKey(flow.Key))
                    {
                        CloseSocket(socket);
                        return;
                    }
                    flow.Socket = socket;
                }

                IPEndPoint endpoint = new IPEndPoint(UInt32ToIpAddress(flow.RemoteIp), flow.RemotePort);
                socket.BeginConnect(endpoint, delegate(IAsyncResult result)
                {
                    CompleteConnect(flow, socket, result);
                }, null);
            }
            catch (Exception ex)
            {
                if (socket != null) CloseSocket(socket);
                FailFlow(flow, "TCP connect failed: " + ex.Message, true, TcpFlowFailureKind.UpstreamConnect);
            }
        }

        private void CompleteConnect(Flow flow, Socket socket, IAsyncResult result)
        {
            try
            {
                socket.EndConnect(result);
            }
            catch (Exception ex)
            {
                FailFlow(flow, "TCP connect failed: " + ex.Message, true, TcpFlowFailureKind.UpstreamConnect);
                return;
            }

            List<byte[]> output = new List<byte[]>();
            bool startSender = false;
            bool startReceiver = false;
            lock (_sync)
            {
                if (_disposed || !flow.Active || !_flows.ContainsKey(flow.Key) ||
                    !Object.ReferenceEquals(flow.Socket, socket))
                {
                    CloseSocket(socket);
                    return;
                }

                flow.Connected = true;
                flow.SynAckSent = true;
                TcpSent synAck = new TcpSent();
                synAck.Sequence = flow.ServerIss;
                synAck.Flags = 0x12;
                synAck.Payload = null;
                synAck.SequenceLength = 1;
                synAck.LastSentUtc = DateTime.UtcNow;
                flow.Sent.Add(synAck);
                flow.ServerNext = unchecked(flow.ServerIss + 1);
                output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                    flow.RemotePort, flow.ClientPort, flow.ServerIss, flow.ClientNext,
                    0x12, null, true, GetAdvertisedWindow(flow)));
                startReceiver = true;
                if ((flow.PendingToSocket.Count > 0 || flow.ClientFinReceived) && !flow.SendWorkerActive)
                {
                    flow.SendWorkerActive = true;
                    startSender = true;
                }
                Monitor.PulseAll(_sync);
            }

            EmitFrames(output);
            if (startReceiver && !TryStartSocketWorker(delegate() { ReceiveFromSocketLoop(flow); }))
                FailFlow(flow, "Socket worker could not start for TCP receive worker", true, TcpFlowFailureKind.WorkerStart);
            if (startSender && !TryStartSocketWorker(delegate() { SendToSocketLoop(flow); }))
                FailFlow(flow, "Socket worker could not start for TCP send worker", true, TcpFlowFailureKind.WorkerStart);
            SafeLog("TCP connect established: " + FlowDescription(flow));
        }

        private void SendToSocketLoop(Flow flow)
        {
            while (true)
            {
                byte[] data = null;
                Socket socket = null;
                bool shutdownSend = false;
                List<byte[]> output = null;
                Socket closedSocket = null;

                lock (_sync)
                {
                    if (_disposed || !flow.Active || !_flows.ContainsKey(flow.Key) || flow.Socket == null)
                    {
                        flow.SendWorkerActive = false;
                        return;
                    }
                    socket = flow.Socket;
                    if (flow.PendingToSocket.Count > 0)
                    {
                        data = flow.PendingToSocket.Dequeue();
                    }
                    else if (flow.ClientFinReceived && !flow.SendShutdownDone)
                    {
                        flow.SendShutdownDone = true;
                        shutdownSend = true;
                    }
                    else
                    {
                        flow.SendWorkerActive = false;
                        output = new List<byte[]>();
                        output.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                            flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                            0x10, null, false, GetAdvertisedWindow(flow)));
                        closedSocket = RemoveIfFullyClosedLocked(flow);
                        Monitor.PulseAll(_sync);
                    }
                }

                if (output != null)
                {
                    EmitFrames(output);
                    if (closedSocket != null) CloseSocket(closedSocket);
                    return;
                }

                try
                {
                    if (shutdownSend)
                    {
                        socket.Shutdown(SocketShutdown.Send);
                    }
                    else
                    {
                        int sent = 0;
                        while (sent < data.Length)
                        {
                            int count = socket.Send(data, sent, data.Length - sent, SocketFlags.None);
                            if (count <= 0) throw new SocketException((int)SocketError.ConnectionReset);
                            sent += count;
                        }
                    }
                }
                catch (Exception ex)
                {
                    FailFlow(flow, "TCP upstream send failed: " + ex.Message, true, TcpFlowFailureKind.UpstreamSend);
                    return;
                }

                if (data != null)
                {
                    List<byte[]> ack = new List<byte[]>();
                    lock (_sync)
                    {
                        if (!flow.Active) return;
                        flow.PendingToSocketBytes -= data.Length;
                        if (flow.PendingToSocketBytes < 0) flow.PendingToSocketBytes = 0;
                        ack.Add(BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                            flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                            0x10, null, false, GetAdvertisedWindow(flow)));
                        Monitor.PulseAll(_sync);
                    }
                    EmitFrames(ack);
                }
            }
        }

        private void ReceiveFromSocketLoop(Flow flow)
        {
            while (true)
            {
                Socket socket;
                int readLength;
                lock (_sync)
                {
                    while (!_disposed && flow.Active && _flows.ContainsKey(flow.Key) &&
                        flow.Connected &&
                        GetOutstandingPayloadBytes(flow) + flow.PendingFromSocketBytes >= TcpWindowLimit)
                    {
                        Monitor.Wait(_sync, 1000);
                    }
                    if (_disposed || !flow.Active || !_flows.ContainsKey(flow.Key) ||
                        !flow.Connected || flow.ServerFinPending || flow.ServerFinSent)
                        return;

                    int available = TcpWindowLimit - GetOutstandingPayloadBytes(flow) - flow.PendingFromSocketBytes;
                    if (available <= 0) continue;
                    readLength = available < TcpMss ? available : TcpMss;
                    socket = flow.Socket;
                }

                byte[] buffer = new byte[readLength];
                int received;
                try
                {
                    received = socket.Receive(buffer, 0, buffer.Length, SocketFlags.None);
                }
                catch (SocketException ex)
                {
                    if (ex.SocketErrorCode == SocketError.TimedOut ||
                        ex.SocketErrorCode == SocketError.WouldBlock)
                        continue;
                    FailFlow(flow, "TCP upstream receive failed: " + ex.Message, true, TcpFlowFailureKind.UpstreamReceive);
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    FailFlow(flow, "TCP upstream receive failed: " + ex.Message, true, TcpFlowFailureKind.UpstreamReceive);
                    return;
                }

                List<byte[]> output = new List<byte[]>();
                lock (_sync)
                {
                    if (!flow.Active || !_flows.ContainsKey(flow.Key)) return;
                    if (received == 0)
                    {
                        Interlocked.Increment(ref _tcpUpstreamFins);
                        flow.ServerFinPending = true;
                        PumpUpstreamLocked(flow, output);
                        Monitor.PulseAll(_sync);
                    }
                    else
                    {
                        byte[] data = CopyBytes(buffer, 0, received);
                        flow.PendingFromSocket.Enqueue(new PendingChunk(data));
                        flow.PendingFromSocketBytes += received;
                        PumpUpstreamLocked(flow, output);
                        Monitor.PulseAll(_sync);
                    }
                }
                EmitFrames(output);
                if (received == 0) return;
            }
        }

        private void FailFlow(Flow flow, string reason, bool sendReset, TcpFlowFailureKind failureKind)
        {
            Socket socket = null;
            byte[] reset = null;
            bool removed = false;
            lock (_sync)
            {
                if (flow.Active && _flows.ContainsKey(flow.Key))
                {
                    if (sendReset)
                        reset = BuildTcpFrame(flow.ClientMac, flow.RemoteIp, flow.ClientIp,
                            flow.RemotePort, flow.ClientPort, flow.ServerNext, flow.ClientNext,
                            0x14, null, false, GetAdvertisedWindow(flow));
                    socket = RemoveFlowLocked(flow);
                    removed = true;
                    Monitor.PulseAll(_sync);
                }
            }
            if (socket != null) CloseSocket(socket);
            if (reset != null) EmitFrame(reset);
            if (removed)
            {
                switch (failureKind)
                {
                    case TcpFlowFailureKind.WorkerStart:
                        Interlocked.Increment(ref _tcpWorkerStartFailures);
                        break;
                    case TcpFlowFailureKind.UpstreamConnect:
                        Interlocked.Increment(ref _tcpUpstreamConnectFailures);
                        break;
                    case TcpFlowFailureKind.UpstreamSend:
                        Interlocked.Increment(ref _tcpUpstreamSendFailures);
                        break;
                    case TcpFlowFailureKind.UpstreamReceive:
                        Interlocked.Increment(ref _tcpUpstreamReceiveFailures);
                        break;
                }
                SafeLog(reason + ": " + FlowDescription(flow));
            }
        }

        private int GetOutstandingPayloadBytes(Flow flow)
        {
            int total = 0;
            for (int i = 0; i < flow.Sent.Count; i++)
            {
                if (flow.Sent[i].Payload != null) total += flow.Sent[i].Payload.Length;
            }
            return total;
        }

        private int GetAdvertisedWindow(Flow flow)
        {
            int available = TcpWindowLimit - flow.PendingToSocketBytes;
            if (available < 0) available = 0;
            if (available > TcpWindowLimit) available = TcpWindowLimit;
            return available;
        }

        private Socket RemoveIfFullyClosedLocked(Flow flow)
        {
            if (flow.ClientFinReceived && flow.ServerFinSent && flow.SendShutdownDone &&
                flow.PendingToSocketBytes == 0 && flow.PendingToSocket.Count == 0 &&
                flow.Sent.Count == 0)
                return RemoveFlowLocked(flow);
            return null;
        }

        private Socket RemoveFlowLocked(Flow flow)
        {
            Flow current;
            if (_flows.TryGetValue(flow.Key, out current) && Object.ReferenceEquals(current, flow))
            {
                _flows.Remove(flow.Key);
                DecrementClientFlowCountLocked(flow.ClientKey);
            }
            flow.Active = false;
            Monitor.PulseAll(_sync);
            return flow.Socket;
        }

        private void RunUdpFlow(UdpFlow flow)
        {
            Socket socket = null;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(_publicAddress, 0));
                socket.Connect(new IPEndPoint(UInt32ToIpAddress(flow.RemoteIp), flow.RemotePort));

                lock (_sync)
                {
                    if (_disposed || !flow.Active || !_udpFlows.ContainsKey(flow.Key))
                    {
                        CloseSocket(socket);
                        return;
                    }
                    flow.Socket = socket;
                }

                Thread receiver = new Thread(delegate() { ReceiveUdpFlow(flow); });
                receiver.IsBackground = true;
                receiver.Name = "UfiGateway-UDP-recv";
                receiver.Start();

                Thread sender = new Thread(delegate() { SendUdpFlow(flow); });
                sender.IsBackground = true;
                sender.Name = "UfiGateway-UDP-send";
                sender.Start();
            }
            catch (Exception ex)
            {
                RemoveUdpFlow(flow, "UDP upstream failed: " + ex.Message);
            }
            finally
            {
                if (socket != null && !IsUdpFlowActive(flow)) CloseSocket(socket);
            }
        }

        private void SendUdpFlow(UdpFlow flow)
        {
            while (true)
            {
                byte[] datagram;
                Socket socket;
                lock (_sync)
                {
                    while (!_disposed && flow.Active && _udpFlows.ContainsKey(flow.Key) &&
                        flow.Pending.Count == 0)
                        Monitor.Wait(_sync, 1000);
                    if (_disposed || !flow.Active || !_udpFlows.ContainsKey(flow.Key)) return;
                    datagram = flow.Pending.Dequeue();
                    flow.PendingBytes -= datagram.Length;
                    socket = flow.Socket;
                }

                try
                {
                    socket.Send(datagram);
                }
                catch (Exception ex)
                {
                    RemoveUdpFlow(flow, "UDP upstream send failed: " + ex.Message);
                    return;
                }
            }
        }

        private void ReceiveUdpFlow(UdpFlow flow)
        {
            byte[] buffer = new byte[MaximumUdpPayload];
            while (true)
            {
                Socket socket;
                lock (_sync)
                {
                    if (_disposed || !flow.Active || !_udpFlows.ContainsKey(flow.Key)) return;
                    socket = flow.Socket;
                }
                if (socket == null) return;

                int received;
                try
                {
                    received = socket.Receive(buffer, 0, buffer.Length, SocketFlags.None);
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    RemoveUdpFlow(flow, "UDP upstream receive failed: " + ex.Message);
                    return;
                }
                if (received <= 0) continue;

                lock (_sync)
                {
                    if (!flow.Active || !_udpFlows.ContainsKey(flow.Key)) return;
                    flow.LastActivityUtc = DateTime.UtcNow;
                }
                byte[] udp = BuildUdpSegment(flow.ReplyIp, flow.ClientIp,
                    flow.RemotePort, flow.ClientPort, CopyBytes(buffer, 0, received));
                EmitFrames(BuildIpv4Frames(flow.ClientMac, flow.ReplyIp, flow.ClientIp, 17, udp));
                lock (_sync)
                {
                    if (flow.Active) flow.LastActivityUtc = DateTime.UtcNow;
                }
            }
        }

        private bool IsUdpFlowActive(UdpFlow flow)
        {
            lock (_sync) return flow.Active && _udpFlows.ContainsKey(flow.Key);
        }

        private void RemoveUdpFlow(UdpFlow flow, string reason)
        {
            Socket socket;
            lock (_sync)
            {
                socket = RemoveUdpFlowLocked(flow);
                Monitor.PulseAll(_sync);
            }
            if (socket != null) CloseSocket(socket);
            if (socket != null) SafeLog(reason + ": " + UdpFlowDescription(flow));
        }

        private Socket RemoveUdpFlowLocked(UdpFlow flow)
        {
            UdpFlow current;
            if (_udpFlows.TryGetValue(flow.Key, out current) && Object.ReferenceEquals(current, flow))
            {
                _udpFlows.Remove(flow.Key);
                DecrementClientFlowCountLocked(flow.ClientKey);
            }
            flow.Active = false;
            Monitor.PulseAll(_sync);
            return flow.Socket;
        }

        private byte[] BuildDhcpReply(byte[] requestFrame, int requestOffset, int requestLength,
            byte responseType, uint assignedAddress)
        {
            // BOOTP minimum message size, including all seven four-byte options and END.
            byte[] body = new byte[240 + 3 + 7 * 6 + 1];
            body[0] = 2;
            body[1] = requestFrame[requestOffset + 1];
            body[2] = requestFrame[requestOffset + 2];
            body[3] = requestFrame[requestOffset + 3];
            CopyBytes(requestFrame, requestOffset + 4, 4).CopyTo(body, 4);
            CopyBytes(requestFrame, requestOffset + 8, 2).CopyTo(body, 8);
            CopyBytes(requestFrame, requestOffset + 10, 2).CopyTo(body, 10); // client flags
            CopyBytes(requestFrame, requestOffset + 12, 4).CopyTo(body, 12); // ciaddr
            WriteUInt32(body, 16, assignedAddress);
            WriteUInt32(body, 20, _privateIp);
            CopyBytes(requestFrame, requestOffset + 24, 4).CopyTo(body, 24);
            CopyBytes(requestFrame, requestOffset + 28, 16).CopyTo(body, 28);
            WriteUInt32(body, 236, 0x63825363);

            int offset = 240;
            body[offset++] = 53; body[offset++] = 1; body[offset++] = responseType;
            body[offset++] = 54; body[offset++] = 4; WriteUInt32(body, offset, _privateIp); offset += 4;
            body[offset++] = 1; body[offset++] = 4; WriteUInt32(body, offset, 0xFFFFFF00); offset += 4;
            body[offset++] = 3; body[offset++] = 4; WriteUInt32(body, offset, _privateIp); offset += 4;
            body[offset++] = 6; body[offset++] = 4; WriteUInt32(body, offset, _privateIp); offset += 4;
            body[offset++] = 51; body[offset++] = 4; WriteUInt32(body, offset, DhcpLeaseSeconds); offset += 4;
            body[offset++] = 58; body[offset++] = 4; WriteUInt32(body, offset, 1800); offset += 4;
            body[offset++] = 59; body[offset++] = 4; WriteUInt32(body, offset, 3150); offset += 4;
            body[offset] = 255;

            return body;
        }

        private uint AllocateLeaseLocked(string hardwareKey, uint preferredAddress, DateTime now)
        {
            DhcpLease current;
            uint selected = 0;
            if (IsPoolAddress(preferredAddress) && IsAddressAvailableLocked(preferredAddress, hardwareKey, now))
                selected = preferredAddress;
            else if (_leases.TryGetValue(hardwareKey, out current) && current.ExpiresUtc > now &&
                IsPoolAddress(current.Address) && IsAddressAvailableLocked(current.Address, hardwareKey, now))
                selected = current.Address;

            if (selected == 0)
            {
                uint address;
                for (address = PoolFirst; address <= PoolLast; address++)
                {
                    if (IsAddressAvailableLocked(address, hardwareKey, now))
                    {
                        selected = address;
                        break;
                    }
                }
            }
            if (selected == 0) return 0;

            DhcpLease lease = new DhcpLease();
            lease.Address = selected;
            lease.ExpiresUtc = now.AddSeconds(DhcpLeaseSeconds);
            _leases[hardwareKey] = lease;
            return selected;
        }

        private bool IsAddressAvailableLocked(uint address, string hardwareKey, DateTime now)
        {
            foreach (KeyValuePair<string, DhcpLease> pair in _leases)
            {
                if (pair.Value.ExpiresUtc > now && pair.Value.Address == address && pair.Key != hardwareKey)
                    return false;
            }
            return true;
        }

        private byte[] BuildUntrackedReset(byte[] clientMac, uint clientIp, uint remoteIp,
            int clientPort, int remotePort, uint sequence, uint acknowledgement,
            byte incomingFlags, int payloadLength)
        {
            if ((incomingFlags & 0x10) != 0)
                return BuildTcpFrame(clientMac, remoteIp, clientIp, remotePort, clientPort,
                    acknowledgement, 0, 0x04, null, false, 0);
            uint ack = unchecked(sequence + (uint)payloadLength +
                (((incomingFlags & 0x02) != 0) ? 1U : 0U) +
                (((incomingFlags & 0x01) != 0) ? 1U : 0U));
            return BuildTcpFrame(clientMac, remoteIp, clientIp, remotePort, clientPort,
                0, ack, 0x14, null, false, 0);
        }

        private byte[] BuildTcpFrame(byte[] clientMac, uint sourceIp, uint destinationIp,
            int sourcePort, int destinationPort, uint sequence, uint acknowledgement,
            byte flags, byte[] payload, bool includeMssOption, int window)
        {
            int payloadLength = payload == null ? 0 : payload.Length;
            int headerLength = includeMssOption ? 24 : 20;
            byte[] tcp = new byte[headerLength + payloadLength];
            WriteUInt16(tcp, 0, (ushort)sourcePort);
            WriteUInt16(tcp, 2, (ushort)destinationPort);
            WriteUInt32(tcp, 4, sequence);
            WriteUInt32(tcp, 8, acknowledgement);
            tcp[12] = (byte)((headerLength / 4) << 4);
            tcp[13] = flags;
            WriteUInt16(tcp, 14, (ushort)window);
            if (includeMssOption)
            {
                tcp[20] = 2;
                tcp[21] = 4;
                WriteUInt16(tcp, 22, TcpMss);
            }
            if (payloadLength > 0) payload.CopyTo(tcp, headerLength);
            WriteUInt16(tcp, 16, ChecksumWithPseudoHeader(sourceIp, destinationIp, 6, tcp, 0, tcp.Length));
            List<byte[]> frames = BuildIpv4Frames(clientMac, sourceIp, destinationIp, 6, tcp);
            return frames.Count == 0 ? new byte[0] : frames[0];
        }

        private byte[] BuildUdpSegment(uint sourceIp, uint destinationIp, int sourcePort,
            int destinationPort, byte[] payload)
        {
            byte[] udp = new byte[8 + payload.Length];
            WriteUInt16(udp, 0, (ushort)sourcePort);
            WriteUInt16(udp, 2, (ushort)destinationPort);
            WriteUInt16(udp, 4, (ushort)udp.Length);
            payload.CopyTo(udp, 8);
            ushort checksum = ChecksumWithPseudoHeader(sourceIp, destinationIp, 17, udp, 0, udp.Length);
            if (checksum == 0) checksum = 0xFFFF;
            WriteUInt16(udp, 6, checksum);
            return udp;
        }

        private List<byte[]> BuildIpv4Frames(byte[] destinationMac, uint sourceIp,
            uint destinationIp, byte protocol, byte[] payload)
        {
            List<byte[]> frames = new List<byte[]>();
            int offset = 0;
            int identification = Interlocked.Increment(ref _ipId) & 0xFFFF;
            while (offset < payload.Length)
            {
                int remaining = payload.Length - offset;
                int chunkLength = remaining > 1480 ? 1480 : remaining;
                bool more = offset + chunkLength < payload.Length;
                if (more) chunkLength &= ~7;
                if (chunkLength <= 0) break;

                byte[] frame = new byte[EthernetHeaderLength + Ipv4HeaderLength + chunkLength];
                destinationMac.CopyTo(frame, 0);
                _privateMac.CopyTo(frame, 6);
                WriteUInt16(frame, 12, 0x0800);
                int ipOffset = EthernetHeaderLength;
                frame[ipOffset] = 0x45;
                WriteUInt16(frame, ipOffset + 2, (ushort)(Ipv4HeaderLength + chunkLength));
                WriteUInt16(frame, ipOffset + 4, (ushort)identification);
                ushort fragment = (ushort)(offset / 8);
                if (more) fragment |= 0x2000;
                WriteUInt16(frame, ipOffset + 6, fragment);
                frame[ipOffset + 8] = 64;
                frame[ipOffset + 9] = protocol;
                WriteUInt32(frame, ipOffset + 12, sourceIp);
                WriteUInt32(frame, ipOffset + 16, destinationIp);
                WriteUInt16(frame, ipOffset + 10, Checksum(frame, ipOffset, Ipv4HeaderLength));
                CopyBytes(payload, offset, chunkLength).CopyTo(frame, ipOffset + Ipv4HeaderLength);
                frames.Add(frame);
                offset += chunkLength;
            }
            return frames;
        }

        private void EmitFrames(List<byte[]> frames)
        {
            for (int i = 0; i < frames.Count; i++) EmitFrame(frames[i]);
        }

        private void EmitFrame(byte[] frame)
        {
            TryEmitFrame(frame);
        }

        private bool TryEmitFrame(byte[] frame)
        {
            if (frame == null || frame.Length == 0) return false;
            lock (_sync)
            {
                if (_disposed) return false;
            }
            try
            {
                lock (_emitSync) return _emit(frame);
            }
            catch (Exception ex)
            {
                SafeLog("frame emit callback failed: " + ex.Message);
                return false;
            }
        }

        private void SafeLog(string message)
        {
            if (_log == null) return;
            try
            {
                lock (_logSync) _log(message);
            }
            catch
            {
            }
        }

        private void CloseSockets(List<Socket> sockets)
        {
            for (int i = 0; i < sockets.Count; i++) CloseSocket(sockets[i]);
        }

        private static void CloseSocket(Socket socket)
        {
            if (socket == null) return;
            try { socket.Close(); }
            catch { }
        }

        private static bool IsHandledProtocol(byte protocol, uint sourceIp)
        {
            if (protocol == 6 || protocol == 17 || protocol == 1)
                return sourceIp == 0 || IsDownstreamSource(sourceIp);
            return false;
        }

        private static bool IsDownstreamSource(uint address)
        {
            return (address & SubnetMask) == SubnetBase;
        }

        private static bool IsPoolAddress(uint address)
        {
            return address >= PoolFirst && address <= PoolLast;
        }

        private static uint NextRandomUInt32Locked(Random random)
        {
            return ((uint)random.Next(0, 65536) << 16) | (uint)random.Next(0, 65536);
        }

        private uint NextRandomUInt32Locked()
        {
            return NextRandomUInt32Locked(_random);
        }

        private static bool SequenceGreaterThan(uint first, uint second)
        {
            return unchecked((int)(first - second)) > 0;
        }

        private static bool SequenceGreaterThanOrEqual(uint first, uint second)
        {
            return first == second || SequenceGreaterThan(first, second);
        }

        private static bool SequenceLessThan(uint first, uint second)
        {
            return unchecked((int)(first - second)) < 0;
        }

        private static string FlowKey(uint clientIp, int clientPort, uint remoteIp, int remotePort)
        {
            return Ipv4ToString(clientIp) + ":" + clientPort + ">" +
                Ipv4ToString(remoteIp) + ":" + remotePort;
        }

        private static string UdpFlowKey(uint clientIp, int clientPort, uint replyIp,
            int remotePort, uint remoteIp)
        {
            return Ipv4ToString(clientIp) + ":" + clientPort + ">" +
                Ipv4ToString(replyIp) + ":" + remotePort + "@" + Ipv4ToString(remoteIp);
        }

        private static string UdpFlowDescription(UdpFlow flow)
        {
            return Ipv4ToString(flow.ClientIp) + ":" + flow.ClientPort + " -> " +
                Ipv4ToString(flow.RemoteIp) + ":" + flow.RemotePort;
        }

        private static string FlowDescription(Flow flow)
        {
            return Ipv4ToString(flow.ClientIp) + ":" + flow.ClientPort + " -> " +
                Ipv4ToString(flow.RemoteIp) + ":" + flow.RemotePort;
        }

        private static IPAddress ParseOptionalIpv4(string value, string name)
        {
            if (String.IsNullOrEmpty(value)) return null;
            IPAddress address;
            if (!IPAddress.TryParse(value, out address) || address.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("GatewayConfig." + name + " must be an IPv4 address.", "config");
            return address;
        }

        private static uint Ipv4ToUInt32(IPAddress address)
        {
            byte[] bytes = address.GetAddressBytes();
            return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) |
                ((uint)bytes[2] << 8) | bytes[3];
        }

        private static IPAddress UInt32ToIpAddress(uint address)
        {
            return new IPAddress(new byte[] {
                (byte)(address >> 24), (byte)(address >> 16), (byte)(address >> 8), (byte)address });
        }

        private static string Ipv4ToString(uint address)
        {
            return ((address >> 24) & 255) + "." + ((address >> 16) & 255) + "." +
                ((address >> 8) & 255) + "." + (address & 255);
        }

        private static byte[] CopyBytes(byte[] source, int offset, int length)
        {
            byte[] copy = new byte[length];
            Buffer.BlockCopy(source, offset, copy, 0, length);
            return copy;
        }

        private static bool BytesEqual(byte[] first, byte[] second)
        {
            if (first == null || second == null || first.Length != second.Length) return false;
            for (int i = 0; i < first.Length; i++) if (first[i] != second[i]) return false;
            return true;
        }

        private static string MacKey(byte[] mac)
        {
            return mac[0].ToString("X2") + mac[1].ToString("X2") + mac[2].ToString("X2") +
                mac[3].ToString("X2") + mac[4].ToString("X2") + mac[5].ToString("X2");
        }

        private bool HasClientFlowCapacityLocked(byte[] mac)
        {
            int count;
            return !_clientFlowCounts.TryGetValue(MacKey(mac), out count) || count < MaximumFlowsPerClient;
        }

        private void IncrementClientFlowCountLocked(string clientKey)
        {
            int count;
            _clientFlowCounts.TryGetValue(clientKey, out count);
            _clientFlowCounts[clientKey] = count + 1;
        }

        private void DecrementClientFlowCountLocked(string clientKey)
        {
            int count;
            if (clientKey == null || !_clientFlowCounts.TryGetValue(clientKey, out count)) return;
            if (count <= 1) _clientFlowCounts.Remove(clientKey);
            else _clientFlowCounts[clientKey] = count - 1;
        }

        private static byte[] BroadcastMac()
        {
            return new byte[] { 255, 255, 255, 255, 255, 255 };
        }

        private static ushort ReadUInt16(byte[] data, int offset)
        {
            return (ushort)(((uint)data[offset] << 8) | data[offset + 1]);
        }

        private static uint ReadUInt32(byte[] data, int offset)
        {
            return ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16) |
                ((uint)data[offset + 2] << 8) | data[offset + 3];
        }

        private static void WriteUInt16(byte[] data, int offset, int value)
        {
            data[offset] = (byte)(value >> 8);
            data[offset + 1] = (byte)value;
        }

        private static void WriteUInt32(byte[] data, int offset, uint value)
        {
            data[offset] = (byte)(value >> 24);
            data[offset + 1] = (byte)(value >> 16);
            data[offset + 2] = (byte)(value >> 8);
            data[offset + 3] = (byte)value;
        }

        private static ushort Checksum(byte[] data, int offset, int length)
        {
            long sum = 0;
            int end = offset + length;
            int i = offset;
            while (i + 1 < end)
            {
                sum += ((uint)data[i] << 8) | data[i + 1];
                i += 2;
            }
            if (i < end) sum += (uint)data[i] << 8;
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)(~sum & 0xFFFF);
        }

        private static ushort ChecksumWithPseudoHeader(uint sourceIp, uint destinationIp,
            byte protocol, byte[] segment, int offset, int length)
        {
            byte[] data = new byte[12 + length];
            WriteUInt32(data, 0, sourceIp);
            WriteUInt32(data, 4, destinationIp);
            data[9] = protocol;
            WriteUInt16(data, 10, length);
            Buffer.BlockCopy(segment, offset, data, 12, length);
            return Checksum(data, 0, data.Length);
        }

        private sealed class ParsedIpv4
        {
            public uint Source;
            public uint Destination;
            public byte Protocol;
            public int Offset;
            public int HeaderLength;
            public int TotalLength;
            public int PayloadOffset;
            public int PayloadLength;
            public byte[] SourceMac;
        }

        private sealed class Flow
        {
            public string Key;
            public string ClientKey;
            public byte[] ClientMac;
            public uint ClientIp;
            public int ClientPort;
            public uint RemoteIp;
            public int RemotePort;
            public uint ClientIss;
            public uint ClientNext;
            public uint ServerIss;
            public uint ServerNext;
            public uint ServerAcked;
            public int ClientWindow;
            public Socket Socket;
            public readonly List<TcpSent> Sent = new List<TcpSent>();
            public readonly Queue<byte[]> PendingToSocket = new Queue<byte[]>();
            public readonly Queue<PendingChunk> PendingFromSocket = new Queue<PendingChunk>();
            public int PendingToSocketBytes;
            public int PendingFromSocketBytes;
            public DateTime CreatedUtc;
            public DateTime LastActivityUtc;
            public bool Active;
            public bool Connected;
            public bool SynAckSent;
            public bool Established;
            public bool SendWorkerActive;
            public bool ClientFinReceived;
            public bool SendShutdownDone;
            public bool ServerFinPending;
            public bool ServerFinSent;
        }

        private sealed class TcpRetry
        {
            public Flow Flow;
            public TcpSent Sent;
            public uint Sequence;
            public DateTime LastSentUtc;
            public byte[] Frame;
        }

        private sealed class TcpSent
        {
            public uint Sequence;
            public byte Flags;
            public byte[] Payload;
            public int SequenceLength;
            public int Retries;
            public DateTime LastSentUtc;
        }

        private sealed class PendingChunk
        {
            public readonly byte[] Data;
            public int Offset;
            public PendingChunk(byte[] data) { Data = data; }
        }

        private sealed class DhcpLease
        {
            public uint Address;
            public DateTime ExpiresUtc;
        }

        private sealed class DnsQuery
        {
            public string Key;
            public byte[] ClientMac;
            public uint ClientIp;
            public int ClientPort;
            public byte[] Payload;
        }

        private sealed class UdpFlow
        {
            public string Key;
            public string ClientKey;
            public byte[] ClientMac;
            public uint ClientIp;
            public int ClientPort;
            public uint ReplyIp;
            public uint RemoteIp;
            public int RemotePort;
            public readonly Queue<byte[]> Pending = new Queue<byte[]>();
            public int PendingBytes;
            public Socket Socket;
            public DateTime LastActivityUtc;
            public bool Active;
        }
    }
}
