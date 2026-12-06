using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;

namespace UfiGateway
{
    internal static class Program
    {
#if !UFI_STANDALONE
        // Synthetic defaults; the installer build defines UFI_STANDALONE.
        private const string PrivateGuid = "{11111111-1111-4111-8111-111111111111}";
        private const string PublicGuid = "{22222222-2222-4222-8222-222222222222}";
        private const string OwnerName = @"Global\UfiGateway.LegacyConsole";
        private static readonly string ConsoleDll = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ndisapi.dll");
#endif
        private const string PrivateIp = "192.168.5.1";

        private sealed class NetworkPlan
        {
            public string Source, Dns, DnsFallback, Upstream, Downstream;
        }

        private static bool Usable(IPAddress address)
        {
            if (address == null || address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(address)) return false;
            byte[] b = address.GetAddressBytes();
            return b[0] != 0 && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
        }

        internal static string SelectUpstream(string[] addresses, string[] masks, string[] gateways)
        {
            if (addresses.Length != masks.Length) throw new ArgumentException("Missing IPv4 masks.");
            List<string> usable = new List<string>(), local = new List<string>();
            bool hasGateway = false;
            foreach (string g in gateways) if (Usable(IPAddress.Parse(g))) hasGateway = true;
            if (!hasGateway) throw new InvalidOperationException("AX101 has no IPv4 gateway yet.");
            for (int i = 0; i < addresses.Length; i++)
            {
                IPAddress address = IPAddress.Parse(addresses[i]);
                if (!Usable(address)) continue;
                string text = address.ToString();
                if (!usable.Contains(text)) usable.Add(text);
                byte[] a = address.GetAddressBytes(), mask = IPAddress.Parse(masks[i]).GetAddressBytes();
                if (mask.Length != 4 || (mask[0] | mask[1] | mask[2] | mask[3]) == 0) continue;
                foreach (string g in gateways)
                {
                    IPAddress gateway = IPAddress.Parse(g);
                    if (!Usable(gateway)) continue;
                    byte[] b = gateway.GetAddressBytes();
                    bool same = true;
                    for (int j = 0; j < 4; j++) if ((a[j] & mask[j]) != (b[j] & mask[j])) same = false;
                    if (same && !local.Contains(text)) local.Add(text);
                }
            }
            if (local.Count == 1) return local[0];
            if (local.Count == 0 && usable.Count == 1) return usable[0];
            throw new InvalidOperationException("No unambiguous current IPv4 source on AX101.");
        }

        private static string Snapshot(NetworkInterface nic, IPInterfaceProperties p)
        {
            List<string> parts = new List<string>();
            parts.Add("id=" + nic.Id); parts.Add("mac=" + nic.GetPhysicalAddress());
            parts.Add("name=" + nic.Name); parts.Add("status=" + nic.OperationalStatus);
            foreach (UnicastIPAddressInformation ip in p.UnicastAddresses)
                if (ip.Address.AddressFamily == AddressFamily.InterNetwork) parts.Add("ip=" + ip.Address + "/" + ip.IPv4Mask);
            foreach (GatewayIPAddressInformation gw in p.GatewayAddresses)
                if (gw.Address.AddressFamily == AddressFamily.InterNetwork) parts.Add("gateway=" + gw.Address);
            foreach (IPAddress dns in p.DnsAddresses)
                if (dns.AddressFamily == AddressFamily.InterNetwork) parts.Add("dns=" + dns);
            parts.Sort(StringComparer.Ordinal);
            return String.Join(";", parts.ToArray());
        }

#if UFI_STANDALONE
        private static NetworkPlan ReadPlan(GatewaySettings settings)
        {
            NetworkInterface pub, priv;
            settings.SelectAdapters(NetworkInterface.GetAllNetworkInterfaces(), nic => nic.Id,
                nic => nic.NetworkInterfaceType, nic => nic.Description, out priv, out pub);
#else
        private static NetworkPlan ReadPlan()
        {
            NetworkInterface pub = null, priv = null;
            Guid publicId = new Guid(PublicGuid), privateId = new Guid(PrivateGuid);
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                Guid id;
                if (!Guid.TryParse(nic.Id, out id)) continue;
                if (id == publicId) pub = nic;
                if (id == privateId) priv = nic;
            }
#endif
            if (pub == null || priv == null || pub.OperationalStatus != OperationalStatus.Up || priv.OperationalStatus != OperationalStatus.Up)
                throw new InvalidOperationException("Waiting for the existing AX101 and UFI RNDIS interfaces to be up.");
            IPInterfaceProperties outside = pub.GetIPProperties(), inside = priv.GetIPProperties();
            foreach (GatewayIPAddressInformation gw in inside.GatewayAddresses)
                if (gw.Address.AddressFamily == AddressFamily.InterNetwork && !gw.Address.Equals(IPAddress.Any))
                    throw new InvalidOperationException("RNDIS has an IPv4 gateway; refusing to intercept a possible PC uplink.");
            bool privateReady = false;
            foreach (UnicastIPAddressInformation u in inside.UnicastAddresses)
                if (u.Address.ToString() == PrivateIp && u.IPv4Mask != null && u.IPv4Mask.ToString() == "255.255.255.0") privateReady = true;
            if (!privateReady) throw new InvalidOperationException("Waiting for existing RNDIS 192.168.5.1/24; no addresses will be changed.");
            List<string> ips = new List<string>(), masks = new List<string>(), gateways = new List<string>();
            foreach (UnicastIPAddressInformation u in outside.UnicastAddresses)
            {
                if (!Usable(u.Address) || u.IPv4Mask == null || u.DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred) continue;
                ips.Add(u.Address.ToString()); masks.Add(u.IPv4Mask.ToString());
            }
            foreach (GatewayIPAddressInformation gw in outside.GatewayAddresses)
                if (Usable(gw.Address)) gateways.Add(gw.Address.ToString());
            NetworkPlan plan = new NetworkPlan();
            plan.Source = SelectUpstream(ips.ToArray(), masks.ToArray(), gateways.ToArray());
            foreach (IPAddress dns in outside.DnsAddresses)
                if (Usable(dns))
                {
                    if (plan.Dns == null) plan.Dns = dns.ToString();
                    else if (plan.DnsFallback == null && dns.ToString() != plan.Dns) plan.DnsFallback = dns.ToString();
                }
            if (plan.Dns == null) throw new InvalidOperationException("Waiting for configured IPv4 DNS on AX101.");
            plan.Upstream = Snapshot(pub, outside); plan.Downstream = Snapshot(priv, inside);
            return plan;
        }

        private static void Log(string message)
        {
            Console.WriteLine(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + " " + message);
        }

        internal static void RunGateway(int? seconds, WaitHandle stop, Action<string> log)
        {
            if (IntPtr.Size != 4) throw new InvalidOperationException("An x86 build is required.");
#if UFI_STANDALONE
            if (seconds.HasValue || stop == null) throw new InvalidOperationException("Standalone requires service mode.");
            string dll = NdisRuntime.InstalledDllPath;
#else
            if (seconds.HasValue && seconds.Value <= 0) throw new ArgumentOutOfRangeException("seconds");
            string dll = seconds.HasValue ? ConsoleDll : NdisRuntime.InstalledDllPath;
#endif
            if (!seconds.HasValue && !String.Equals(Path.GetDirectoryName(dll),
                AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Service mode requires an installation under Program Files (x86).");
            if (stop != null && stop.WaitOne(0)) return;
#if UFI_STANDALONE
            // One immutable pair per session, including its rechecks and cleanup. Reload on each new acquisition.
            GatewaySettings settings = GatewaySettings.LoadFromInstall();
            string privateGuid = settings.PrivateId.ToString("D"), publicGuid = settings.PublicId.ToString("D");
            string ownerName = settings.OwnerName;
            Func<NetworkPlan> readPlan = delegate { return ReadPlan(settings); };
#else
            const string privateGuid = PrivateGuid, publicGuid = PublicGuid, ownerName = OwnerName;
            Func<NetworkPlan> readPlan = ReadPlan;
#endif
            using (Mutex owner = new Mutex(false, ownerName))
            {
                bool acquired;
                try { acquired = owner.WaitOne(0); } catch (AbandonedMutexException) { acquired = true; }
                if (!acquired) throw new InvalidOperationException("Another UFI gateway already owns the private interface.");
                try
                {
                    NetworkPlan before = readPlan();
                    log("PROTECTED_UPSTREAM_BEFORE " + before.Upstream);
                    log("DOWNSTREAM " + before.Downstream);
                    log("CLIENT_SOCKETS public=" + before.Source + " dns=" + before.Dns + " duration_s=" + (seconds.HasValue ? seconds.Value.ToString() : "unlimited"));
                    try
                    {
                        using (NdisRuntime runtime = new NdisRuntime(dll, privateGuid, publicGuid, log))
                        using (GatewayCore core = new GatewayCore(runtime.TryQueueFrame, new GatewayConfig { PrivateIp = PrivateIp, PublicIp = before.Source,
                            DnsIp = before.Dns, DnsFallbackIp = before.DnsFallback, PrivateMac = runtime.PrivateMac }, log))
                        {
                            runtime.Run(core, seconds, stop, delegate {
                                NetworkPlan now = readPlan();
                                return now.Upstream == before.Upstream && now.Dns == before.Dns && now.DnsFallback == before.DnsFallback && now.Source == before.Source && now.Downstream == before.Downstream;
                            });
                            log("CORE_FINAL " + core.GetStats());
                        }
                    }
                    finally
                    {
                        // A failed snapshot must never replace an unsafe-cleanup exception.
                        try
                        {
                            NetworkPlan after = readPlan();
                            log("PROTECTED_UPSTREAM_AFTER " + after.Upstream);
                            log(after.Upstream == before.Upstream ? "PROTECTED_UPSTREAM_UNCHANGED" : "PROTECTED_UPSTREAM_CHANGED_EXTERNALLY");
                        }
                        catch (Exception) { log("PROTECTED_UPSTREAM_SNAPSHOT_UNAVAILABLE"); }
                    }
                }
                finally { owner.ReleaseMutex(); }
            }
        }

        public static int Main(string[] args)
        {
            try
            {
#if UFI_STANDALONE
                switch (GatewaySettings.Command(args))
                {
                    case StandaloneCommand.Service: return GatewayWindowsService.Dispatch();
                    case StandaloneCommand.SelfTest: return GatewayTests.Run();
                    case StandaloneCommand.Help:
                        Console.WriteLine("UfiGateway --service (Windows SCM only) | --selftest");
                        return 0;
                    default: throw new ArgumentException("Unrecognized standalone gateway mode.");
                }
#else
                if (args.Length == 1 && args[0] == "--service") return GatewayWindowsService.Dispatch();
                if (args.Length == 1 && args[0] == "--selftest") return GatewayTests.Run();
                if (args.Length == 0)
                {
                    Console.WriteLine("UfiGateway --selftest | --run [--seconds=120] | --service (Windows SCM only)");
                    return 0;
                }
                if (args[0] != "--run" || args.Length > 2) throw new ArgumentException("Unrecognized gateway mode.");
                int seconds = 120;
                if (args.Length == 2 && (!args[1].StartsWith("--seconds=", StringComparison.Ordinal) ||
                    !Int32.TryParse(args[1].Substring(10), out seconds) || seconds < 1 || seconds > 86400))
                    throw new ArgumentOutOfRangeException("seconds");
                RunGateway(seconds, null, Log);
                return 0;
#endif
            }
            catch (Exception ex) { Console.Error.WriteLine("ERROR " + ex); return 1; }
        }
    }
}
