#if UFI_STANDALONE
using System;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Text;

namespace UfiGateway
{
    internal static class GatewaySettingsTests
    {
        private const string P = "00000000-0000-4000-8000-000000000001";
        private const string U = "00000000-0000-4000-8000-000000000002";
        private const string Other = "00000000-0000-4000-8000-000000000003";
        private const string Zero = "00000000-0000-0000-0000-000000000000";
        private const string Ethernet = "Remote NDIS Compatible Device";
        private const string Wireless = "Intel(R) Wi-Fi 6 AX101";
        private const string Left = "private=" + P;
        private const string Right = "public=" + U;

        private sealed class Nic
        {
            internal readonly string Id, Description;
            internal readonly NetworkInterfaceType Kind;
            internal Nic(string id, NetworkInterfaceType kind, string description) { Id = id; Kind = kind; Description = description; }
        }

        // No files, drivers, registry, real NICs or sockets. Exercise incremental reads too.
        private sealed class ShortReads : MemoryStream
        {
            internal ShortReads(byte[] bytes) : base(bytes, false) { }
            public override int Read(byte[] buffer, int offset, int count) { return base.Read(buffer, offset, Math.Min(3, count)); }
        }
        private static GatewaySettings Parse(byte[] bytes)
        {
            using (Stream input = new ShortReads(bytes)) return GatewaySettings.Read(input);
        }
        private static GatewaySettings Parse(string text) { return Parse(Encoding.UTF8.GetBytes(text)); }
        private static bool Bad(byte[] bytes)
        {
            try { Parse(bytes); return false; } catch (InvalidDataException) { return true; }
        }
        private static bool Allotted(GatewaySettings s, params Nic[] nics)
        {
            Nic priv, pub;
            try { s.SelectAdapters(nics, n => n.Id, n => n.Kind, n => n.Description, out priv, out pub); }
            catch (InvalidOperationException) { return false; }
            return priv != null && pub != null && new Guid(priv.Id) == s.PrivateId && new Guid(pub.Id) == s.PublicId;
        }

        internal static void Run(Action<bool, string> check)
        {
            string record = Left + "\n" + Right;
            GatewaySettings s = Parse(record);
            foreach (string separator in new string[] { "\n", "\r\n" })
            foreach (string end in new string[] { "", "\n", "\r\n" })
            {
                GatewaySettings got = Parse("private=" + P.ToUpperInvariant() + separator + Right + end);
                check(got.PrivateId == new Guid(P) && got.PublicId == new Guid(U), "exact two-line UTF-8, optional final newline and canonical GUIDs");
            }
            check(s.OwnerName == @"Global\UfiGateway.00000000-0000-4000-8000-000000000004", "legacy mutex format on a synthetic private card");
            check(Parse("private=" + Other + "\n" + Right).OwnerName != s.OwnerName, "another downstream has a different mutex");
            check(Parse(Left + "\npublic=" + Other).OwnerName == s.OwnerName, "changing the uplink cannot evade private ownership");
            string[] invalid = { "", Left, Right + "\n" + Left, Left + "\n" + Left, Left + "\n", "private=\n" + Right,
                record + "\n\n", record + "\r", Left + "\r" + Right, record + "\n#extra", "PRIVATE=" + P + "\n" + Right,
                " " + record, Left + " \n" + Right, record + " ", "\ufeff" + record, Left + "\npublic={" + U + "}",
                "private=" + P.Replace("-", "") + "\n" + Right, Left + "\npublic=" + U.Substring(0, 35) + "z",
                Left + "\npublic=" + P.ToUpperInvariant(), "private=" + Zero + "\n" + Right, Left + "\npublic=" + Zero,
                record + "\0", new string('x', 500) };
            for (int i = 0; i < invalid.Length; i++) check(Bad(Encoding.UTF8.GetBytes(invalid[i])), "reject malformed config #" + i);
            check(Bad(Encoding.Unicode.GetBytes(record)), "no UTF-16 or BOM auto-detection");
            byte[] bytes = Encoding.UTF8.GetBytes(record); bytes[9] = 0xff;
            check(Bad(bytes), "reject invalid UTF-8 bytes");

            NetworkInterfaceType eth = NetworkInterfaceType.Ethernet, wifi = NetworkInterfaceType.Wireless80211;
            Nic down = new Nic("{" + P.ToUpperInvariant() + "}", eth, Ethernet), up = new Nic(U, wifi, Wireless);
            check(!Allotted(s), "empty inventory at boot waits instead of guessing");
            check(!Allotted(s, down), "upstream missing");
            check(!Allotted(s, up, new Nic(Other, eth, Ethernet)), "unknown private GUID: no discovery fallback");
            check(Allotted(s, new Nic("not-a-guid", eth, null), up, down), "same settings succeed when both actual GUIDs appear later");
            check(Allotted(s, up, new Nic(P, eth, "USB Ethernet/RNDIS Gadget")), "positive RNDIS identity without relying on an interface alias");
            check(Allotted(s, up, new Nic(P, eth, "\u8fdc\u7a0b NDIS \u517c\u5bb9\u8bbe\u5907")), "localized Remote NDIS is recognized");
            check(!Allotted(s, down, down, up) && !Allotted(s, down, up, up), "duplicate selected GUIDs are ambiguous");
            check(!Allotted(Parse("private=" + U + "\npublic=" + P), down, up), "swapped RNDIS and AX101 never pass preflight");
            check(!Allotted(s, new Nic(P, wifi, Ethernet), up), "a wireless interface cannot be downstream, even with an RNDIS description");
            check(!Allotted(s, new Nic(P, eth, "AX101 / RNDIS"), up), "an AX101 identity cannot be downstream, even with Ethernet type");
            check(!Allotted(s, new Nic(P, eth, "Generic USB Ethernet"), up), "Ethernet or USB alone does not prove RNDIS");
            check(!Allotted(s, new Nic(P, eth, null), up), "unknown downstream identity fails closed");
            check(!Allotted(s, down, new Nic(U, eth, Wireless)), "upstream must actually report Wireless80211");
            check(!Allotted(s, down, new Nic(U, wifi, "Intel Wi-Fi AX1010")), "another Wi-Fi model is not AX101");
            check(!Allotted(s, down, new Nic(U, wifi, "RNDIS / AX101")), "contradictory upstream identity fails closed");
            check(!Allotted(s, down, new Nic(U, wifi, null)), "unknown upstream identity fails closed");

            check(GatewaySettings.Command(new string[0]) == StandaloneCommand.Help, "no arguments is help only");
            check(GatewaySettings.Command(new string[] { "--selftest" }) == StandaloneCommand.SelfTest, "selftest dispatches without any installed inputs");
            check(GatewaySettings.Command(new string[] { "--service" }) == StandaloneCommand.Service, "SCM service argument stays exact");
            check(GatewaySettings.Command(new string[] { "--run" }) == StandaloneCommand.Reject &&
                  GatewaySettings.Command(new string[] { "--run", "--seconds=120" }) == StandaloneCommand.Reject, "no timed diagnostic dispatch");
            check(GatewaySettings.Command(new string[] { "--service", "extra" }) == StandaloneCommand.Reject, "no service argument overrides");
            // Inspect only this already-loaded assembly. Never probe either DLL or its directory.
            foreach (Type type in new Type[] { typeof(Program), typeof(NdisRuntime) })
            {
                foreach (FieldInfo field in type.GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
                {
                    if (!field.IsLiteral || field.FieldType != typeof(string)) continue;
                    string value = (string)field.GetRawConstantValue();
                    check(!(value.Length > 2 && value[1] == ':' && value.EndsWith(@"\ndisapi.dll", StringComparison.OrdinalIgnoreCase)),
                        "standalone must not contain a fixed source DLL path: " + type.Name + "." + field.Name);
                }
            }
        }
    }
}
#endif
