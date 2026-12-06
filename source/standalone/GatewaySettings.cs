#if UFI_STANDALONE
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.NetworkInformation;
using System.Text;

namespace UfiGateway
{
    internal enum StandaloneCommand { Help, Service, SelfTest, Reject }

    // Per acquisition, never in a static initializer: boot-time failures must be retryable.
    internal sealed class GatewaySettings
    {
        internal readonly Guid PrivateId, PublicId;
        internal string OwnerName { get { return @"Global\UfiGateway." + PrivateId.ToString("D").ToUpperInvariant(); } }

        private GatewaySettings(Guid priv, Guid pub) { PrivateId = priv; PublicId = pub; }

        internal static StandaloneCommand Command(string[] args)
        {
            if (args.Length == 0) return StandaloneCommand.Help;
            if (args.Length == 1 && args[0] == "--service") return StandaloneCommand.Service;
            if (args.Length == 1 && args[0] == "--selftest") return StandaloneCommand.SelfTest;
            return StandaloneCommand.Reject;
        }

        internal static GatewaySettings LoadFromInstall()
        {
            string directory = Path.GetDirectoryName(NdisRuntime.InstalledDllPath);
            using (FileStream input = new FileStream(Path.Combine(directory, "adapters.conf"), FileMode.Open, FileAccess.Read, FileShare.Read))
                return Read(input);
        }

        internal static GatewaySettings Read(Stream input)
        {
            // 87 ASCII bytes for the two records, plus at most two CRLFs. Read one extra to detect trailing data.
            const int max = 91;
            byte[] bytes = new byte[max + 1];
            int used = 0, got;
            while (used < bytes.Length && (got = input.Read(bytes, used, bytes.Length - used)) > 0) used += got;
            if (used > max) throw new InvalidDataException("adapters.conf exceeds its two-line limit.");
            string text;
            try { text = new UTF8Encoding(false, true).GetString(bytes, 0, used); }
            catch (DecoderFallbackException ex) { throw new InvalidDataException("adapters.conf is not valid UTF-8.", ex); }
            // Deliberately do not trim whitespace or a decoded BOM. Accept LF/CRLF, not lone CR.
            text = text.Replace("\r\n", "\n");
            if (text.EndsWith("\n", StringComparison.Ordinal)) text = text.Substring(0, text.Length - 1);
            string[] lines = text.Split('\n');
            if (lines.Length != 2) throw new InvalidDataException("adapters.conf requires exactly private then public.");
            Guid priv = ReadId(lines[0], "private="), pub = ReadId(lines[1], "public=");
            if (priv == pub) throw new InvalidDataException("The private and public GUIDs must differ.");
            return new GatewaySettings(priv, pub);
        }

        private static Guid ReadId(string line, string prefix)
        {
            Guid id;
            if (line.Length != prefix.Length + 36 || !line.StartsWith(prefix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(line.Substring(prefix.Length), "D", out id) || id == Guid.Empty ||
                !String.Equals(line.Substring(prefix.Length), id.ToString("D"), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Expected " + prefix + " followed by a nonzero D-format GUID.");
            return id;
        }

        private static bool HasWord(string text, string word)
        {
            if (String.IsNullOrEmpty(text)) return false;
            for (int start = 0; start < text.Length; )
            {
                int at = text.IndexOf(word, start, StringComparison.OrdinalIgnoreCase);
                if (at < 0) return false;
                int end = at + word.Length;
                if ((at == 0 || !Char.IsLetterOrDigit(text[at - 1])) &&
                    (end == text.Length || !Char.IsLetterOrDigit(text[end]))) return true;
                start = at + 1;
            }
            return false;
        }

        private static bool IsRndis(string description)
        {
            return HasWord(description, "RNDIS") || HasWord(description, "Remote NDIS") ||
                   HasWord(description, "\u8fdc\u7a0b NDIS") || HasWord(description, "\u9060\u7aef NDIS");
        }

        // Use exact OS interface GUIDs. Description is the adapter description, never a user-renamable alias.
        // Return the SAME selected objects whose types we checked; never rediscover a substitute by name/IP.
        internal void SelectAdapters<T>(IEnumerable<T> inventory, Func<T, string> idOf,
            Func<T, NetworkInterfaceType> typeOf, Func<T, string> descriptionOf, out T priv, out T pub) where T : class
        {
            priv = pub = null;
            foreach (T nic in inventory)
            {
                Guid id;
                if (!Guid.TryParse(idOf(nic), out id)) continue;
                if (id == PrivateId) { if (priv != null) throw new InvalidOperationException("Ambiguous private GUID."); priv = nic; }
                if (id == PublicId) { if (pub != null) throw new InvalidOperationException("Ambiguous public GUID."); pub = nic; }
            }
            if (priv == null || pub == null) throw new InvalidOperationException("Waiting for both configured interface GUIDs.");
            string inside = descriptionOf(priv), outside = descriptionOf(pub);
            if (typeOf(priv) != NetworkInterfaceType.Ethernet || !IsRndis(inside) || HasWord(inside, "AX101"))
                throw new InvalidOperationException("Configured private interface is not an identifiable Ethernet RNDIS adapter.");
            if (typeOf(pub) != NetworkInterfaceType.Wireless80211 || !HasWord(outside, "AX101") || IsRndis(outside))
                throw new InvalidOperationException("Configured public interface is not an identifiable wireless AX101 adapter.");
        }
    }
}
#endif
