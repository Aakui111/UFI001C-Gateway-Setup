using System;
using System.Linq;
namespace UfiSetup {
    static class PolicyTests {
        static int count;
        static void Check(bool x, string why) { if (!x) throw new Exception("FAILED: " + why); count++; }
        static void Reject(Action f, string why) { try { f(); } catch (InvalidOperationException) { count++; return; } throw new Exception("FAILED: " + why); }
        internal static int Run() {
            count=0;
            Guid a = new Guid("00000000-0000-4000-8000-000000000029"), b=Guid.NewGuid();
            var usb = new Card(a, "Ethernet 9", "Remote NDIS Compatible Device", "USB\\VID_0000&PID_0001", 6);
            var wifi = new Card(b, "Wi-Fi", "Intel(R) Wi-Fi 6 AX101", "PCI\\VEN_8086", 71);
            var fake = new Card(Guid.NewGuid(), "Wi-Fi AX101", "Remote NDIS Compatible Device", "ROOT\\VIRTUAL", 6);
            Check(usb.Private && !usb.Public && wifi.Public && !wifi.Private, "identify roles by device, not friendly name");
            Check(!fake.Private && !fake.Public,"virtual RNDIS rejected");
            Check(!new Card(b,"AX101","Intel AX1010","PCI\\VEN_8086",71).Public,"model must match");
            Check(!new Card(b,"Ethernet","Intel AX101","USB\\X",71).Public,"upstream must be PCI Intel Wi-Fi");
            var cards=new[]{usb,wifi,fake}; Policy.Pair(cards,a,b);
            Reject(delegate {Policy.Pair(cards,b,a);},"reversed roles"); Reject(delegate {Policy.Pair(cards,a,a);},"same adapter");
            Reject(delegate {Policy.Pair(cards,Guid.Empty,b);},"empty ID"); Reject(delegate {Policy.Pair(cards,Guid.NewGuid(),b);},"missing adapter");
            Reject(delegate {Policy.Pair(cards.Concat(new[]{usb}),a,b);},"ambiguous adapter");
            Check(Policy.Config(a,b)=="private="+a.ToString("D")+"\r\npublic="+b.ToString("D")+"\r\n","canonical config");
            Check(Policy.Driver(false,false,false,false)=="install","clean Windows has no preinstalled dependencies");
            Check(Policy.Driver(true,true,true,true)=="shared","reuse exact shared driver");
            Reject(delegate{Policy.Driver(true,false,true,true);},"half installed"); Reject(delegate{Policy.Driver(true,true,true,false);},"different shared driver");
            Reject(delegate{Policy.Driver(false,false,true,true);},"unclaimed same-name file");
            Reject(delegate{Policy.Driver(false,true,false,false);},"orphaned service");
            Check(Policy.ReleaseDriver("shared")=="retain" && Policy.ReleaseDriver("introduced")=="retain", "do not remove any unprovably exclusive NetService");
            Check(Policy.NeedsPrivateChange(false,false)==true && !Policy.NeedsPrivateChange(true,true),"only add missing persistent address");
            Reject(delegate{Policy.NeedsPrivateChange(true,false);},"active only address is not ours");
            Reject(delegate{Policy.NeedsPrivateChange(false,true);},"persistent only address is not ours");
            Check(Policy.Overlap("192.168.5.160",32) && Policy.Overlap("192.168.4.0",23) && !Policy.Overlap("192.168.6.0",24) && !Policy.Overlap("0.0.0.0",0),"detect private subnet conflicts");
            Check(!Policy.Overlap("10.0.0.1",8),"campus address is not hardcoded");
            return count;
        }
    }
#if POLICY_TEST
    class PolicyTestEntry { static int Main() { Console.WriteLine("Setup policy assertions: "+PolicyTests.Run()); return 0; } }
#endif
}
