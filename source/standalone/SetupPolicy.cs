using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
namespace UfiSetup {
    sealed class Card {
        internal readonly Guid Id; internal readonly string Name, Description, Pnp; internal readonly int Media;
        internal Card(Guid id,string name,string desc,string pnp,int media) { Id=id; Name=name??""; Description=desc??""; Pnp=pnp??""; Media=media; }
        internal bool Private { get {return Id!=Guid.Empty && Media==6 && Pnp.StartsWith("USB\\",StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(Description,@"remote\s*ndis|\brndis\b|远程\s*ndis",RegexOptions.IgnoreCase); } }
        internal bool Public { get {return Id!=Guid.Empty && Media==71 && Pnp.StartsWith(@"PCI\VEN_8086",StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(Description,@"\bAX101\b",RegexOptions.IgnoreCase); } }
        public override string ToString() { return Name+"  —  "+Description; }
    }
    static class Policy {
        internal static void Require(bool ok,string message) { if (!ok) throw new InvalidOperationException(message); }
        internal static void Pair(IEnumerable<Card> all,Guid down,Guid up) {
            var a=all.Where(x=>x.Id==down).ToArray(); var b=all.Where(x=>x.Id==up).ToArray();
            Require(down!=Guid.Empty && up!=Guid.Empty && down!=up && a.Length==1 && b.Length==1 && a[0].Private && b[0].Public,"网卡缺失、角色不符或身份不唯一；没有接管网卡。");
        }
        internal static string Config(Guid a,Guid b) { return "private="+a.ToString("D")+"\r\npublic="+b.ToString("D")+"\r\n"; }
        internal static string Driver(bool component,bool service,bool file,bool hashOK) {
            if (!component && !service && !file) return "install";
            Require(component && service && file && hashOK,"已有驱动不完整或版本不同。不会替换。 "); return "shared";
        }
        internal static string ReleaseDriver(string state) { Require(state=="shared"||state=="introduced"||state=="pending"||state=="none","驱动记录无效。"); return "retain"; }
        internal static bool NeedsPrivateChange(bool active,bool persistent) { Require(active==persistent,"下游地址的活动配置和持久配置不一致，不接管。"); return !active; }
        internal static bool Overlap(string address,int prefix) {
            if(prefix==0) return false; var b=IPAddress.Parse(address).GetAddressBytes(); Require(b.Length==4 && prefix>0 && prefix<=32,"IPv4 前缀无效。");
            uint ip=((uint)b[0]<<24)|((uint)b[1]<<16)|((uint)b[2]<<8)|b[3], mask=0xffffffffu<<(32-Math.Min(prefix,24)); return (ip&mask)==(0xc0a80500u&mask);
        }
    }
}
