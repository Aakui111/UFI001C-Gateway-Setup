using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32;
namespace UfiSetup {
    static class Package {
        internal static readonly string[] Names={"UfiGateway.exe","ndisapi.dll","ndisrd_lwf.inf","ndisrd.sys","ndisrd.cat","PrivateNet.ps1"};
        internal static byte[] Bytes(string name) {using(var s=typeof(Package).Assembly.GetManifestResourceStream("ufi."+name)){if(s==null) throw new IOException("Missing resource: "+name);using(var m=new MemoryStream()){s.CopyTo(m);return m.ToArray();}}}
        internal static string Hash(byte[] data){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(data)).Replace("-","").ToLowerInvariant();}
        internal static string FileHash(string path){using(var h=SHA256.Create())using(var f=File.OpenRead(path))return BitConverter.ToString(h.ComputeHash(f)).Replace("-","").ToLowerInvariant();}
        internal static Dictionary<string,string> Manifest(){var r=new Dictionary<string,string>(StringComparer.Ordinal);foreach(var line in Encoding.ASCII.GetString(Bytes("manifest")).Split(new[]{'\n'},StringSplitOptions.RemoveEmptyEntries)){var pair=line.TrimEnd('\r').Split(' ');Policy.Require(pair.Length==2 && Names.Contains(pair[1]) && System.Text.RegularExpressions.Regex.IsMatch(pair[0],"^[0-9a-f]{64}$"),"Invalid embedded manifest");r.Add(pair[1],pair[0]);}Policy.Require(r.Count==Names.Length,"Incomplete package");return r;}
        internal static void Verify(){var m=Manifest(); foreach(string n in Names)Policy.Require(Hash(Bytes(n))==m[n],"Invalid payload: "+n);}
    }
    static class Platform {
        internal static readonly string Sys=Environment.GetFolderPath(Environment.SpecialFolder.System), PS=Path.Combine(Sys,@"WindowsPowerShell\v1.0\powershell.exe");
        internal const string Service="UfiGatewaySvc", ServiceKey=@"SYSTEM\CurrentControlSet\Services\UfiGatewaySvc", EventKey=@"SYSTEM\CurrentControlSet\Services\EventLog\Application\UfiGatewaySvc", ArpKey=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Ufi001CStandaloneGateway", NetClass=@"SYSTEM\CurrentControlSet\Control\Class\{4D36E974-E325-11CE-BFC1-08002BE10318}";
        internal static RegistryKey Local {get{return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);}}
        internal static bool Key(string path){using(var lm=Local)using(var k=lm.OpenSubKey(path))return k!=null;}
        internal static object Value(string path,string key){using(var lm=Local)using(var k=lm.OpenSubKey(path))return k==null?null:k.GetValue(key,null,RegistryValueOptions.DoNotExpandEnvironmentNames);}
        internal static Card[] Cards(){var media=new Dictionary<Guid,int>();foreach(var n in NetworkInterface.GetAllNetworkInterfaces()){Guid id;if(Guid.TryParse(n.Id,out id))media[id]=(int)n.NetworkInterfaceType;}var cards=new List<Card>();using(var q=new ManagementObjectSearcher(@"root\cimv2","SELECT GUID, NetConnectionID, Name, PNPDeviceID FROM Win32_NetworkAdapter WHERE GUID IS NOT NULL"))using(var rows=q.Get()){foreach(ManagementBaseObject n in rows){using(n){Guid id;int m;if(!Guid.TryParse(Convert.ToString(n["GUID"]),out id)||!media.TryGetValue(id,out m))continue;cards.Add(new Card(id,Convert.ToString(n["NetConnectionID"]),Convert.ToString(n["Name"]),Convert.ToString(n["PNPDeviceID"]),m));}}}return cards.ToArray();}
        internal static string Quote(string s){var b=new StringBuilder("\"");int n=0;foreach(char c in s){if(c=='\\'){n++;continue;}if(c=='"'){b.Append('\\',n*2+1).Append(c);}else{b.Append('\\',n).Append(c);}n=0;}return b.Append('\\',n*2).Append('"').ToString();}
        internal static string Run(string file,string[] args,string input,params int[] ok){var info=new ProcessStartInfo(file,String.Join(" ",args.Select(Quote))){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Sys,RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=input!=null};info.EnvironmentVariables["PATH"]=Sys+";"+Environment.GetFolderPath(Environment.SpecialFolder.Windows)+";"+Path.GetDirectoryName(PS);info.EnvironmentVariables["PSModulePath"]=Path.Combine(Path.GetDirectoryName(PS),"Modules");using(var p=Process.Start(info)){var so=Task.Factory.StartNew(()=>p.StandardOutput.ReadToEnd());var se=Task.Factory.StartNew(()=>p.StandardError.ReadToEnd());if(input!=null){p.StandardInput.Write(input);p.StandardInput.Close();}p.WaitForExit();Task.WaitAll(so,se);if(!ok.Contains(p.ExitCode))throw new InvalidOperationException(Path.GetFileName(file)+" (0x"+p.ExitCode.ToString("X8")+"): "+(se.Result+" "+so.Result).Trim().SubstringSafe(750));return so.Result.Trim();}}
        static string SubstringSafe(this string s,int length){return s.Length<=length?s:s.Substring(0,length);}
        internal static string Encode(string text){return Convert.ToBase64String(Encoding.Unicode.GetBytes(text));}
        internal static string Net(string mode,Guid down,Guid up,string dhcp){Policy.Require(new[]{"Probe","Apply","Undo","Simulate"}.Contains(mode)&&new[]{"none","Enabled","Disabled"}.Contains(dhcp),"Invalid network operation");string cmd="$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=New-Object Text.UTF8Encoding($false); try { $s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())); & ([scriptblock]::Create($s)) -Mode "+mode+" -Private "+down.ToString("D")+" -Public "+up.ToString("D")+" -OriginalDhcp "+dhcp+"; exit 0 } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";return Run(PS,new[]{"-NoLogo","-NoProfile","-NonInteractive","-OutputFormat","Text","-EncodedCommand",Encode(cmd)},Convert.ToBase64String(Package.Bytes("PrivateNet.ps1")),0);}
        internal static void Sc(params string[] args){Run(Path.Combine(Sys,"sc.exe"),args,null,0);}
        // INetCfg has a language-independent S_FALSE for 'not installed'. netcfg -q may exit 0 for both cases.
        [ComImport,Guid("C0E8AE93-306E-11D1-AACF-00805FC1270E"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface INetCfg {
            [PreserveSig]int Initialize(IntPtr reserved);[PreserveSig]int Uninitialize();[PreserveSig]int Apply();[PreserveSig]int Cancel();
            [PreserveSig]int EnumComponents(ref Guid cls,out IntPtr items);[PreserveSig]int FindComponent([MarshalAs(UnmanagedType.LPWStr)]string id,out IntPtr result);
        }
        internal static bool Registered(){var t=Type.GetTypeFromCLSID(new Guid("5B035261-40F9-11D1-AAEC-00805FC1270E"),true);var cfg=(INetCfg)Activator.CreateInstance(t);bool initialized=false;try{int hr=cfg.Initialize(IntPtr.Zero);Marshal.ThrowExceptionForHR(hr);initialized=true;IntPtr component;hr=cfg.FindComponent("nt_ndisrd",out component);try{if(hr==1 && component==IntPtr.Zero)return false;Marshal.ThrowExceptionForHR(hr);Policy.Require(hr==0&&component!=IntPtr.Zero,"Windows 返回了不确定的驱动注册状态。");return true;}finally{if(component!=IntPtr.Zero)Marshal.Release(component);}}finally{if(initialized)cfg.Uninitialize();Marshal.FinalReleaseComObject(cfg);}}
        internal static string Driver(){string f=Path.Combine(Sys,@"drivers\ndisrd.sys"), k=@"SYSTEM\CurrentControlSet\Services\ndisrd";bool comp=Registered(),svc=Key(k),file=File.Exists(f);bool exact=false;if(comp&&svc&&file){string p=Convert.ToString(Value(k,"ImagePath")).Trim('"');if(p.StartsWith(@"\SystemRoot\",StringComparison.OrdinalIgnoreCase))p=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),p.Substring(12));else if(p.StartsWith(@"system32\",StringComparison.OrdinalIgnoreCase))p=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),p);p=Environment.ExpandEnvironmentVariables(p);exact=String.Equals(p,f,StringComparison.OrdinalIgnoreCase)&&Convert.ToInt32(Value(k,"Type"))==1&&Package.FileHash(f)==Package.Manifest()["ndisrd.sys"];}return Policy.Driver(comp,svc,file,exact);}
        internal static int InstallDriver(string inf){string file=Path.Combine(Sys,"netcfg.exe");var i=new ProcessStartInfo(file,String.Join(" ",new[]{"-l",inf,"-c","s","-i","nt_ndisrd"}.Select(Quote))){WorkingDirectory=Sys,UseShellExecute=false,CreateNoWindow=true};using(var p=Process.Start(i)){p.WaitForExit();return p.ExitCode;}}
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct WTFile{public uint size;[MarshalAs(UnmanagedType.LPWStr)]public string path;public IntPtr file,subject;}
        [StructLayout(LayoutKind.Sequential)] struct WTData{public uint size;public IntPtr policy,sip;public uint ui,rev,choice;public IntPtr item;public uint state;public IntPtr stateData,url;public uint flags,ctx;public IntPtr settings;}
        [DllImport("wintrust.dll",ExactSpelling=true)] static extern int WinVerifyTrust(IntPtr h,[In]ref Guid action,[In,Out]ref WTData data);
        internal static void Trust(string path){var info=new WTFile{size=(uint)Marshal.SizeOf(typeof(WTFile)),path=path};IntPtr p=Marshal.AllocHGlobal((int)info.size);Marshal.StructureToPtr(info,p,false);try{var d=new WTData{size=(uint)Marshal.SizeOf(typeof(WTData)),ui=2,choice=1,item=p,flags=0x1010};Guid g=new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");int e=WinVerifyTrust(new IntPtr(-1),ref g,ref d);Policy.Require(e==0,"离线签名验证失败 (0x"+e.ToString("X8")+")："+Path.GetFileName(path));}finally{Marshal.DestroyStructure(p,typeof(WTFile));Marshal.FreeHGlobal(p);}}
    }
}
