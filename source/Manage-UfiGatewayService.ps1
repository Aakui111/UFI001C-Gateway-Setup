#requires -Version 5.1
<#
.SYNOPSIS
Manage only the local UfiGatewaySvc installation. Run from trusted Windows PowerShell 5.1.
.DESCRIPTION
Install copies verified inputs and registers an automatic service; it does NOT start it.
A fresh install requires -ExpectedHostSha256 from the reviewed x86 --service build.
The console-only build is not a service host. Never approve a hash just because it is in staging.
-UseLocalSystem is Install-only and requires -LocalSystemEvidence (a driver/enumeration access finding).
Account changes are deliberately not in-place: Stop, Uninstall, then Install with the chosen account.
No automatic elevation, account fallback, MPW stop/start, driver install or network configuration.
Status and an already installed lifecycle do not require staging payloads. Uninstall also resumes
an interrupted transaction if ownership is provable; ambiguity is reported, not repaired by force.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Install','Status','Start','Stop','Uninstall')][string]$Action,
    [Alias('HostSha256')][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedHostSha256,
    [switch]$UseLocalSystem,
    [ValidatePattern('^[\x20-\x7e]{1,300}$')][string]$LocalSystemEvidence
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitOperatingSystem) {
    throw 'Use Windows PowerShell 5.1 on the target x64 Windows installation.'
}
if ($Action -ne 'Install' -and ($PSBoundParameters.ContainsKey('UseLocalSystem') -or
    $PSBoundParameters.ContainsKey('LocalSystemEvidence') -or $PSBoundParameters.ContainsKey('ExpectedHostSha256'))) {
    throw 'Account selection, evidence and the staging hash are Install-only.'
}
if ($UseLocalSystem -and [string]::IsNullOrWhiteSpace($LocalSystemEvidence)) {
    throw 'LocalSystem requires explicit -UseLocalSystem and -LocalSystemEvidence describing confirmed access denial. Instability is not evidence.'
}
if (!$UseLocalSystem -and $PSBoundParameters.ContainsKey('LocalSystemEvidence')) { throw 'Evidence alone does not select LocalSystem.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use an already elevated administrator session. No self-elevation is performed.' }

$name = 'UfiGatewaySvc'
$mpw = 'MyPublicWiFiService'
$dllSource = [IO.Path]::Combine($PSScriptRoot, 'ndisapi.dll')
$dllHash = '392fee3c79ba251ed3e9fdd0a0b06bbd9421bf51f97e185a8854ee03714c05e2'
$consoleOnlyHash = '3c8dc9b225281b941be79c0d65b3a25365e2becbf2ce82131d87949fe3eb14a3'
$pf = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
if ($pf -ine 'C:\Program Files (x86)') { throw 'Unexpected system ProgramFilesX86. Refusing to substitute another install root.' }
$dir = [IO.Path]::Combine($pf, 'UfiGateway')
$exe = [IO.Path]::Combine($dir, 'UfiGateway.exe')
$dll = [IO.Path]::Combine($dir, 'ndisapi.dll')
$receipt = [IO.Path]::Combine($dir, 'install-record.json')
$image = '"' + $exe + '" --service'
$serviceKey = 'SYSTEM\CurrentControlSet\Services\'
$eventKey = $serviceKey + 'EventLog\Application\' + $name
$eventMarker = 'UfiGatewayInstallId'
$format = 'UfiGatewaySvc/installer-v1'
$wantedSid = if ($UseLocalSystem) { 'S-1-5-18' } else { 'S-1-5-19' }
$newSourceHere = $false

# PS5 has neither atomic create-new directory semantics nor a cmdlet for SCM failure actions.
# These small local APIs also avoid shell quoting, localized sc.exe output and empty arguments.
if (-not ('UfiGatewayDeploy.V1' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.ComponentModel;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
namespace UfiGatewayDeploy {
public static class V1 {
    static void WinError() { throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static bool Trusted(string sid) {
        return sid == "S-1-5-18" || sid == "S-1-5-32-544" ||
            sid == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller
    }
    static void Acl(string path, bool directory, bool leaf) {
        FileSystemSecurity sec = directory ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
        var sd = new RawSecurityDescriptor(sec.GetSecurityDescriptorBinaryForm(), 0);
        if (sd.Owner == null || !Trusted(sd.Owner.Value) || sd.DiscretionaryAcl == null)
            throw new IOException("Untrusted owner or null DACL: " + path);
        // Ancestors may permit creating unrelated siblings (common on C:\), but not deleting
        // children, changing attributes/security, or replacing the ancestor. Test PF itself as a leaf.
        uint mask = 0x500D0150u | (leaf ? 6u : 0u);
        foreach (GenericAce ace in sd.DiscretionaryAcl) {
            if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
            var q = ace as QualifiedAce;
            if (q == null) throw new IOException("Unrecognized DACL entry: " + path);
            if (q.AceQualifier == AceQualifier.AccessDenied) continue;
            if (q.AceQualifier != AceQualifier.AccessAllowed ||
                (!Trusted(q.SecurityIdentifier.Value) && (((uint)q.AccessMask & mask) != 0)))
                throw new IOException("Untrusted write/delete/control right: " + path);
        }
    }
    public static bool Exists(string p) {
        try { File.GetAttributes(p); return true; }
        catch (FileNotFoundException) { return false; } catch (DirectoryNotFoundException) { return false; }
    }
    public static void PathCheck(string p, bool directory, bool trusted) {
        string full = Path.GetFullPath(p), root = Path.GetPathRoot(full);
        if (!String.Equals(full, p, StringComparison.OrdinalIgnoreCase) || root.Length != 3 ||
            root[1] != ':' || full.IndexOf(':', 2) >= 0 || new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new IOException("Expected a canonical local fixed-disk path: " + p);
        var chain = new Stack<string>();
        for (string s = full; s != null; ) { chain.Push(s); var parent = Directory.GetParent(s); s = parent == null ? null : parent.FullName; }
        while (chain.Count != 0) {
            string s = chain.Pop(); bool leaf = chain.Count == 0, wantDir = !leaf || directory;
            var a = File.GetAttributes(s);
            if ((a & FileAttributes.ReparsePoint) != 0 || ((a & FileAttributes.Directory) != 0) != wantDir)
                throw new IOException("Reparse point or unexpected object type: " + s);
            if (trusted) Acl(s, wantDir, leaf);
        }
    }
    [StructLayout(LayoutKind.Sequential)] struct SA { public int length; public IntPtr sd; public int inherit; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateDirectoryW(string path, ref SA security);
    public static void CreateOwnedDirectory(string p) {
        var sd = new RawSecurityDescriptor("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;LS)");
        byte[] bytes = new byte[sd.BinaryLength]; sd.GetBinaryForm(bytes, 0); var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try { var sa = new SA { length = Marshal.SizeOf(typeof(SA)), sd = pin.AddrOfPinnedObject() };
            if (!CreateDirectoryW(p, ref sa)) WinError(); // ERROR_ALREADY_EXISTS is a conflict, never success.
        } finally { pin.Free(); }
    }
    [StructLayout(LayoutKind.Sequential)] struct FH {
        public uint attr, ct0, ct1, at0, at1, wt0, wt1, volume, size1, size0, links, id1, id0;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string p, uint access, uint share, IntPtr sa, uint open, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FH info);
    static string Stamp(SafeFileHandle h, bool dir) {
        FH i; if (!GetFileInformationByHandle(h, out i)) WinError();
        if ((i.attr & 1024) != 0 || ((i.attr & 16) != 0) != dir || (!dir && i.links != 1))
            throw new IOException("Unexpected type, reparse point or multiply linked managed file.");
        return String.Format("{0:X8}-{1:X8}{2:X8}-{3:X8}{4:X8}", i.volume, i.id1, i.id0, i.ct1, i.ct0);
    }
    public static string Id(string p, bool dir) {
        using (var h = CreateFileW(p, 128, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) WinError(); return Stamp(h, dir);
        }
    }
    static string Hash(Stream s) { s.Position=0; using (var sha = SHA256.Create()) { return BitConverter.ToString(sha.ComputeHash(s)).Replace("-", ""); } }
    static void MatchHash(Stream s, string expected) {
        if (!String.Equals(Hash(s), expected, StringComparison.OrdinalIgnoreCase)) throw new IOException("SHA256 mismatch."); s.Position=0;
    }
    public static FileStream Input(string p, string hash) {
        PathCheck(p, false, false); var s = File.Open(p, FileMode.Open, FileAccess.Read, FileShare.Read);
        try { MatchHash(s, hash); using (var r = new BinaryReader(s, Encoding.ASCII, true)) {
            if (r.ReadUInt16() != 0x5a4d) throw new IOException("Not an MZ image: " + p);
            s.Position=0x3c; int offset=r.ReadInt32(); if (offset < 64 || offset > s.Length-26) throw new IOException("Invalid PE header: " + p);
            s.Position=offset; if (r.ReadUInt32() != 0x4550 || r.ReadUInt16() != 0x14c) throw new IOException("Not an x86 PE: " + p);
            s.Position=offset+24; if (r.ReadUInt16() != 0x10b) throw new IOException("Not PE32: " + p);
        } s.Position=0; return s; } catch { s.Dispose(); throw; }
    }
    static FileStream NewOwnedFile(string p, bool payload) {
        // Set BA ownership at CREATE_NEW, independent of the administrator token's default owner.
        string acl="O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"+(payload?"(A;;0x1200a9;;;LS)":"");
        var sec=new FileSecurity(); sec.SetSecurityDescriptorSddlForm(acl);
        return new FileStream(p,FileMode.CreateNew,FileSystemRights.Read|FileSystemRights.Write,
            FileShare.None,65536,FileOptions.None,sec);
    }
    public static string CopyNew(FileStream src, string dst, string hash) {
        string id=null; bool created=false;
        try { using (var f = NewOwnedFile(dst,true)) {
            created=true; id=Stamp(f.SafeFileHandle,false); src.Position=0; src.CopyTo(f); f.Flush(true); MatchHash(f,hash);
        } return id; } catch { if (created && id != null && Id(dst,false)==id) File.Delete(dst); throw; }
    }
    public static void CheckFile(string p, string id, string hash) {
        PathCheck(p,false,true); using (var s=File.Open(p, FileMode.Open, FileAccess.Read, FileShare.Read)) {
            if (Stamp(s.SafeFileHandle,false)!=id) throw new IOException("Replaced managed file: " + p); MatchHash(s,hash);
        }
    }
    public static void Journal(string p, string text, bool first) {
        string tmp=p+".new"; bool ours=false;
        if (!first) { PathCheck(p,false,true); Id(p,false); }
        try { using (var f=NewOwnedFile(tmp,false)) {
            ours=true; byte[] b=new UTF8Encoding(false,true).GetBytes(text); f.Write(b,0,b.Length); f.Flush(true);
        } if (first) File.Move(tmp,p); else File.Replace(tmp,p,null); ours=false;
        } finally { if (ours) File.Delete(tmp); }
    }
    [StructLayout(LayoutKind.Sequential)] struct Act { public int type, delay; }
    [StructLayout(LayoutKind.Sequential)] struct Failure { public uint reset; public IntPtr reboot, command; public uint count; public IntPtr actions; }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenSCManagerW(string machine,string db,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenServiceW(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll", EntryPoint="ChangeServiceConfig2W", SetLastError=true)] static extern bool SetFailure(IntPtr s,uint level,ref Failure f);
    [DllImport("advapi32.dll", EntryPoint="ChangeServiceConfig2W", SetLastError=true)] static extern bool SetBool(IntPtr s,uint level,ref int value);
    static void WithService(string name, uint access, Action<IntPtr> op) {
        IntPtr scm=OpenSCManagerW(null,null,1); if (scm==IntPtr.Zero) WinError();
        try { IntPtr svc=OpenServiceW(scm,name,access); if (svc==IntPtr.Zero) WinError();
            try { op(svc); } finally { CloseServiceHandle(svc); }
        } finally { CloseServiceHandle(scm); }
    }
    public static void Recovery() {
        WithService("UfiGatewaySvc", 0x12, delegate(IntPtr svc) {
            // SCM repeats the last action: a terminal SC_ACTION_NONE is essential.
            var acts=new Act[] { new Act {type=1,delay=15000}, new Act {type=1,delay=60000}, new Act() };
            var pin=GCHandle.Alloc(acts,GCHandleType.Pinned);
            try { var f=new Failure {reset=86400,count=3,actions=pin.AddrOfPinnedObject()};
                if (!SetFailure(svc,2,ref f)) WinError(); int enable=1; if (!SetBool(svc,4,ref enable)) WinError();
            } finally { pin.Free(); }
        });
    }
    public static void MpwDelayed(bool enabled) {
        WithService("MyPublicWiFiService",2,delegate(IntPtr s) { int v=enabled?1:0; if (!SetBool(s,3,ref v)) WinError(); });
    }
}
}
'@
}

function Row([string]$serviceName) {
    Get-WmiObject -Namespace root\cimv2 -Class Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
}
function Wmi-OK($result, [string]$operation) {
    if ($null -eq $result -or $null -eq $result.ReturnValue) { throw "$operation did not return a WMI result." }
    if ($result.ReturnValue -ne 0) { throw ("{0}: Win32_Service return code {1}." -f $operation,$result.ReturnValue) }
}
function Save-Record($r, [bool]$first = $false) {
    [UfiGatewayDeploy.V1]::Journal($receipt, (ConvertTo-Json -InputObject $r -Depth 5 -Compress), $first)
}
function Mpw-Snapshot {
    $s = Row $mpw
    if ($null -eq $s) { return $null }
    $k = $lm.OpenSubKey($serviceKey + $mpw)
    if ($null -eq $k) { throw 'MPW SCM/registry disagree.' }
    try {
        $rawImage = $k.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($k.GetValueKind('Start') -ne 'DWord') { throw 'Unexpected MPW Start value type.' }
        $start = $k.GetValue('Start'); $delay = $k.GetValue('DelayedAutoStart')
        if ($start -notin 2,3,4 -or ($null -ne $delay -and ($k.GetValueKind('DelayedAutoStart') -ne 'DWord' -or $delay -notin 0,1))) {
            throw 'Unexpected MPW startup values. No change made to MPW.'
        }
        return [pscustomobject]@{ Image=[string]$rawImage; Account=[string]$s.StartName; Start=$start; Delayed=$delay;
            State=[string]$s.State; Running=($s.State -eq 'Running') }
    } finally { $k.Dispose() }
}
function Quiet-Mpw {
    $m = Mpw-Snapshot
    if ($null -eq $m -or $m.Image -notmatch '^(?:"D:\\MyPublicWiFi\\PublicWiFiService\.exe"|D:\\MyPublicWiFi\\PublicWiFiService\.exe)(?:[ \t].*)?$') {
        throw 'Missing or unexpected MyPublicWiFiService identity. Not taking ownership.'
    }
    if ($m.State -ne 'Stopped') { throw "MPW is $($m.State). Stop MPW normally first; nothing will stop it for you." }
    foreach ($n in 'MyPublicWiFi','PublicWiFiService','MyPublicWiFiService') {
        $ps = [Diagnostics.Process]::GetProcessesByName($n)
        try { if ($ps.Length) { throw "MPW process $n is active. Exit MPW normally first." } } finally { foreach ($p in $ps) { $p.Dispose() } }
    }
    return $m
}
function Same-Mpw($a,$b) {
    return ($null -ne $a -and $null -ne $b -and $a.Image -ceq $b.Image -and $a.Account -ieq $b.Account -and
        $a.Start -eq $b.Start -and [object]::Equals($a.Delayed,$b.Delayed))
}
function Account-Sid([string]$account) {
    switch -Regex ($account) {
        '^(?:NT AUTHORITY\\Local\s?Service|S-1-5-19)$' { return 'S-1-5-19' }
        '^(?:LocalSystem|NT AUTHORITY\\SYSTEM|S-1-5-18)$' { return 'S-1-5-18' }
        default { return 'unexpected' } # Never resolve arbitrary domain accounts.
    }
}
function Owned-Service($r) {
    $s = Row $name
    $k = $lm.OpenSubKey($serviceKey + $name)
    if ($null -eq $k) {
        if ($null -ne $s) { throw 'Gateway SCM/registry disagree.' }
        return $null
    }
    try {
        if ($null -eq $s) { throw 'Same-name SCM key exists without a live registration (possibly pending deletion). Wait or review.' }
        $raw = $k.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($raw -cne $image -or $s.PathName -cne $image -or $k.GetValue('Type') -ne 16 -or
            $s.DisplayName -cne ('UFI Gateway [' + $r.Id + ']') -or (Account-Sid $s.StartName) -ne $r.AccountSid) {
            throw 'Conflicting gateway service: image, arguments, type, account or installation owner changed. Refusing all control.'
        }
        return $s
    } finally { $k.Dispose() }
}
function Source-Log { return [Diagnostics.EventLog]::LogNameFromSourceName($name,'.') }
function Source-Marker {
    $k = $lm.OpenSubKey($eventKey); if ($null -eq $k) { return $null }
    try { return $k.GetValue($eventMarker) } finally { $k.Dispose() }
}
function Register-Source($r) {
    $log = Source-Log
    if ($r.EventSourcePreexisting) {
        if ($log -ine 'Application') { throw 'Pre-existing Application source changed.' }
        return
    }
    if ($log) { throw 'Event source appeared concurrently; not adopting it.' }
    [Diagnostics.EventLog]::CreateEventSource($name,'Application')
    $script:newSourceHere = $true; $r.EventSourceCreated = $true
    $k = $lm.OpenSubKey($eventKey,$true); if ($null -eq $k) { throw 'Created event source not found in Application.' }
    try { $k.SetValue($eventMarker,$r.Id,[Microsoft.Win32.RegistryValueKind]::String) } finally { $k.Dispose() }
    if ((Source-Marker) -cne $r.Id) { throw 'Event source ownership readback failed.' }
    Save-Record $r
}
function Release-Source($r) {
    if ($r.EventSourcePreexisting) { return }
    $log = Source-Log; if (!$log) { return }
    $marker = Source-Marker
    if ($log -ine 'Application' -or ($marker -cne $r.Id -and !($newSourceHere -and $null -eq $marker))) {
        Write-Warning 'Retaining unverified event source. No event log is cleared.'; return
    }
    $k = $lm.OpenSubKey($eventKey)
    try {
        if ($k.SubKeyCount -ne 0 -or @($k.GetValueNames() | Where-Object { $_ -notin $eventMarker,'EventMessageFile' }).Count) {
            Write-Warning 'Retaining changed event source with additional data.'; return
        }
    } finally { $k.Dispose() }
    [Diagnostics.EventLog]::DeleteEventSource($name) # Deregister source ONLY. Never delete or clear Application.
}
function Read-Record {
    [UfiGatewayDeploy.V1]::PathCheck($dir,$true,$true)
    if (![UfiGatewayDeploy.V1]::Exists($receipt)) { throw 'Unexpected existing UfiGateway directory without an installation record. Not adopting it.' }
    [UfiGatewayDeploy.V1]::PathCheck($receipt,$false,$true); $null = [UfiGatewayDeploy.V1]::Id($receipt,$false)
    if ([IO.FileInfo]::new($receipt).Length -gt 32768) { throw 'Invalid installation record length.' }
    $r = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($receipt,[Text.Encoding]::UTF8))
    if ($r.Format -cne $format -or $r.Id -cnotmatch '^[a-f0-9]{32}$' -or
        $r.DirId -cne [UfiGatewayDeploy.V1]::Id($dir,$true) -or $r.Phase -cnotin 'Installing','Installed','Removing' -or
        $r.HostHash -notmatch '^[a-f0-9]{64}$' -or $r.HostHash -eq $consoleOnlyHash -or $r.DllHash -ine $dllHash -or
        $r.AccountSid -notin 'S-1-5-18','S-1-5-19' -or $r.MpwChange -cnotin 'Untouched','Changing','Applied','Restoring' -or
        $r.EventSourceCreated -isnot [bool] -or $r.EventSourcePreexisting -isnot [bool] -or
        ($r.EventSourceCreated -and $r.EventSourcePreexisting) -or $r.MpwBefore.Start -notin 2,3,4 -or
        $r.MpwBefore.Running -ne $false -or $r.MpwBefore.State -ne 'Stopped' -or
        ($null -ne $r.MpwBefore.Delayed -and $r.MpwBefore.Delayed -notin 0,1) -or
        ($r.MpwChange -ne 'Untouched' -and $r.MpwBefore.Start -ne 2) -or
        ($r.MpwChange -in 'Applied','Restoring' -and ($null -eq $r.MpwAfter -or $r.MpwAfter.Start -ne 3 -or
            $r.MpwAfter.Image -cne $r.MpwBefore.Image -or $r.MpwAfter.Account -ine $r.MpwBefore.Account))) {
        throw 'Invalid, foreign or unsupported installation record. Nothing will be adopted.'
    }
    return $r
}
function Check-Layout($r) {
    [UfiGatewayDeploy.V1]::PathCheck($dir,$true,$true)
    if ($r.DirId -cne [UfiGatewayDeploy.V1]::Id($dir,$true)) { throw 'Installation directory was replaced.' }
    foreach ($f in [IO.Directory]::GetFileSystemEntries($dir)) {
        if ($f -ine $exe -and $f -ine $dll -and $f -ine $receipt) { throw "Unexpected directory entry; preserving everything: $f" }
    }
    foreach ($a in @(@($exe,$r.HostId,$r.HostHash),@($dll,$r.DllId,$dllHash))) {
        if ([UfiGatewayDeploy.V1]::Exists($a[0])) {
            if (!$a[1]) { throw "Unclaimed file; refusing to adopt or remove: $($a[0])" }
            [UfiGatewayDeploy.V1]::CheckFile($a[0],$a[1],$a[2])
        } elseif ($r.Phase -eq 'Installed') { throw "Committed payload missing: $($a[0])" }
    }
}
function Mpw-ToManual($r) {
    $now = Quiet-Mpw
    if (!(Same-Mpw $now $r.MpwBefore)) { throw 'MPW startup or identity changed during setup; not overwriting it.' }
    if ($now.Start -ne 2) { return }
    $r.MpwChange = 'Changing'; Save-Record $r
    $s = Row $mpw; if ($null -eq $s -or $s.State -ne 'Stopped') { throw 'MPW no longer stopped.' }
    Wmi-OK ($s.ChangeStartMode('Manual')) 'Set stopped automatic MPW to Manual'
    $after = Mpw-Snapshot
    if ($null -eq $after -or $after.Start -ne 3 -or $after.Image -cne $now.Image -or $after.Account -ine $now.Account) {
        throw 'Cannot prove post-change MPW configuration. Retain record for review.'
    }
    $r.MpwAfter = $after; $r.MpwChange = 'Applied'; Save-Record $r
}
function Restore-Mpw($r) {
    if ($r.MpwChange -eq 'Untouched') { return }
    $now = Mpw-Snapshot
    if (Same-Mpw $now $r.MpwBefore) { return }
    if ($r.MpwChange -eq 'Changing') { throw 'Interrupted MPW change without a confirmed after-image. Retaining record; review manually.' }
    if (!(Same-Mpw $now $r.MpwAfter)) {
        if ($r.MpwChange -eq 'Restoring') { throw 'Interrupted restore with an ambiguous MPW configuration. No overwrite.' }
        Write-Warning 'MPW was removed, replaced or reconfigured after installation. Keeping the later configuration.'; return
    }
    $r.MpwChange = 'Restoring'; Save-Record $r
    $s = Row $mpw; Wmi-OK ($s.ChangeStartMode('Automatic')) 'Restore original automatic MPW startup'
    $now = Mpw-Snapshot
    if ($null -eq $now -or $now.Start -ne 2 -or $now.Image -cne $r.MpwBefore.Image -or $now.Account -ine $r.MpwBefore.Account) { throw 'MPW identity/start changed during restore.' }
    $old = $r.MpwBefore.Delayed
    if ([bool]$now.Delayed -ne [bool]$old) { [UfiGatewayDeploy.V1]::MpwDelayed([bool]$old) }
    # SCM treats absent and zero as false. Also restore the original DWORD presence, without touching any ACL.
    $now = Mpw-Snapshot
    if ($now.Start -ne 2 -or $now.Image -cne $r.MpwBefore.Image -or $now.Account -ine $r.MpwBefore.Account -or [bool]$now.Delayed -ne [bool]$old) { throw 'MPW delayed setting did not converge.' }
    if (($null -eq $old) -ne ($null -eq $now.Delayed)) {
        $k = $lm.OpenSubKey($serviceKey + $mpw,$true)
        try {
            if ($k.GetValue('Start') -ne 2 -or ![object]::Equals($k.GetValue('DelayedAutoStart'),$now.Delayed)) { throw 'MPW was edited during delayed-value normalization.' }
            if ($null -eq $old) { $k.DeleteValue('DelayedAutoStart',$true) } else { $k.SetValue('DelayedAutoStart',[int]$old,[Microsoft.Win32.RegistryValueKind]::DWord) }
        } finally { $k.Dispose() }
    }
    if (!(Same-Mpw (Mpw-Snapshot) $r.MpwBefore)) { throw 'Exact MPW startup readback failed.' }
    # Never restart MPW; original Running was recorded, and active MPW is never acquired.
}
function Wait-Owned($r,[string]$target) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $s = Owned-Service $r
        if ($null -eq $s) { if ($target -eq 'Absent') { return }; throw 'Owned service disappeared.' }
        if ($s.State -eq $target) { return }
        if ($target -eq 'Running' -and $s.State -eq 'Stopped') { throw "Gateway stopped during startup (SCM exit $($s.ExitCode)). No account fallback." }
        Start-Sleep -Milliseconds 350
    } while ($timer.Elapsed.TotalSeconds -lt 40)
    throw "Timed out waiting for $target. No forced termination or escalation."
}
function Stop-Owned($r) {
    $s = Owned-Service $r; if ($null -eq $s -or $s.State -eq 'Stopped') { return }
    if ($s.State -eq 'Start Pending') { Wait-Owned $r 'Running'; $s = Owned-Service $r }
    if ($s.State -ne 'Stop Pending') { Wmi-OK ($s.StopService()) 'Stop only UfiGatewaySvc (no cascade)' }
    Wait-Owned $r 'Stopped'
}
function Remove-Install($r) {
    Check-Layout $r; $s = Owned-Service $r # Validate before the first mutation, including Stop/Delete.
    $r.Phase = 'Removing'; Save-Record $r
    if ($null -ne $s) {
        Stop-Owned $r; $s = Owned-Service $r
        if ($null -ne $s) { Wmi-OK ($s.Delete()) 'Delete owned SCM entry' }
        # WMI may disappear before the SCM registry key does. Never remove that key ourselves.
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $q = Row $name; $k = $lm.OpenSubKey($serviceKey + $name)
            $gone = ($null -eq $q -and $null -eq $k); if ($null -ne $k) { $k.Dispose() }
            if ($gone) { break }; Start-Sleep -Milliseconds 350
        } while ($timer.Elapsed.TotalSeconds -lt 40)
        if (!$gone) { throw 'SCM deletion pending. Close service viewers, then retry Uninstall. Files retained.' }
    }
    Restore-Mpw $r; Release-Source $r
    Check-Layout $r
    foreach ($a in @(@($exe,$r.HostId,$r.HostHash),@($dll,$r.DllId,$dllHash))) {
        if ([UfiGatewayDeploy.V1]::Exists($a[0])) {
            [UfiGatewayDeploy.V1]::CheckFile($a[0],$a[1],$a[2]); [IO.File]::Delete($a[0])
        }
    }
    if (@([IO.Directory]::GetFileSystemEntries($dir)).Count -ne 1) { throw 'Unexpected remaining files. Preserving directory and record.' }
    $onDisk = Read-Record; if ($onDisk.Id -cne $r.Id) { throw 'Installation record changed.' }
    [IO.File]::Delete($receipt)
    [IO.Directory]::Delete($dir,$false) # Never recursive.
}
function Create-Gateway($r) {
    $cls = [wmiclass]'\\.\root\cimv2:Win32_Service'
    $arg = $cls.GetMethodParameters('Create') # Named WMI fields, not fragile positional overloads or shell argv.
    $arg.Name = $name; $arg.DisplayName = 'UFI Gateway [' + $r.Id + ']'; $arg.PathName = $image
    $arg.ServiceType = [byte]16; $arg.ErrorControl = [byte]1; $arg.StartMode = 'Manual'; $arg.DesktopInteract = $false
    $arg.StartName = if ($r.AccountSid -eq 'S-1-5-19') { 'NT AUTHORITY\LocalService' } else { 'LocalSystem' }
    # StartPassword is WMI NULL, not an empty argv token. Never retry with an omitted StartName.
    Wmi-OK ($cls.InvokeMethod('Create',$arg,$null)) 'Create gateway service using explicit account'
    $s = Owned-Service $r; if ($null -eq $s) { throw 'SCM registration readback failed.' }
    [UfiGatewayDeploy.V1]::Recovery()
}
function Fresh-Install {
    $before = Quiet-Mpw
    if (!$ExpectedHostSha256 -or $ExpectedHostSha256 -eq $consoleOnlyHash) { throw 'Supply -ExpectedHostSha256 for the independently reviewed service build, not the known console-only build.' }
    $log = Source-Log
    if ($log -and $log -ine 'Application') { throw 'UfiGatewaySvc event source is already registered in a different log.' }
    $hostStream = [UfiGatewayDeploy.V1]::Input([IO.Path]::Combine($PSScriptRoot,'UfiGateway.exe'),$ExpectedHostSha256)
    $dllStream = $null; $made = $false; $journaled = $false; $r = $null; $folderId = $null
    try {
        $dllStream = [UfiGatewayDeploy.V1]::Input($dllSource,$dllHash)
        [UfiGatewayDeploy.V1]::CreateOwnedDirectory($dir); $made = $true
        $folderId = [UfiGatewayDeploy.V1]::Id($dir,$true); [UfiGatewayDeploy.V1]::PathCheck($dir,$true,$true)
        $r = [pscustomobject][ordered]@{ Format=$format; Id=[guid]::NewGuid().ToString('N'); DirId=$folderId; Phase='Installing';
            CreatedUtc=[datetime]::UtcNow.ToString('o'); AccountSid=$wantedSid; LocalSystemEvidence=$LocalSystemEvidence;
            HostHash=$ExpectedHostSha256.ToLowerInvariant(); DllHash=$dllHash; HostId=$null; DllId=$null;
            MpwBefore=$before; MpwChange='Untouched'; MpwAfter=$null; EventSourcePreexisting=[bool]$log; EventSourceCreated=$false }
        Save-Record $r $true; $journaled = $true
        $r.HostId = [UfiGatewayDeploy.V1]::CopyNew($hostStream,$exe,$r.HostHash); Save-Record $r
        $r.DllId = [UfiGatewayDeploy.V1]::CopyNew($dllStream,$dll,$dllHash); Save-Record $r
        Check-Layout $r; Register-Source $r; Create-Gateway $r
        Mpw-ToManual $r; $null = Quiet-Mpw
        $s = Owned-Service $r; Wmi-OK ($s.ChangeStartMode('Automatic')) 'Set gateway automatic'
        $s = Owned-Service $r
        if ($s.StartMode -ne 'Auto' -or $s.State -ne 'Stopped') { throw 'Automatic/stopped SCM readback failed.' }
        $r.Phase = 'Installed'; Save-Record $r
    } catch {
        $cause = $_.Exception.Message
        try {
            if ($journaled) { Remove-Install $r }
            elseif ($made -and $folderId -and [UfiGatewayDeploy.V1]::Id($dir,$true) -ceq $folderId) { [IO.Directory]::Delete($dir,$false) }
        } catch { throw "Install failed: $cause Rollback incomplete: $($_.Exception.Message) Preserve evidence; do not force removal." }
        throw "Install failed: $cause No deployment left by this transaction, except explicitly retained conflicts."
    } finally { $hostStream.Dispose(); if ($null -ne $dllStream) { $dllStream.Dispose() } }
    Write-Output "Installed but NOT started. Account SID $wantedSid. Record: $receipt"
}

$lm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
$mutex = [Threading.Mutex]::new($false,'Global\UfiGatewaySvc-Manage-v1'); $held = $false
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'Another gateway management operation is in progress.' }
    [UfiGatewayDeploy.V1]::PathCheck($pf,$true,$true)
    if (![UfiGatewayDeploy.V1]::Exists($dir)) {
        $s = Row $name; $k = $lm.OpenSubKey($serviceKey + $name)
        try { if ($null -ne $s -or $null -ne $k) { throw 'Conflicting same-name service/key without our installation directory. Not adopting or controlling it.' } }
        finally { if ($null -ne $k) { $k.Dispose() } }
        if ($Action -eq 'Install') { Fresh-Install }
        elseif ($Action -eq 'Start') { throw 'Gateway is not installed.' }
        else { Write-Output 'UfiGatewaySvc: absent. No change.' }
        return
    }
    $r = Read-Record; Check-Layout $r; $s = Owned-Service $r
    if ($Action -eq 'Status') {
        $state = if ($null -eq $s) { 'Absent' } else { $s.State }
        $mode = if ($null -eq $s) { $null } else { $s.StartMode }
        [pscustomobject]@{ Name=$name; Phase=$r.Phase; ServiceState=$state; StartMode=$mode; OwnerId=$r.Id;
            AccountSid=$r.AccountSid; ImagePath=$image; HostSHA256=$r.HostHash; DllSHA256=$r.DllHash;
            EventSourceLog=(Source-Log); EventSourceCreated=$r.EventSourceCreated; MpwChange=$r.MpwChange;
            MpwBefore=$r.MpwBefore; MpwAfter=$r.MpwAfter; Record=$receipt }
        return
    }
    if ($Action -eq 'Uninstall') { Remove-Install $r; Write-Output 'Owned gateway installation removed.'; return }
    if ($r.Phase -ne 'Installed' -or $null -eq $s) { throw 'Incomplete installation or missing SCM entry. Inspect Status and use Uninstall before a fresh Install.' }
    switch ($Action) {
        'Install' {
            $null = Quiet-Mpw
            if ($wantedSid -ne $r.AccountSid) { throw 'Account change refused in place. Stop, Uninstall, then explicitly Install with the intended account/evidence.' }
            if ($ExpectedHostSha256 -and $r.HostHash -ine $ExpectedHostSha256) { throw 'Different host hash requested. No upgrade or replacement in place.' }
            if ($s.StartMode -ne 'Auto' -or (Source-Log) -ine 'Application' -or ($r.EventSourceCreated -and (Source-Marker) -cne $r.Id)) { throw 'Installed configuration drifted. Not silently repairing it.' }
            Write-Output ("Already installed; no changes. Account SID {0}; state {1}." -f $r.AccountSid,$s.State)
        }
        'Start' {
            $null = Quiet-Mpw
            if ((Source-Log) -ine 'Application' -or ($r.EventSourceCreated -and (Source-Marker) -cne $r.Id)) { throw 'Event source drifted. Not starting.' }
            if ($s.State -eq 'Running') { Write-Output 'Already running.'; return }
            if ($s.State -eq 'Stop Pending') { Wait-Owned $r 'Stopped' }
            $s = Owned-Service $r
            if ($s.State -eq 'Stopped') { $null = Quiet-Mpw; Wmi-OK ($s.StartService()) 'Start gateway' }
            elseif ($s.State -ne 'Start Pending') { throw "Cannot start gateway from $($s.State)." }
            Wait-Owned $r 'Running'; Write-Output 'SCM reports Running. This is not a gateway health test.'
        }
        'Stop' { Stop-Owned $r; Write-Output 'Gateway stopped. MPW was not started.' }
    }
} finally { if ($held) { $mutex.ReleaseMutex() }; $mutex.Dispose(); $lm.Dispose() }
