"""Offline build; Windows x64 with .NET Framework 4.x and the four approved input files.
Run this with python -I -B; this script does not start services, modify Windows or use the network.
"""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent
BUILD = ROOT / 'build'
DIST = ROOT / 'dist'
PIN = {
    'ndisapi.dll': '392fee3c79ba251ed3e9fdd0a0b06bbd9421bf51f97e185a8854ee03714c05e2',
    'ndisrd.sys': '459a5aeb3f64ae9282704af25b5e7885bcf0e4d85eb5176da307abbdec5536fb',
    'ndisrd.cat': '73d4042290f13a6bc2f92e543c3a88fa9ce44860bfa4bee7c35f9127be54b97e',
    'ndisrd_lwf.inf': 'c118b3159b28b286dcbc97c31bd7ed96a8ea468f16e852f0c8b5fc1c0a366256',
}

def digest(buf): return hashlib.sha256(buf).hexdigest()

def run(argv):
    cp = subprocess.run(list(map(str, argv)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=50)
    out = cp.stdout.decode('utf-8', errors='replace') if not cp.returncode else cp.stdout.decode('mbcs', errors='replace')
    if out.strip(): print(out.strip(), flush=True)
    if cp.returncode: raise RuntimeError(f'{Path(argv[0]).name}: exit {cp.returncode}')
    return out

def machine(path):
    b=path.read_bytes(); assert b[:2]==b'MZ'; n=struct.unpack_from('<I',b,60)[0]; assert b[n:n+4]==b'PE\0\0'; return struct.unpack_from('<H',b,n+4)[0]

def assemble(dll, driver):
    BUILD.mkdir(exist_ok=True); DIST.mkdir(exist_ok=True)
    inputs={n: (dll if n=='ndisapi.dll' else driver/n) for n in PIN}
    for n,p in inputs.items():
        if digest(p.read_bytes())!=PIN[n]: raise RuntimeError('Different from approved 3.4.0.1 input: '+str(p))
    win=Path(os.environ['SystemRoot']); fx=win/'Microsoft.NET'; c32=fx/'Framework'/'v4.0.30319'/'csc.exe'; c64=fx/'Framework64'/'v4.0.30319'/'csc.exe'; common=['/nologo','/optimize+','/warn:4','/codepage:65001']; host=BUILD/'UfiGateway.exe'
    prep=win/'System32/WindowsPowerShell/v1.0/powershell.exe'; rx=str(ROOT).replace("'","''"); run([prep,'-NoProfile','-NonInteractive','-Command',"$ErrorActionPreference='Stop'; $r='"+rx+"'; & ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $r 'Test-PrivateTransaction.ps1')))) -Source (Join-Path $r 'PrivateNet.ps1')"])
    basic=[SOURCE/x for x in ['GatewayProgram.cs','GatewayCore.cs','GatewayRuntime.cs','GatewayWindowsService.cs','GatewayTests.cs']]; extra=sorted(ROOT.glob('Gateway*.cs'))
    if not extra: raise RuntimeError('Standalone runtime sources missing')
    run([c32,*common,'/platform:x86','/target:exe','/define:UFI_STANDALONE','/reference:System.ServiceProcess.dll','/reference:System.Management.dll','/out:'+str(host),*basic,*extra]); output=run([host,'--selftest']);
    if 'STANDALONE_SELFTEST_PASS assertions=' not in output or 'SELFTEST_PASS assertions=' not in output: raise RuntimeError('The production package must contain a tested standalone runtime, not the legacy build')
    # Do not publish identifiers accidentally retained from historical test fixtures. The deny-list is read from the legacy source, never shipped.
    import re
    legacy_mac=(SOURCE/'GatewayTests.cs').read_text(encoding='utf-8-sig'); prog=(SOURCE/'GatewayProgram.cs').read_text(encoding='utf-8-sig'); blob=host.read_bytes(); literals=[]
    for name in ('ClientMac','ServerMac'):
        rows=re.findall(r'byte\[\]\s+'+name+r'\s*=\s*\{([^}]+)\}',legacy_mac)
        if not rows:raise RuntimeError('Cannot identify historical fixture in the source: '+name)
        for raw in rows:
            vals=bytes(int(t,16) for t in re.findall(r'0x([0-9a-fA-F]{1,2})',raw));
            if len(vals)==6 and vals[:1]!=b'\x02': literals.append(vals)
    for guid in re.findall(r'const string (?:PrivateGuid|PublicGuid)\s*=\s*"\{([A-Fa-f0-9-]{36})\}"',prog):
        for v in (guid.upper(),guid.lower()):literals += [v.encode('ascii'),v.encode('utf-16le')]
    xids=re.findall(r'const uint PhoneXid\s*=\s*0x([0-9a-fA-F]{8})u?',legacy_mac)
    if len(xids)>1:
        for xid in xids[1:]: literals.extend([int(xid,16).to_bytes(4,'little'),int(xid,16).to_bytes(4,'big')])
    # The archived tests also contain old private uplink leases. These exact machine-specific literals must not ship.
    for ip in set(re.findall(r'\b10(?:\.[0-9]{1,3}){3}\b', legacy_mac)): literals.extend([ip.encode('ascii'),ip.encode('utf-16le')])
    if any(v in blob for v in literals):raise RuntimeError('Legacy device or session identity found in the distributable runtime')
    inputs.update({'UfiGateway.exe':host,'PrivateNet.ps1':ROOT/'PrivateNet.ps1'}); manifest=BUILD/'resources.sha256'; manifest.write_bytes((''.join(f'{digest(p.read_bytes())} {n}\n' for n,p in sorted(inputs.items()))).encode('ascii'))
    # Shared trusted directory/SCM helpers from the old source. No PowerShell install code or legacy MPW routine is compiled.
    existing=(SOURCE/'Manage-UfiGatewayService.ps1').read_text(encoding='utf-8-sig'); guard=existing.split("Add-Type -Language CSharp -TypeDefinition @'\n",1)[1].split("\n'@",1)[0]; guard=guard[:guard.index('    public static void MpwDelayed')]+'}\n}\n'; g=BUILD/'ExistingGuard.cs';g.write_bytes(guard.encode('utf-8'))
    protected="O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;LS)"; assert guard.count(protected)==1
    # Permit standard users to open the Apps-list uninstaller and request UAC, never to write files.
    g.write_bytes(guard.replace(protected,protected+'(A;OICI;0x1200a9;;;BU)').encode('utf-8'))
    refs=['System.ServiceProcess','System.Management','System.Windows.Forms','System.Drawing','System.Xml.Linq']; name='UFI001C-Gateway-Setup-x64.exe'; candidate=BUILD/name
    run([c64,*common,'/platform:x64','/target:winexe','/main:UfiSetup.Program','/win32manifest:'+str(ROOT/'setup.manifest'),'/out:'+str(candidate),*[f'/reference:{x}.dll' for x in refs],*[f'/resource:{p},ufi.{n}' for n,p in inputs.items()],f'/resource:{manifest},ufi.manifest',*sorted(ROOT.glob('Setup*.cs')),g]);
    assert machine(host)==0x14c and machine(candidate)==0x8664
    check=run([candidate,'--selftest']);
    if 'embedded file hashes: 6' not in check or 'Private network policy assertions:' not in check:raise RuntimeError('Incomplete final-package self-test')
    # Independent readback of every compiled resource, without executing setup or extracting to disk.
    ps=win/'System32/WindowsPowerShell/v1.0/powershell.exe'; script="""$ErrorActionPreference='Stop'; $a=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes('PATH')); $names=$a.GetManifestResourceNames(); foreach($n in $names){$s=$a.GetManifestResourceStream($n);$sha=[Security.Cryptography.SHA256]::Create();try{[Console]::WriteLine($n+' '+[BitConverter]::ToString($sha.ComputeHash($s)).Replace('-','').ToLowerInvariant())}finally{$sha.Dispose();$s.Dispose()}}""".replace('PATH',str(candidate).replace("'","''")); listed=run([ps,'-NoProfile','-NonInteractive','-EncodedCommand',base64.b64encode(script.encode('utf-16le')).decode('ascii')]); actual=dict(x.split(' ',1) for x in listed.splitlines() if x.startswith('ufi.')); expected={'ufi.'+n:digest(p.read_bytes()) for n,p in inputs.items()}; expected['ufi.manifest']=digest(manifest.read_bytes());
    if actual!=expected:raise RuntimeError('Independent resource readback mismatch')
    out=DIST/name; buf=candidate.read_bytes(); out.write_bytes(buf); assert digest(out.read_bytes())==digest(buf); print('OUTPUT',out, len(buf),'bytes','SHA256',digest(buf),flush=True)

if __name__=='__main__':
    args=argparse.ArgumentParser();args.add_argument('--dll',required=True,type=Path);args.add_argument('--driver',required=True,type=Path);opts=args.parse_args();assemble(opts.dll.resolve(strict=True),opts.driver.resolve(strict=True))
