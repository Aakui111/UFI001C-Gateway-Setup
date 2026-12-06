[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Probe','Apply','Undo','Simulate')][string]$Mode,
      [Parameter(Mandatory=$true)][guid]$Private, [Parameter(Mandatory=$true)][guid]$Public,
      [ValidateSet('none','Enabled','Disabled')][string]$OriginalDhcp='none')
Set-StrictMode -Version 3
$ErrorActionPreference='Stop'
function Need($test,[string]$why) { if(!$test){throw $why} }
function Decide($active,$persist,$dhcp,$addresses,$conflict) {
    Need (!$conflict) 'Private subnet overlaps another interface or route: refusing to change it.'
    Need ($dhcp -in 'Enabled','Disabled') 'Unknown downstream DHCP mode.'
    Need (($active.Count -eq $persist.Count) -and $active.Count -le 1) 'Active/Persistent address differs.'
    foreach($x in (@($active)+@($persist))) { Need ($x.PrefixLength -eq 24 -and $x.PrefixOrigin -eq 'Manual' -and !$x.SkipAsSource) 'Existing address has different properties.' }
    if($active.Count){return 'existing'}
    foreach($x in $addresses){ Need ($x.IPAddress -like '169.254.*' -or $dhcp -eq 'Disabled') 'Will not disable a live DHCP configuration.' }
    return $dhcp
}
function Overlaps([string]$prefix) {
    $q=$prefix.Split('/'); $n=[int]$q[1]; if($n -eq 0){return $false}; $b=([ipaddress]::Parse($q[0])).GetAddressBytes(); $t=([ipaddress]'192.168.5.0').GetAddressBytes()
    for($i=0;$i -lt [math]::Min(24,$n);$i++){ $mask=128 -shr ($i%8); if(($b[[int][math]::Floor($i/8)] -band $mask) -ne ($t[[int][math]::Floor($i/8)] -band $mask)){return $false} }; return $true
}
if($Mode -eq 'Simulate') {
    $n=0; $z=@(); $target=@([pscustomobject]@{PrefixLength=24;PrefixOrigin='Manual';SkipAsSource=$false});
    Need ((Decide $z $z 'Enabled' $z $false) -eq 'Enabled') 'fresh';$n++
    Need ((Decide $target $target 'Disabled' $target $false) -eq 'existing') 'existing';$n++
    foreach($case in 0..3){$refused=$false;try{switch($case){0{Decide $z $target 'Disabled' $z $false};1{Decide $z $z 'Enabled' @([pscustomobject]@{IPAddress='10.1.1.8'}) $false};2{Decide $z $z 'Disabled' $z $true};3{Decide $z $z 'unknown' $z $false}}}catch{$refused=$true}; Need $refused "missing rejection $case";$n++}
    Need ((Overlaps '192.168.4.0/23') -and (Overlaps '192.168.5.1/32') -and !(Overlaps '192.168.6.0/24') -and !(Overlaps '0.0.0.0/0')) 'route overlap'; $n++; Write-Output "Private network policy assertions: $n";return
}
Need ($Private -ne [guid]::Empty -and $Public -ne [guid]::Empty -and $Private -ne $Public) 'Distinct GUIDs required.'
# Load system modules from known paths; never resolve a user-profile module as administrator.
foreach($m in 'CimCmdlets','NetTCPIP') {Import-Module (Join-Path $PSHOME "Modules\$m\$m.psd1") -ErrorAction Stop}
function Resolve-Card([guid]$id,[bool]$down){
    $r=@(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter ("GUID='{0}'" -f $id.ToString('B'))); Need ($r.Count -eq 1) 'Required interface unavailable.';$c=$r[0]
    if($down){Need ($c.PNPDeviceID -like 'USB\*' -and $c.Name -match 'Remote\s*NDIS|\bRNDIS\b|远程\s*NDIS') 'Not the selected USB RNDIS interface.'}
    else{Need ($c.PNPDeviceID -like 'PCI\VEN_8086*' -and $c.Name -match '\bAX101\b') 'Not the selected Intel AX101.'}
    return [int]$c.InterfaceIndex
}
function Read-PolicyRows([scriptblock]$query) {
    try { & $query } catch {
        # The NetTCPIP CDXML provider reports zero rows on a clean store as a specific not-found error.
        # Access denied, provider errors and other faults must never be mistaken for a clean store.
        if($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*'){throw}
    }
}
function State([int]$ix){
    $a=@(Read-PolicyRows {Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore} | Where-Object InterfaceIndex -eq $ix)
    $p=@(Read-PolicyRows {Get-NetIPAddress -AddressFamily IPv4 -PolicyStore PersistentStore} | Where-Object InterfaceIndex -eq $ix)
    $int=@(Get-NetIPInterface -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object InterfaceIndex -eq $ix); $saved=@(Read-PolicyRows {Get-NetIPInterface -AddressFamily IPv4 -PolicyStore PersistentStore} | Where-Object InterfaceIndex -eq $ix)
    Need ($int.Count -eq 1 -and $saved.Count -le 1) 'Ambiguous IPv4 interface.'
    # Windows 10 commonly leaves the PersistentStore CIM Dhcp field null. Read the actual persisted DWORD by the confirmed GUID, never write the registry.
    $live=[string]$int[0].Dhcp; $persisted=if($saved.Count){[string]$saved[0].Dhcp}else{''}
    if(!$persisted){$key='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$Private.ToString('B');$reg=Get-ItemProperty -LiteralPath $key -Name EnableDHCP -ErrorAction Stop;Need ($reg.EnableDHCP -in 0,1) 'Unknown persisted DHCP flag.';$persisted=if($reg.EnableDHCP -eq 1){'Enabled'}else{'Disabled'}}
    Need ($live -eq $persisted) 'Active and saved DHCP really disagree; refusing to change them.'
    return [pscustomobject]@{A=@($a|Where-Object IPAddress -eq '192.168.5.1');P=@($p|Where-Object IPAddress -eq '192.168.5.1');All=$a;AllSaved=$p;D=[string]$int[0].Dhcp}
}
function Check-Route([int]$ix) {
    foreach($store in 'ActiveStore','PersistentStore') {foreach($r in @(Read-PolicyRows {Get-NetRoute -AddressFamily IPv4 -PolicyStore $store})){
        if($r.InterfaceIndex -eq $ix){Need ($r.DestinationPrefix -ne '0.0.0.0/0') 'RNDIS has a default route: refusing.'}elseif(Overlaps $r.DestinationPrefix){throw '192.168.5.0/24 overlaps another interface route.'}
    }};return $false
}
$ix=Resolve-Card $Private $true
if($Mode -ne 'Undo'){$ux=Resolve-Card $Public $false; Need ($ix -ne $ux) 'Roles overlap.'}
$s=State $ix
if($Mode -eq 'Undo'){
    Need ($OriginalDhcp -in 'Enabled','Disabled') 'No ownership of downstream address.'
    foreach($x in @($s.A+$s.P)){Need ($x.PrefixLength -eq 24 -and $x.PrefixOrigin -eq 'Manual' -and !$x.SkipAsSource) 'Address changed since installation; preserved.'}
    if($OriginalDhcp -eq 'Enabled'){foreach($x in @($s.All+$s.AllSaved)){Need ($x.IPAddress -eq '192.168.5.1' -or $x.IPAddress -like '169.254.*') 'Downstream was edited; original DHCP not restored over user changes.'}}
    foreach($store in 'PersistentStore','ActiveStore'){
        $ix=Resolve-Card $Private $true; $ip=@(Read-PolicyRows {Get-NetIPAddress -AddressFamily IPv4 -PolicyStore $store} | Where-Object { $_.InterfaceIndex -eq $ix -and $_.IPAddress -eq '192.168.5.1' });
        if($ip.Count){Need ($ip.Count -eq 1 -and $ip[0].PrefixLength -eq 24 -and $ip[0].PrefixOrigin -eq 'Manual') 'Unexpected address drift.'; Remove-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv4 -IPAddress '192.168.5.1' -PrefixLength 24 -PolicyStore $store -Confirm:$false}
    }
    if($OriginalDhcp -eq 'Enabled'){foreach($store in 'PersistentStore','ActiveStore'){$ix=Resolve-Card $Private $true; Set-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv4 -PolicyStore $store -Dhcp Enabled -Confirm:$false}}
    $s=State $ix;Need (!$s.A.Count -and !$s.P.Count -and $s.D -eq $OriginalDhcp) 'Downstream rollback not verified.';Write-Output 'restored';return
}
$conflict=Check-Route $ix
$decision=Decide $s.A $s.P $s.D @($s.All+$s.AllSaved) $conflict
if($Mode -eq 'Probe'){Write-Output $decision;return}
if($decision -ne $OriginalDhcp -or $decision -eq 'existing'){Write-Output 'unchanged';return}
$ix=Resolve-Card $Private $true
# Without a PolicyStore argument Windows creates the persistent address and its active instance.
$null=New-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv4 -IPAddress '192.168.5.1' -PrefixLength 24 -SkipAsSource $false -Confirm:$false
$s=State $ix;Need ((Decide $s.A $s.P $s.D $s.All $false) -eq 'existing') 'New persistent/active address readback failed.';Write-Output 'applied'
