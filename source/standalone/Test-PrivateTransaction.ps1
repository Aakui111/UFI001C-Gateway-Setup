# Run via the offline build only. All networking commands and module imports in the test child scope are fakes.
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference='Stop';Set-StrictMode -Version 3
$code=[scriptblock]::Create([IO.File]::ReadAllText($Source,[Text.Encoding]::UTF8));$a=[guid]'00000000-0000-4000-8000-000000000051';$b=[guid]'00000000-0000-4000-8000-000000000052'
$state=@{ActiveStore=$false;PersistentStore=$false;Dhcp='Enabled';Other=$false;Wrong=$false;Writes=0;Conflict=$false;PrivateIndex=17}
function Import-Module {param($Name,$ErrorAction)}
function Get-CimInstance {param($ClassName,$Filter);if($Filter -like '*11111111*'){return [pscustomobject]@{Name='Remote NDIS Compatible Device';PNPDeviceID='USB\VID_TEST';InterfaceIndex=17}};return [pscustomobject]@{Name='Intel Wi-Fi 6 AX101';PNPDeviceID='PCI\VEN_8086';InterfaceIndex=4}}
function Get-NetIPAddress {param($AddressFamily,$PolicyStore);if($state[$PolicyStore]){[pscustomobject]@{InterfaceIndex=17;IPAddress='192.168.5.1';PrefixLength=24;PrefixOrigin='Manual';SkipAsSource=$false}};if($state.Other){[pscustomobject]@{InterfaceIndex=17;IPAddress='10.0.0.47';PrefixLength=24;PrefixOrigin='Manual';SkipAsSource=$false}}}
function Get-NetIPInterface {param($AddressFamily,$PolicyStore);[pscustomobject]@{InterfaceIndex=17;Dhcp=if($PolicyStore -eq 'PersistentStore'){$null}else{$state.Dhcp}}}
function Get-ItemProperty {param($LiteralPath,$Name,$ErrorAction);if($Name -ne 'EnableDHCP' -or !$LiteralPath.EndsWith('{11111111-1111-1111-1111-111111111111}')){throw 'Unexpected registry read'};[pscustomobject]@{EnableDHCP=[int]($state.Dhcp -eq 'Enabled')}}
function Get-NetRoute {param($AddressFamily,$PolicyStore);[pscustomobject]@{InterfaceIndex=4;DestinationPrefix=if($state.Conflict){'192.168.4.0/23'}else{'0.0.0.0/0'}}}
function NetworkWrite([int]$ix){if($ix -ne $state.PrivateIndex){$state.Wrong=$true;throw 'wrong network write'};$state.Writes++}
function New-NetIPAddress {param($InterfaceIndex,$AddressFamily,$IPAddress,$PrefixLength,$SkipAsSource,$Confirm);NetworkWrite $InterfaceIndex;$state.ActiveStore=$true;$state.PersistentStore=$true;$state.Dhcp='Disabled'}
function Remove-NetIPAddress {param($InterfaceIndex,$AddressFamily,$IPAddress,$PrefixLength,$PolicyStore,$Confirm);NetworkWrite $InterfaceIndex;$state[$PolicyStore]=$false}
function Set-NetIPInterface {param($InterfaceIndex,$AddressFamily,$PolicyStore,$Dhcp,$Confirm);NetworkWrite $InterfaceIndex;$state.Dhcp=$Dhcp}
function Assert($ok,[string]$msg){if(!$ok){throw $msg}}
function Invoke-TestMode([string]$m,[string]$dhcp){& $code -Mode $m -Private $a -Public $b -OriginalDhcp $dhcp}
Assert ((Invoke-TestMode Probe none) -ceq 'Enabled' -and $state.Writes -eq 0) 'dry preflight'
Assert ((Invoke-TestMode Apply Enabled) -ceq 'applied' -and $state.Writes -eq 1 -and $state.Dhcp -eq 'Disabled') 'install persistent address'
Assert ((Invoke-TestMode Probe none) -ceq 'existing' -and $state.Writes -eq 1) 'reuse preconfigured address'
Assert ((Invoke-TestMode Apply Enabled) -ceq 'unchanged' -and $state.Writes -eq 1) 'concurrent configuration not adopted'
$state.Other=$true;$refused=$false;try{Invoke-TestMode Undo Enabled}catch{$refused=$true};Assert ($refused -and $state.Writes -eq 1) 'do not overwrite changed DHCP';$state.Other=$false
Assert ((Invoke-TestMode Undo Enabled) -ceq 'restored' -and !$state.ActiveStore -and !$state.PersistentStore -and $state.Dhcp -eq 'Enabled') 'exact address and DHCP rollback'
$before=$state.Writes;$state.Conflict=$true;$refused=$false;try{Invoke-TestMode Probe none}catch{$refused=$true};Assert ($refused -and $state.Writes -eq $before) 'overlap rejected'
Assert (!$state.Wrong) 'must never write to AX101'
Write-Output 'Mock network transaction: 8 assertions; real network commands: 0'
