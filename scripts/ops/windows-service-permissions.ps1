# Dot-sourced by the development installer and embedded by maintenance.
# This file only defines functions; importing it never changes a live service.
function Get-CageServiceControlDescriptor {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ControlSid, [Parameter(Mandatory)][string]$Sddl)
    $ErrorActionPreference = 'Stop'
    if ($ControlSid -notmatch '^S-1-(5-21|12-1)(-\d+){4}$') { throw 'A specific control user SID is required' }
    $sid = [Security.Principal.SecurityIdentifier]::new($ControlSid)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    if (-not $descriptor.DiscretionaryAcl) { throw 'Invalid service security descriptor' }
    # SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP. Never CHANGE_CONFIG,
    # WRITE_DAC, WRITE_OWNER, DELETE or generic/full control.
    $rights = 0x34
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace -is [Security.AccessControl.CommonAce] -and
            $ace.SecurityIdentifier -eq $sid -and
            $ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and
            ($ace.AccessMask -band $rights) -eq $rights) { return $Sddl }
    }
    $ace = [Security.AccessControl.CommonAce]::new(
        [Security.AccessControl.AceFlags]::None,
        [Security.AccessControl.AceQualifier]::AccessAllowed,
        $rights, $sid, $false, $null)
    # Explicit allows follow explicit denies and precede inherited ACEs.
    $index = 0
    while ($index -lt $descriptor.DiscretionaryAcl.Count -and
        -not ([int]$descriptor.DiscretionaryAcl[$index].AceFlags -band [int][Security.AccessControl.AceFlags]::Inherited)) { $index++ }
    $descriptor.DiscretionaryAcl.InsertAce($index, $ace)
    return $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
}

function Grant-CageServiceControl {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ControlSid)
    $ErrorActionPreference = 'Stop'
    $scPath = Join-Path $env:SystemRoot 'System32\sc.exe'
    $lines = & $scPath sdshow Cage
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read Cage service permissions' }
    $sddl = ($lines | Where-Object { $_ -match '^[OGDS]:' }) -join ''
    if (-not $sddl) { throw 'Invalid service security descriptor' }
    $updated = Get-CageServiceControlDescriptor -ControlSid $ControlSid -Sddl $sddl
    if ($updated -eq $sddl) { return }
    & $scPath sdset Cage $updated | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant Cage service control' }
}
