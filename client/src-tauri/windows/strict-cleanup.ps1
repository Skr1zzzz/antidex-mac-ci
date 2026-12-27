# $data is created by the service from the authenticated pipe caller.
$ErrorActionPreference = 'Stop'
$prefix = 'Antidex strict ' + $data.owner_tag + '-'
$ownerDir = [IO.Path]::GetFullPath($data.user_profile).TrimEnd('\') + '\'
function Test-OwnedRule($rule) {
    $name = [string]$rule.Name
    if ($name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    if ($name -notlike 'Antidex strict *' -or $name -match '^Antidex strict [a-f0-9]{8}-') { return $false }
    $app = [string]$rule.ApplicationName
    if ($app -notmatch '^[a-z]:[\\/]') { return $false }
    try {
        $path = [IO.Path]::GetFullPath($app)
        return $path.StartsWith($ownerDir, [StringComparison]::OrdinalIgnoreCase) -and $path.Length -gt $ownerDir.Length
    } catch { return $false }
}

try {
    $rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
    $owned = @{}
    $other = @{}
    foreach ($rule in $rules) {
        if (Test-OwnedRule $rule) { $owned[$rule.Name] = $true }
        else { $other[$rule.Name] = $true }
    }
    # COM removes rules by name only. Never remove an ambiguous legacy name.
    foreach ($name in $owned.Keys) {
        if (-not $other.ContainsKey($name)) { $rules.Remove($name) }
    }
    foreach ($rule in $rules) { if (Test-OwnedRule $rule) { exit 1 } }
    exit 0
} catch { exit 1 }
