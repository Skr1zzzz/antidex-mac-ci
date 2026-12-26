# $data is supplied by Antidex as data in the encoded command: the remote addresses to block and the rule sets to
# replace, each { name, legacy_name, paths, generation } (no paths removes the set). Each set is replaced on its own:
# its new rules are added and checked before its old ones go, and a set that fails is rolled back without touching the others.
$ErrorActionPreference = 'Stop'
function Test-OtherUserPath([string]$appPath, [string]$userProfile, [string]$usersRoot) {
    if (-not $appPath -or -not $userProfile -or -not $usersRoot) { return $false }
    $p = $appPath.Trim().Replace('/', '\')
    $up = $userProfile.Trim().TrimEnd('\', '/') + '\'
    $ur = $usersRoot.Trim().TrimEnd('\', '/') + '\'
    if ($up.Length -le 4 -or $ur.Length -le 4) { return $false }
    return $p.StartsWith($ur, [StringComparison]::OrdinalIgnoreCase) -and -not $p.StartsWith($up, [StringComparison]::OrdinalIgnoreCase)
}
# Copy values before removal. A COM reference to a deleted rule is not a snapshot.
function Get-RuleState($rule) {
    $fields = @('Name','Description','ApplicationName','ServiceName','Protocol','LocalAddresses',
        'RemoteAddresses','Direction','InterfaceTypes','Interfaces','Grouping','Profiles','Action',
        'LocalAppPackageId','LocalUserOwner','LocalUserAuthorizedList','RemoteUserAuthorizedList',
        'RemoteMachineAuthorizedList')
    if ($rule.SecureFlags) { $fields += 'SecureFlags' }
    if ($rule.Protocol -in 6,17) { $fields += 'LocalPorts','RemotePorts' }
    if ($rule.Protocol -in 1,58) { $fields += 'IcmpTypesAndCodes' }
    if ($rule.EdgeTraversalOptions) { $fields += 'EdgeTraversalOptions' }
    elseif ($rule.EdgeTraversal) { $fields += 'EdgeTraversal' }
    $state = [ordered]@{}
    foreach ($field in ($fields + 'Enabled')) {
        $value = $rule.$field
        if ($null -ne $value -and ($value -isnot [string] -or $value.Length)) {
            $state[$field] = $value
        }
    }
    return $state
}

# Each snapshot needs one enumeration for the whole batch.
function Read-Sets($changes) {
    $sets = @{}
    foreach ($change in $changes) { $sets[$change.name] = [ordered]@{} }
    $seen = @{}
    foreach ($rule in $rules) {
        $name = [string]$rule.Name
        if (-not $name.StartsWith('Antidex strict ', [StringComparison]::OrdinalIgnoreCase)) { continue }
        foreach ($change in $changes) {
            $legacy = [string]$change.legacy_name
            $scoped = $name -eq $change.name -or $name.StartsWith($change.name + ' ', [StringComparison]::OrdinalIgnoreCase)
            $unscoped = $legacy -and ($name -eq $legacy -or $name.StartsWith($legacy + ' ', [StringComparison]::OrdinalIgnoreCase))
            if (-not ($scoped -or $unscoped)) { continue }
            # Remove(name) cannot distinguish two rules with the same name, even across users.
            if ($seen[$name]) { $sets[$change.name] = $null; continue }
            $seen[$name] = $true
            if ($null -eq $sets[$change.name]) { continue }
            try {
                if ($unscoped -and (Test-OtherUserPath $rule.ApplicationName $data.user_profile $data.users_root)) { continue }
                $sets[$change.name][$name] = Get-RuleState $rule
            } catch { $sets[$change.name] = $null }
        }
    }
    return $sets
}

# Ordered snapshots also compare array-valued filters such as Interfaces.
function Test-SameRule($expected, $actual) {
    try {
        return (ConvertTo-Json -Compress -InputObject $expected) -eq
            (ConvertTo-Json -Compress -InputObject $actual)
    } catch { return $false }
}

function Test-SameSet($expected, $actual) {
    if ($null -eq $actual -or $expected.Count -ne $actual.Count) { return $false }
    foreach ($name in $expected.Keys) {
        if (-not (Test-SameRule $expected[$name] $actual[$name])) { return $false }
    }
    return $true
}

# Match the executable and all blocking filters, ignoring only rule metadata.
function Get-CoverageKey($state) {
    $filters = [ordered]@{}
    foreach ($field in $state.Keys) {
        if ($field -notin 'Name','Description','Grouping') { $filters[$field] = $state[$field] }
    }
    $filters.ApplicationName = ([string]$state.ApplicationName).Replace('/', '\')
    return ConvertTo-Json -Compress -InputObject $filters
}

function Undo-Change($change, $old, $new, $removed) {
    # Add/Remove may have taken effect even when they threw. Restore coverage before cleanup.
    $complete = $true
    try {
        $counts = @{}
        foreach ($rule in $rules) { $counts[$rule.Name]++ }
    } catch { $counts = $null }
    foreach ($name in $old.Keys) {
        try {
            # If enumeration failed, only re-add rules whose removal was acknowledged.
            if ($null -eq $counts) {
                if ($removed -notcontains $name) { continue }
            } elseif ($counts[$name]) { continue }
            $copy = New-Object -ComObject HNetCfg.FwRule
            foreach ($field in $old[$name].Keys) { $copy.$field = $old[$name][$field] }
            $rules.Add($copy)
        } catch { $complete = $false }
    }
    # A successful Add can still leave a missing or weakened rule. Verify before removing any backup.
    try {
        $current = (Read-Sets @($change))[$change.name]
        if ($null -eq $current) { return $false }
        $covered = @{}
        foreach ($name in $old.Keys) {
            if (Test-SameRule $old[$name] $current[$name]) {
                $covered[(Get-CoverageKey $current[$name])] = $true
            } else { $complete = $false }
        }
    } catch { return $false }
    $oldRestored = $complete
    foreach ($name in $new.Keys) {
        try {
            if (-not $current.Contains($name)) { continue }
            if (-not $oldRestored -and -not $covered[(Get-CoverageKey $new[$name])]) { continue }
            $rules.Remove($name)
        } catch { $complete = $false }
    }
    try {
        $restored = Test-SameSet $old (Read-Sets @($change))[$change.name]
        return ($restored -and $complete)
    } catch { return $false }
}

try {
    $rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
    $changes = @($data.changes)
    $original = Read-Sets $changes
} catch { exit 1 }

# 1 = change failed, 2 = rollback incomplete or not verified. Never downgrade a previous 2.
$result = 0
$pending = @{}
foreach ($change in $changes) {
    $old = $original[$change.name]
    $new = [ordered]@{}
    $removed = @()
    if ($null -eq $old) { $result = [Math]::Max(1, $result); continue }
    try {
        foreach ($path in @($change.paths)) {
            $rule = New-Object -ComObject HNetCfg.FwRule
            $rule.Name = "$($change.name) $($change.generation)-$($new.Count)"
            if ($old.Contains($rule.Name)) { throw 'Duplicate generation' }
            $rule.ApplicationName = $path
            $rule.Direction = 2 # outbound
            $rule.Action = 0 # block
            $rule.Profiles = 7 # domain, private, public
            $rule.Protocol = 256 # any
            $rule.RemoteAddresses = $data.remote
            $rule.Enabled = $true
            $new[$rule.Name] = Get-RuleState $rule
            $rules.Add($rule)
        }
        foreach ($name in $new.Keys) {
            $installed = Get-RuleState ($rules.Item($name))
            if (-not (Test-SameRule $new[$name] $installed)) { throw 'Replacement rule not installed' }
        }
        foreach ($name in $old.Keys) { $rules.Remove($name); $removed += $name }
        $pending[$change.name] = $new
    } catch {
        $result = [Math]::Max(1, $result)
        if (-not (Undo-Change $change $old $new $removed)) { $result = 2 }
    }
}

# A successful Remove can be a no-op. Check exact membership, including an empty target.
if ($pending.Count) {
    try { $final = Read-Sets $changes } catch { $final = @{} }
    foreach ($change in $changes) {
        $new = $pending[$change.name]
        if ($null -eq $new) { continue }
        # A transient batch read failure must not undo an independently verifiable success.
        if (-not $final.ContainsKey($change.name)) {
            try { $final[$change.name] = (Read-Sets @($change))[$change.name] }
            catch { $final[$change.name] = $null }
        }
        if (Test-SameSet $new $final[$change.name]) { continue }
        $result = [Math]::Max(1, $result)
        $old = $original[$change.name]
        if (-not (Undo-Change $change $old $new $old.Keys)) { $result = 2 }
    }
}
exit $result
