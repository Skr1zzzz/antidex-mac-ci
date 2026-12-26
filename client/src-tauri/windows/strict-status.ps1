# $remote and $prefix are supplied by Antidex.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$policy = New-Object -ComObject HNetCfg.FwPolicy2
$active = $policy.CurrentProfileTypes
if ($active -lt 1 -or $active -gt 7) { throw 'Could not determine active firewall profiles' }
$enabled = $policy.LocalPolicyModifyState -ne 1 # overridden by group policy
$excludedActive = $false
$upIfaces = $null
foreach ($profile in 1, 2, 4) {
    if ($active -band $profile) {
        if (-not $policy.FirewallEnabled($profile)) { $enabled = $false }
        $rawExcluded = $policy.ExcludedInterfaces($profile)
        $excluded = @($rawExcluded | Where-Object { $_ -and ([string]$_).Trim().Length -gt 0 } | ForEach-Object { ([string]$_).Trim() })
        if ($excluded.Count -gt 0) {
            if ($null -eq $upIfaces) {
                $upIfaces = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
                    Where-Object { $_.OperationalStatus -eq [System.Net.NetworkInformation.OperationalStatus]::Up -and
                        $_.NetworkInterfaceType -ne [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback })
            }
            foreach ($iface in $upIfaces) {
                foreach ($ex in $excluded) {
                    if ($iface.Name.Equals($ex, [StringComparison]::OrdinalIgnoreCase) -or
                        $iface.Description.Equals($ex, [StringComparison]::OrdinalIgnoreCase) -or
                        $iface.Id.Equals($ex, [StringComparison]::OrdinalIgnoreCase)) {
                        $excludedActive = $true
                        break
                    }
                }
                if ($excludedActive) { break }
            }
        }
    }
}
if ($excludedActive) { $enabled = $false }
# COM normalizes address ranges, including IPv4-mapped IPv6.
$expected = New-Object -ComObject HNetCfg.FwRule
$expected.RemoteAddresses = $remote
$owned = @(foreach ($rule in $policy.Rules) {
    if (-not $rule.Name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
    @{
        name = $rule.Name
        path = [string]$rule.ApplicationName
        blocking = $rule.Enabled -and $rule.Direction -eq 2 -and $rule.Action -eq 0 -and
            ($rule.Profiles -band $active) -eq $active -and $rule.Protocol -eq 256 -and
            $rule.RemoteAddresses -eq $expected.RemoteAddresses -and $rule.LocalAddresses -eq '*' -and
            $rule.InterfaceTypes -eq 'All' -and -not $rule.Interfaces -and -not $rule.ServiceName -and
            -not $rule.LocalAppPackageId -and -not $rule.LocalUserOwner -and -not $rule.LocalUserAuthorizedList -and
            -not $rule.RemoteUserAuthorizedList -and -not $rule.RemoteMachineAuthorizedList -and -not $rule.SecureFlags
    }
})
ConvertTo-Json -Compress -Depth 3 -InputObject @{ enabled = $enabled; excluded_active = $excludedActive; rules = $owned }
