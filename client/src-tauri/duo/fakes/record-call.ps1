param([string]$Name)

$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$prompt = [Console]::In.ReadToEnd()
$index = 1 + @(Get-ChildItem -LiteralPath $env:DUO_FAKE_LOG -Filter "$Name-*.json").Count
# The test arguments contain no spaces. Reading them from the shim preserves the bare '-' in PowerShell 5.1.
$arguments = $env:DUO_FAKE_ARGUMENTS -split ' '
$record = @{ arguments = $arguments; prompt = $prompt } | ConvertTo-Json -Compress
[IO.File]::WriteAllText((Join-Path $env:DUO_FAKE_LOG "$Name-$index.json"), $record, $utf8)
$index
