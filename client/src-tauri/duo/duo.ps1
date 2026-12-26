[CmdletBinding()]
param([string[]]$Script)

function Limit-DuoText([string]$Text, [int]$Limit) {
    if ($Text.Length -le $Limit) { return $Text }
    $end = $Limit - 1
    if ([char]::IsHighSurrogate($Text[$end - 1])) { $end-- }
    return $Text.Substring(0, $end) + '…'
}

function Get-DuoContext([string]$Mode) {
    if ($Mode -eq 'claude') {
        $other = 'gpt'
        $name = 'GPT'
        $header = '[Контекст «Дуэта»: до этого в этом же чате пользователь обсуждал задачу с ChatGPT. Это вводные, не твои сообщения.]'
    } else {
        $other = 'claude'
        $name = 'Claude'
        $header = '[Контекст «Дуэта»: в этом же чате работает Claude Code — агент, который правит файлы и запускает команды. Вот что было после твоего прошлого ответа.]'
    }

    $footer = '[Конец контекста]'
    $remaining = 6000 - $header.Length - $footer.Length - 1
    $lines = New-Object 'System.Collections.Generic.Stack[string]'
    # Walk back from the latest entry so the budget always favors recent lines.
    for ($i = $history.Count - 1; $i -ge $seen[$Mode]; $i--) {
        $entry = $history[$i]
        if ($entry.who -eq $other) {
            $entryLines = @(
                if ($entry.text) { "${name}: $(Limit-DuoText $entry.text 1500)" }
                foreach ($action in $entry.actions) { "$name сделал: $(Limit-DuoText $action 160)" }
            )
        } elseif ($entry.who -eq 'user' -and $entry.to -eq $other) {
            $entryLines = @("Пользователь (${name}): $(Limit-DuoText $entry.text 1500)")
        } else {
            continue
        }

        for ($j = $entryLines.Count - 1; $j -ge 0; $j--) {
            $remaining -= $entryLines[$j].Length + 1
            if ($remaining -lt 0) { break }
            $lines.Push($entryLines[$j])
        }
        if ($remaining -lt 0) { break }
    }
    if ($lines.Count) {
        return "$header`n$($lines -join "`n")`n$footer`n`n"
    }
}

function Write-DuoReply($Turn, [string]$Text) {
    if (!$Text) { return }
    $Turn.Text.Add($Text)
    Write-Host $Text
}

function Write-DuoAction($Turn, [string]$Text) {
    $Turn.Actions.Add($Text)
    Write-Host "  · $Text" -ForegroundColor DarkGray
}

function Write-DuoError($Turn, [string]$Message) {
    $Turn.Failed = $true
    Write-Host "Ошибка: $($Message -replace '\r?\n', ' ')" -ForegroundColor Red
}

function Read-GptEvent($Turn, $Event) {
    switch ($Event.type) {
        'thread.started' { $Turn.SessionId = $Event.thread_id }
        'item.completed' {
            $item = $Event.item
            switch ($item.type) {
                'agent_message' { Write-DuoReply $Turn $item.text }
                'command_execution' {
                    $firstLine = ($item.command -split '\r?\n', 2)[0]
                    Write-DuoAction $Turn "команда: $firstLine"
                }
                'file_change' {
                    $paths = ($item.changes | ForEach-Object { $_.path }) -join ', '
                    Write-DuoAction $Turn "файлы: $paths"
                }
            }
        }
        { $_ -in 'turn.failed', 'error' } {
            $message = $Event.error.message
            if (!$message) { $message = $Event.message }
            if ($message -match 'unrecognized configuration setting') { return }
            if (!$message) { $message = 'Codex не смог завершить ответ.' }
            Write-DuoError $Turn $message
        }
    }
}

function Read-ClaudeEvent($Turn, $Event) {
    if ($Turn.Ended -or $Event.parent_tool_use_id) { return }
    switch ($Event.type) {
        'system' {
            if ($Event.subtype -eq 'init' -and $Event.session_id) {
                $Turn.SessionId = $Event.session_id
            }
        }
        'assistant' {
            foreach ($block in $Event.message.content) {
                switch ($block.type) {
                    'text' { Write-DuoReply $Turn $block.text }
                    'tool_use' {
                        $detail = $block.input.file_path
                        if (!$detail) { $detail = $block.input.command }
                        if (!$detail) { $detail = $block.input.pattern }
                        $detail = $detail -replace '\r?\n', ' '
                        Write-DuoAction $Turn ("$($block.name) $detail".TrimEnd())
                    }
                }
            }
        }
        'result' {
            if ($Event.session_id) { $Turn.SessionId = $Event.session_id }
            $Turn.Ended = $true
            if ($Event.is_error) { Write-DuoError $Turn $Event.result }
        }
    }
}

function Test-DuoInterrupt([ConsoleKeyInfo]$Key) {
    return $Key.Key -eq [ConsoleKey]::C -and ($Key.Modifiers -band [ConsoleModifiers]::Control)
}

function Read-DuoLine([string]$Prompt, [string]$Color, [bool]$Continued) {
    if ($batch) {
        if ($scriptLines.Count) { return $scriptLines.Dequeue() }
        return $null
    }

    Write-Host -NoNewline $Prompt -ForegroundColor $Color
    if (!$interactive) { return [Console]::ReadLine() }

    $line = New-Object Text.StringBuilder
    while ($true) {
        $key = [Console]::ReadKey($true)
        if (Test-DuoInterrupt $key) {
            Write-Host '^C'
            if ($line.Length -or $Continued) { return [string][char]3 }
            return $null
        }
        if ($key.Key -eq [ConsoleKey]::Enter) {
            Write-Host ''
            return $line.ToString()
        }
        if ($key.Key -eq [ConsoleKey]::Backspace -and $line.Length) {
            $line.Length--
            Write-Host -NoNewline "`b `b"
        } elseif (![char]::IsControl($key.KeyChar)) {
            [void]$line.Append($key.KeyChar)
            Write-Host -NoNewline $key.KeyChar
        }
    }
}

function Stop-DuoProcess([Diagnostics.Process]$Process) {
    if ($Process.HasExited) { return }
    # A CLI installed via npm can be a batch shim with a separate child process.
    try {
        & "$env:SystemRoot\System32\taskkill.exe" /pid $Process.Id /t /f *> $null
    } catch {
        # Fall back to killing the root if taskkill could not do so.
    }
    if (!$Process.HasExited) { $Process.Kill() }
}

function Resolve-DuoRelayPort {
    # Require a live loopback Antidex relay before launching any CLI (#301).
    $rawPort = "$env:ANTIDEX_RELAY_PORT".Trim()
    $port = 0
    if ($rawPort) {
        if (![int]::TryParse($rawPort, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
            throw 'Некорректный порт ретранслятора Antidex (ANTIDEX_RELAY_PORT).'
        }
    } else {
        $proxyUrl = "$env:HTTPS_PROXY".Trim()
        if (!$proxyUrl) { $proxyUrl = "$env:https_proxy".Trim() }
        if ($proxyUrl -match '^http://127\.0\.0\.1:(\d{1,5})/?$') {
            $port = [int]$Matches[1]
        }
        if ($port -lt 1 -or $port -gt 65535) {
            throw 'Маршрут прокси Antidex не задан. Открой «Дуэт» заново из Antidex.'
        }
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $port, $null, $null)
        if (!$iar.AsyncWaitHandle.WaitOne(1500, $false) -or !$client.Connected) {
            throw "Ретранслятор Antidex на 127.0.0.1:$port недоступен. Проверь прокси в Antidex."
        }
        $client.EndConnect($iar)
    } finally {
        $client.Close()
    }
    return $port
}

function New-DuoJob {
    if (!('DuoCli.NativeJob' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DuoCli {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
        public int dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    public sealed class SuspendedProcess : IDisposable {
        public SafeProcessHandle ProcessHandle;
        public SafeFileHandle ThreadHandle;
        public int Pid;
        public StreamWriter StdIn;
        public StreamReader StdOut;
        public StreamReader StdErr;

        public void Resume() {
            if (ThreadHandle != null && !ThreadHandle.IsInvalid && !ThreadHandle.IsClosed) {
                NativeJob.ResumeThread(ThreadHandle);
            }
        }

        public bool HasExited {
            get {
                uint code;
                return NativeJob.GetExitCodeProcess(ProcessHandle, out code) && code != 259;
            }
        }

        public int ExitCode {
            get {
                uint code;
                return NativeJob.GetExitCodeProcess(ProcessHandle, out code) ? unchecked((int)code) : -1;
            }
        }

        public void Kill() {
            if (ProcessHandle != null && !ProcessHandle.IsInvalid && !ProcessHandle.IsClosed) {
                NativeJob.TerminateProcess(ProcessHandle, 1);
            }
        }

        public void Dispose() {
            try { if (StdIn != null) StdIn.Dispose(); } catch {}
            try { if (StdOut != null) StdOut.Dispose(); } catch {}
            try { if (StdErr != null) StdErr.Dispose(); } catch {}
            try { if (ThreadHandle != null) ThreadHandle.Dispose(); } catch {}
            try { if (ProcessHandle != null) ProcessHandle.Dispose(); } catch {}
        }
    }

    public static class NativeJob {
        const uint CREATE_SUSPENDED = 0x00000004;
        const uint CREATE_NO_WINDOW = 0x08000000;
        const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        const int STARTF_USESTDHANDLES = 0x00000100;
        const uint HANDLE_FLAG_INHERIT = 0x00000001;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll")]
        public static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);

        [DllImport("kernel32.dll")]
        public static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CreatePipe(out SafeFileHandle readPipe, out SafeFileHandle writePipe, ref SECURITY_ATTRIBUTES sa, int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetHandleInformation(SafeFileHandle hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateProcessW(
            string lpApplicationName, System.Text.StringBuilder lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
            bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(SafeFileHandle hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(SafeProcessHandle hProcess, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

        public static SuspendedProcess StartInJob(
            SafeFileHandle job, string exePath, string commandLine, string workDir, string envBlock, System.Text.Encoding utf8) {
            var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
            SafeFileHandle inR, inW, outR, outW, errR, errW;
            if (!CreatePipe(out inR, out inW, ref sa, 0)) throw new InvalidOperationException("stdin pipe failed");
            if (!CreatePipe(out outR, out outW, ref sa, 0)) { inR.Dispose(); inW.Dispose(); throw new InvalidOperationException("stdout pipe failed"); }
            if (!CreatePipe(out errR, out errW, ref sa, 0)) { inR.Dispose(); inW.Dispose(); outR.Dispose(); outW.Dispose(); throw new InvalidOperationException("stderr pipe failed"); }
            SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);

            var si = new STARTUPINFO {
                cb = Marshal.SizeOf(typeof(STARTUPINFO)),
                dwFlags = STARTF_USESTDHANDLES,
                hStdInput = inR.DangerousGetHandle(),
                hStdOutput = outW.DangerousGetHandle(),
                hStdError = errW.DangerousGetHandle()
            };
            PROCESS_INFORMATION pi;
            IntPtr envPtr = Marshal.StringToHGlobalUni(envBlock);
            var cmdBuf = new System.Text.StringBuilder(commandLine);
            bool ok;
            try {
                ok = CreateProcessW(
                    exePath, cmdBuf, IntPtr.Zero, IntPtr.Zero, true,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    envPtr, workDir, ref si, out pi);
            } finally {
                Marshal.FreeHGlobal(envPtr);
                inR.Dispose();
                outW.Dispose();
                errW.Dispose();
            }
            if (!ok) {
                inW.Dispose(); outR.Dispose(); errR.Dispose();
                throw new InvalidOperationException("CreateProcessW failed: " + Marshal.GetLastWin32Error());
            }
            var proc = new SafeProcessHandle(pi.hProcess, true);
            var thread = new SafeFileHandle(pi.hThread, true);
            if (job != null && !job.IsInvalid) {
                if (!AssignProcessToJobObject(job, proc)) {
                    TerminateProcess(proc, 1);
                    proc.Dispose(); thread.Dispose(); inW.Dispose(); outR.Dispose(); errR.Dispose();
                    throw new InvalidOperationException("AssignProcessToJobObject failed");
                }
            }
            ResumeThread(thread);
            return new SuspendedProcess {
                ProcessHandle = proc,
                ThreadHandle = thread,
                Pid = pi.dwProcessId,
                StdIn = new StreamWriter(new FileStream(inW, FileAccess.Write, 4096, false), utf8),
                StdOut = new StreamReader(new FileStream(outR, FileAccess.Read, 4096, false), utf8),
                StdErr = new StreamReader(new FileStream(errR, FileAccess.Read, 4096, false), utf8),
            };
        }
    }
}
'@
    }
    return [DuoCli.NativeJob]::CreateJobObject([IntPtr]::Zero, $null)
}

function Invoke-DuoProcess($Command, [string[]]$CliArguments, [string]$Prompt, [string]$Mode, $Turn) {
    $relayPort = Resolve-DuoRelayPort
    $proxyUrl = "http://127.0.0.1:$relayPort"
    $proxyVars = @{
        'HTTPS_PROXY' = $proxyUrl; 'HTTP_PROXY' = $proxyUrl; 'ALL_PROXY' = $proxyUrl
        'AG_LS_PROXY' = $proxyUrl; 'GRPC_PROXY' = $proxyUrl
        'NO_PROXY' = 'localhost,127.0.0.1,::1'; 'NO_GRPC_PROXY' = 'localhost,127.0.0.1,::1'
        'NODE_USE_ENV_PROXY' = '1'; 'ANTIDEX_RELAY_PORT' = "$relayPort"
    }

    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Command.Source
    $start.Arguments = $CliArguments -join ' '
    $isShim = [IO.Path]::GetExtension($Command.Source) -in '.cmd', '.bat'
    $ready = '.DUO-CLI-READY.'
    if ($isShim) {
        # Keep the shim from spawning children before it is assigned to the job.
        $start.FileName = "$env:SystemRoot\System32\cmd.exe"
        $start.EnvironmentVariables['DUO_CLI_PATH'] = $Command.Source
        $start.Arguments = '/d /s /v:off /c "set /p "DUO_CLI_GATE=" && (echo ' + $ready +
            '>&2 & "%DUO_CLI_PATH%" ' + $start.Arguments + ')"'
    }
    foreach ($kv in $proxyVars.GetEnumerator()) {
        $start.EnvironmentVariables[$kv.Key] = $kv.Value
    }
    $start.WorkingDirectory = $PWD.ProviderPath
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8

    $job = $null
    try { $job = New-DuoJob }
    catch {
        # A constrained PowerShell host can disallow native interop.
    }
    $process = $null
    $nativeProc = $null
    $assigned = $false
    $finished = $false
    try {
        if (!$isShim -and $job -and !$job.IsInvalid) {
            # Start native .exe suspended and assign to Job Object BEFORE ResumeThread (#302).
            $envMap = @{}
            foreach ($entry in [Environment]::GetEnvironmentVariables().GetEnumerator()) {
                $envMap[[string]$entry.Key] = [string]$entry.Value
            }
            foreach ($kv in $proxyVars.GetEnumerator()) {
                $envMap[$kv.Key] = $kv.Value
            }
            $sb = New-Object Text.StringBuilder
            foreach ($k in ($envMap.Keys | Sort-Object)) {
                [void]$sb.Append($k).Append('=').Append($envMap[$k]).Append([char]0)
            }
            [void]$sb.Append([char]0)
            $cmdLine = '"' + $Command.Source + '"'
            if ($start.Arguments) { $cmdLine += ' ' + $start.Arguments }
            $nativeProc = [DuoCli.NativeJob]::StartInJob($job, $Command.Source, $cmdLine, $start.WorkingDirectory, $sb.ToString(), $utf8)
            $assigned = $true
            $inputStream = $nativeProc.StdIn.BaseStream
            $stdoutReader = $nativeProc.StdOut
            $stderrReader = $nativeProc.StdErr
        } else {
            $process = [Diagnostics.Process]::Start($start)
            if ($job -and !$job.IsInvalid) {
                $assigned = [DuoCli.NativeJob]::AssignProcessToJobObject($job, $process.SafeHandle)
            }
            $inputStream = $process.StandardInput.BaseStream
            $stdoutReader = $process.StandardOutput
            $stderrReader = $process.StandardError
        }
        $bytes = $utf8.GetBytes($Prompt)
        $send = $null
        $waitingForShim = $isShim
        if ($waitingForShim) {
            # Send the prompt only after cmd.exe has consumed the gate line.
            $gate = $utf8.GetBytes("go`r`n")
            $inputStream.Write($gate, 0, $gate.Length)
            $inputStream.Flush()
        } else {
            $send = $inputStream.WriteAsync($bytes, 0, $bytes.Length)
        }
        $stdout = $stdoutReader.ReadLineAsync()
        $stderr = $stderrReader.ReadLineAsync()
        $diagnostic = $null
        # A CLI that prints nothing for this long has hung (both stream events while they work).
        $idleLimit = 600
        $parsed = 0
        if ([int]::TryParse("$env:DUO_IDLE_SECONDS", [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -and
            $parsed -ge 1 -and $parsed -le 86400) { $idleLimit = $parsed }
        $cliName = if ($Mode -eq 'gpt') { 'Codex' } else { 'Claude' }
        $lastOutput = [DateTime]::UtcNow

        # Read both pipes while writing so a full pipe cannot stall the child.
        while ($send -or $stdout -or $stderr -or ($nativeProc -and !$nativeProc.HasExited) -or ($process -and !$process.HasExited)) {
            if ($interactive) {
                while ([Console]::KeyAvailable) {
                    if (Test-DuoInterrupt ([Console]::ReadKey($true))) {
                        $Turn.Failed = $true
                        Write-Host 'Ответ прерван.' -ForegroundColor DarkGray
                        return
                    }
                }
            }

            if ($send -and $send.IsCompleted) {
                # The child can exit before it reads stdin. Its diagnostics are on stdout/stderr.
                $send = $null
                $inputStream.Close()
            }

            if (([DateTime]::UtcNow - $lastOutput).TotalSeconds -gt $idleLimit) {
                $span = if ($idleLimit % 60 -eq 0) { "$($idleLimit / 60) мин." } else { "$idleLimit с" }
                Write-DuoError $Turn "$cliName молчит больше $span — ход остановлен."
                return
            }

            if ($stdout -and $stdout.IsCompleted) {
                $line = $stdout.GetAwaiter().GetResult()
                $stdout = $null
                $lastOutput = [DateTime]::UtcNow
                if ($null -ne $line) {
                    $stdout = $stdoutReader.ReadLineAsync()
                    if ($line -match '^\s*\{') {
                        try { $event = ConvertFrom-Json -InputObject $line -ErrorAction Stop }
                        catch { $event = $null }
                        if ($event) {
                            if ($Mode -eq 'gpt') { Read-GptEvent $Turn $event }
                            else { Read-ClaudeEvent $Turn $event }
                        }
                    }
                }
            }

            if ($stderr -and $stderr.IsCompleted) {
                $line = $stderr.GetAwaiter().GetResult()
                $stderr = $null
                $lastOutput = [DateTime]::UtcNow
                if ($null -ne $line) {
                    $stderr = $stderrReader.ReadLineAsync()
                    if ($waitingForShim -and $line.Trim() -ceq $ready) {
                        $waitingForShim = $false
                        $send = $inputStream.WriteAsync($bytes, 0, $bytes.Length)
                    } elseif (!$diagnostic -and $line.Trim() -and $line -notmatch 'unrecognized configuration setting') {
                        $diagnostic = $line.Trim()
                    }
                }
            }

            if (!(($stdout -and $stdout.IsCompleted) -or ($stderr -and $stderr.IsCompleted))) {
                Start-Sleep -Milliseconds 15
            }
        }

        $finished = $true
        $exitCode = if ($nativeProc) { $nativeProc.ExitCode } else { $process.ExitCode }
        if ($exitCode -ne 0 -and !$Turn.Failed) {
            $message = "$($Command.Name) завершился с кодом $exitCode."
            if ($diagnostic) { $message += " $diagnostic" }
            Write-DuoError $Turn $message
        }
    } finally {
        try {
            if (($nativeProc -or $process) -and !$finished) {
                if (!$assigned -or ![DuoCli.NativeJob]::TerminateJobObject($job, 1)) {
                    if ($nativeProc) {
                        try { & "$env:SystemRoot\System32\taskkill.exe" /pid $nativeProc.Pid /t /f *> $null } catch {}
                        if (!$nativeProc.HasExited) { $nativeProc.Kill() }
                    } elseif ($process) {
                        Stop-DuoProcess $process
                    }
                }
            }
        } finally {
            if ($nativeProc) { $nativeProc.Dispose() }
            if ($process) { $process.Dispose() }
            if ($job) { $job.Dispose() }
        }
    }
}

$batch = $PSBoundParameters.ContainsKey('Script')
$scriptLines = New-Object 'System.Collections.Generic.Queue[string]'
foreach ($line in $Script) { $scriptLines.Enqueue($line) }
$interactive = !$batch -and ![Console]::IsInputRedirected
$utf8 = New-Object Text.UTF8Encoding($false)
$oldInputEncoding = [Console]::InputEncoding
$oldOutputEncoding = [Console]::OutputEncoding
$history = New-Object 'System.Collections.Generic.List[object]'
$seen = @{ gpt = 0; claude = 0 }
$sessions = @{ gpt = $null; claude = $null }
$mode = 'gpt'
$trust = $false

try {
    [Console]::InputEncoding = $utf8
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
    if ($interactive) {
        $oldControlC = [Console]::TreatControlCAsInput
        [Console]::TreatControlCAsInput = $true
    }

    Write-Host '«Дуэт» · Поболтать — GPT (только чтение) · Сделать — Claude Code · Оба через прокси терминала · /help'
    :repl while ($true) {
        if ($mode -eq 'gpt') { $promptLabel = 'GPT › '; $color = 'Cyan' }
        else { $promptLabel = 'Claude › '; $color = 'Yellow' }

        $messageLines = New-Object 'System.Collections.Generic.List[string]'
        $line = Read-DuoLine $promptLabel $color $false
        while ($null -ne $line -and $line.EndsWith(' \')) {
            $messageLines.Add($line.Substring(0, $line.Length - 2))
            $line = Read-DuoLine '  › ' $color $true
        }
        if ($null -eq $line) { break }
        if ($line -eq [string][char]3) { continue }
        if (!$messageLines.Count) {
            $command = $line.Trim()
            if ($command -eq '/exit') { break }
            # exact case: «/TRUST» in a pasted text must not turn on bypassPermissions
            switch -Regex -CaseSensitive ($command) {
                '^/(gpt|chat)$' { $mode = 'gpt'; continue repl }
                '^/(claude|do)$' { $mode = 'claude'; continue repl }
                '^/clear$' {
                    $history.Clear()
                    $seen = @{ gpt = 0; claude = 0 }
                    $sessions = @{ gpt = $null; claude = $null }
                    $trust = $false
                    Write-Host 'Начат новый разговор. Доверие (/trust) тоже сброшено.'
                    continue repl
                }
                '^/trust$' {
                    $trust = $true
                    Write-Host 'Внимание! Claude может менять файлы и запускать команды без подтверждения (bypassPermissions). Выключить: /trust off.' -ForegroundColor Yellow
                    continue repl
                }
                '^/trust\s+off$' {
                    $trust = $false
                    Write-Host 'Доверие отключено. Claude снова работает в режиме acceptEdits.'
                    continue repl
                }
                '^/help$' {
                    Write-Host @'
/gpt или /chat      Поболтать с GPT в режиме только чтения.
/claude или /do     Поручить задачу Claude Code.
/clear              Начать новый разговор для обоих (и выключить /trust).
/trust              Разрешить Claude работать без подтверждений до выхода, /clear или /trust off.
/trust off          Вернуть режим acceptEdits.
/exit               Выйти. На пустой строке можно нажать Ctrl+C.
Пробел и \ в конце строки продолжают сообщение на следующей строке.
Ctrl+C во время ответа прерывает текущий ответ.
'@
                    continue repl
                }
            }
            # our command typed in another case: say so instead of sending it as a message
            if ($command -imatch '^/(gpt|chat|claude|do|clear|trust|help|exit)(\s|$)') {
                Write-Host "Команды пишутся маленькими буквами: $($command.ToLowerInvariant()). Сообщение не отправлено." -ForegroundColor DarkGray
                continue
            }
        }
        $messageLines.Add($line)
        $message = $messageLines -join "`n"
        if ([string]::IsNullOrWhiteSpace($message)) { continue }

        $sessionId = $sessions[$mode]
        if ($mode -eq 'gpt') {
            $cli = 'codex'
            $cliArguments = @('exec', '--json', '--skip-git-repo-check', '-s', 'read-only')
            if ($sessionId) { $cliArguments += @('resume', $sessionId) }
            $cliArguments += '-'
        } else {
            $cli = 'claude'
            $permission = 'acceptEdits'
            if ($trust) { $permission = 'bypassPermissions' }
            $cliArguments = @('-p', '--output-format', 'stream-json', '--verbose', '--permission-mode', $permission)
            if ($sessionId) { $cliArguments += @('--resume', $sessionId) }
        }
        $executable = Get-Command $cli -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (!$executable) {
            if ($mode -eq 'gpt') {
                Write-Host 'Codex не найден в PATH. Установите Codex CLI (npm install -g @openai/codex) и войдите через codex login.' -ForegroundColor Red
            } else {
                Write-Host 'Claude не найден в PATH. Установите Claude Code (npm install -g @anthropic-ai/claude-code), запустите claude и выполните /login.' -ForegroundColor Red
            }
            continue
        }

        $prompt = (Get-DuoContext $mode) + $message
        $history.Add(@{ who = 'user'; to = $mode; text = $message; actions = @() })
        $turn = @{
            SessionId = $null; Failed = $false; Ended = $false
            Text = New-Object 'System.Collections.Generic.List[string]'
            Actions = New-Object 'System.Collections.Generic.List[string]'
        }
        try { Invoke-DuoProcess $executable $cliArguments $prompt $mode $turn }
        catch { Write-DuoError $turn "Не удалось выполнить $cli. $($_.Exception.Message)" }
        # Only pass IDs that are safe as a single native argument.
        if ($turn.SessionId -cmatch '\A[A-Za-z0-9_-]+\z') {
            $sessions[$mode] = $turn.SessionId
        }
        if ($turn.Text.Count -or $turn.Actions.Count) {
            $history.Add(@{ who = $mode; text = ($turn.Text -join "`n"); actions = $turn.Actions.ToArray() })
        }
        if (!$turn.Failed) { $seen[$mode] = $history.Count }
    }
} finally {
    if ($interactive -and $null -ne $oldControlC) {
        [Console]::TreatControlCAsInput = $oldControlC
    }
    [Console]::InputEncoding = $oldInputEncoding
    [Console]::OutputEncoding = $oldOutputEncoding
}
