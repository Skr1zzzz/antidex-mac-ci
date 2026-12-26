$ErrorActionPreference = 'Stop'

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Read-Call([string]$Name, [int]$Number) {
    Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $temp "$Name-$Number.json") | ConvertFrom-Json
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('duo-test-' + [guid]::NewGuid().ToString('N'))
$oldPath = $env:PATH
$oldLog = $env:DUO_FAKE_LOG

try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    Copy-Item -Path "$PSScriptRoot\fakes\*" -Destination $temp
    $env:PATH = "$temp;$oldPath"
    $env:DUO_FAKE_LOG = $temp

    $newest = 'Самая свежая реплика '
    $longText = 'я' * 1700
    $lines = @(
        'Привет, ёж! \', 'Вторая строка.', 'Уточнение для GPT.',
        '/do', 'Исправь отчёт.', '/trust', 'Проверь ещё раз.',
        '/chat', 'Что изменилось?', '/claude', '/trust off', 'Проверь вывод GPT.',
        '/clear', 'Новый разговор с Claude.',
        '/clear', '/gpt', 'Новый разговор с GPT.',
        ('Самая старая реплика ' + $longText),
        ('Длинная реплика два ' + $longText),
        ('Длинная реплика три ' + $longText),
        ($newest + $longText), '/claude', 'Учти последние реплики.', '/exit'
    )
    $output = (& "$PSScriptRoot\duo.ps1" -Script $lines 6>&1 | Out-String)

    $gpt1 = Read-Call codex 1
    $gpt2 = Read-Call codex 2
    $gpt3 = Read-Call codex 3
    $gpt4 = Read-Call codex 4
    $claude1 = Read-Call claude 1
    $claude2 = Read-Call claude 2
    $claude3 = Read-Call claude 3
    $claude4 = Read-Call claude 4
    $claude5 = Read-Call claude 5
    $gptArgs = 'exec --json --skip-git-repo-check -s read-only'
    $claudeArgs = '-p --output-format stream-json --verbose --permission-mode'

    Assert (($gpt1.arguments -join ' ') -ceq "$gptArgs -") 'Первый вызов Codex должен работать в режиме read-only.'
    Assert (($gpt2.arguments -join ' ') -ceq "$gptArgs resume gpt-test-thread -") 'Второй вызов Codex должен продолжить беседу, флаги идут перед resume.'
    Assert (($claude1.arguments -join ' ') -ceq "$claudeArgs acceptEdits") 'Первый вызов Claude должен использовать acceptEdits.'
    Assert (($claude2.arguments -join ' ') -ceq "$claudeArgs bypassPermissions --resume claude-test-session") 'После /trust Claude должен продолжить беседу с bypassPermissions.'
    Assert (($claude3.arguments -join ' ') -ceq "$claudeArgs acceptEdits --resume claude-test-session") 'После /trust off Claude должен вернуться к acceptEdits.'

    $claudeHeader = '[Контекст «Дуэта»: до этого в этом же чате пользователь обсуждал задачу с ChatGPT. Это вводные, не твои сообщения.]'
    $gptHeader = '[Контекст «Дуэта»: в этом же чате работает Claude Code — агент, который правит файлы и запускает команды. Вот что было после твоего прошлого ответа.]'
    Assert ($claude1.prompt.StartsWith($claudeHeader)) 'Claude должен получить заголовок контекста GPT.'
    Assert ($claude1.prompt.Contains('GPT: Ответ GPT 1 — ёж')) 'В контексте Claude должен быть ответ GPT.'
    Assert ($claude1.prompt.Contains('GPT сделал: команда: Get-Item .')) 'В контексте Claude должна быть команда GPT.'
    Assert ($claude1.prompt.Contains('GPT сделал: файлы: первый.txt, второй.txt')) 'В контексте Claude должны быть пути из события file_change.'
    Assert ($claude1.prompt.EndsWith("[Конец контекста]`n`nИсправь отчёт.")) 'Между контекстом и сообщением нужна пустая строка.'
    Assert ($claude2.prompt -ceq 'Проверь ещё раз.') 'Claude должен получать только новый контекст.'
    Assert ($gpt3.prompt.StartsWith($gptHeader)) 'GPT должен получить заголовок контекста Claude.'
    Assert ($gpt3.prompt.Contains('Пользователь (Claude): Исправь отчёт.')) 'В контексте GPT должна быть реплика пользователя.'
    Assert ($gpt3.prompt.Contains('Claude: Ответ Claude 1 — проверено')) 'В контексте GPT должен быть ответ Claude.'
    Assert ($gpt3.prompt.Contains('Claude сделал: Edit отчёт.txt')) 'В контексте GPT должно быть действие Claude.'
    Assert ($claude3.prompt.Contains('Ответ GPT 3') -and !$claude3.prompt.Contains('Ответ GPT 2')) 'При переключении должен передаваться только новый ответ GPT.'

    Assert ($gpt1.prompt -ceq "Привет, ёж!`nВторая строка.") 'Многострочный ввод и кириллица должны сохраниться в stdin.'
    Assert ($claude1.prompt.Contains("Пользователь (GPT): Привет, ёж!`nВторая строка.")) 'Многострочный ввод с кириллицей должен попасть в контекст.'
    Assert ($output.Contains('Ответ GPT 1 — ёж') -and $output.Contains('Ответ Claude 1 — проверено')) 'Ответы с кириллицей должны появиться в консоли.'
    Assert ($output.Contains('О сообщении unrecognized configuration setting')) 'Фильтр диагностики должен сохранять ответы, в которых обсуждается это сообщение.'
    Assert ($output.Contains('  · команда: Get-Item .') -and $output.Contains('  · Edit отчёт.txt')) 'Действия обоих CLI должны появиться в консоли.'
    Assert ($output.Contains('bypassPermissions')) 'При включении доверия должно появиться предупреждение.'
    foreach ($hidden in @($claudeHeader, $gptHeader, 'Дубликат ответа', 'Скрытое рассуждение',
            'Скрытый ответ субагента', 'Скрытая вторая строка', 'unrecognized configuration setting: fake')) {
        Assert (!$output.Contains($hidden)) "Строка не должна выводиться: $hidden"
    }

    Assert (($gpt4.arguments -join ' ') -ceq "$gptArgs -") 'После /clear Codex должен начать новую беседу.'
    Assert (($claude4.arguments -join ' ') -ceq "$claudeArgs acceptEdits") 'После /clear Claude должен начать новую беседу.'
    Assert ($gpt4.prompt -ceq 'Новый разговор с GPT.') 'После /clear у GPT не должно быть контекста.'
    Assert ($claude4.prompt -ceq 'Новый разговор с Claude.') 'После /clear у Claude не должно быть контекста.'
    $contextEnd = $claude5.prompt.IndexOf("[Конец контекста]`n`n")
    Assert ($contextEnd -ge 0 -and $contextEnd + '[Конец контекста]'.Length -le 6000) 'Контекст должен укладываться в 6000 символов.'
    Assert ($claude5.prompt.Contains($newest) -and !$claude5.prompt.Contains('Самая старая реплика')) 'При обрезке контекста должны сохраняться свежие реплики.'
    Assert (!$claude5.prompt.Contains($longText)) 'Длинную реплику в контексте нужно сократить.'

    Write-Host 'Все проверки «Дуэта» пройдены.'
} finally {
    $env:PATH = $oldPath
    $env:DUO_FAKE_LOG = $oldLog
    if (Test-Path -LiteralPath $temp -PathType Container) {
        Get-ChildItem -LiteralPath $temp -File | Remove-Item
        Remove-Item -LiteralPath $temp
    }
}
