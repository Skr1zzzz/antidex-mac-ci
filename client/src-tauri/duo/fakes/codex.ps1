$call = & "$PSScriptRoot\record-call.ps1" codex

Write-Output 'unrecognized configuration setting: fake'
@{ type = 'error'; message = 'unrecognized configuration setting: fake JSON' } | ConvertTo-Json -Compress
@{ type = 'thread.started'; thread_id = 'gpt-test-thread' } | ConvertTo-Json -Compress
@{ type = 'item.completed'; item = @{ type = 'reasoning'; text = 'Скрытое рассуждение' } } |
    ConvertTo-Json -Compress
@{ type = 'item.completed'; item = @{ type = 'agent_message'; text = "Ответ GPT $call — ёж" } } |
    ConvertTo-Json -Compress
if ($call -eq 4) {
    @{ type = 'item.completed'; item = @{ type = 'agent_message'; text = 'О сообщении unrecognized configuration setting' } } |
        ConvertTo-Json -Compress
}
@{ type = 'item.completed'; item = @{ type = 'command_execution'; command = "Get-Item .`nСкрытая вторая строка" } } |
    ConvertTo-Json -Compress
@{ type = 'item.completed'; item = @{ type = 'file_change'; changes = @(@{ path = 'первый.txt' }, @{ path = 'второй.txt' }) } } |
    ConvertTo-Json -Compress -Depth 5
@{ type = 'turn.completed' } | ConvertTo-Json -Compress
