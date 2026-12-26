$call = & "$PSScriptRoot\record-call.ps1" claude

if ($call -eq 1) {
    @{ type = 'system'; subtype = 'init'; session_id = 'claude-test-session' } | ConvertTo-Json -Compress
}
@{
    type = 'assistant'
    parent_tool_use_id = 'child-tool'
    message = @{ content = @(@{ type = 'text'; text = 'Скрытый ответ субагента' }) }
} | ConvertTo-Json -Compress -Depth 5
@{
    type = 'assistant'
    parent_tool_use_id = $null
    message = @{ content = @(
        @{ type = 'text'; text = "Ответ Claude $call — проверено" }
        @{ type = 'tool_use'; name = 'Edit'; input = @{ file_path = 'отчёт.txt' } }
    ) }
} | ConvertTo-Json -Compress -Depth 5
@{ type = 'result'; is_error = $false; result = 'Дубликат ответа'; session_id = 'claude-test-session' } |
    ConvertTo-Json -Compress
