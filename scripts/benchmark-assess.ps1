param(
    [string]$RustUrl = "http://127.0.0.1:18000/api/v1/agent/assess",
    [string]$PythonUrl = "http://127.0.0.1:18001/api/v1/agent/assess",
    [int]$Requests = 100
)

Add-Type -AssemblyName System.Net.Http

$payload = @{
    events = @(
        @{
            schema_version = "1.2.0"
            evidence_status = "OBSERVED"
            analysis_version = "event-analysis-1"
            model_version = "pending"
            policy_version = "evidence-policy-1"
            session_id = "12345678-1234-1234-1234-123456789abc"
            tab_id = 1
            document_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            frame_id = 0
            parent_frame_id = -1
            event_seq = 1
            event_type = "DOCUMENT_STARTED"
            frame_origin = "https://example.test"
            trust = "ISOLATED_CONTENT_SCRIPT"
            timestamp_ms = 1
            received_ms = 2
            confidence = 1.0
        }
    )
} | ConvertTo-Json -Depth 8 -Compress

function Measure-Endpoint {
    param([string]$Url)

    $client = New-Object System.Net.Http.HttpClient
    $times = [double[]]::new($Requests)

    for ($i = 0; $i -lt 10; $i++) {
        [void]$client.PostAsync(
            $Url,
            (New-Object System.Net.Http.StringContent(
                $payload,
                [Text.Encoding]::UTF8,
                "application/json"
            ))
        ).Result
    }

    for ($i = 0; $i -lt $Requests; $i++) {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        [void]$client.PostAsync(
            $Url,
            (New-Object System.Net.Http.StringContent(
                $payload,
                [Text.Encoding]::UTF8,
                "application/json"
            ))
        ).Result
        $timer.Stop()
        $times[$i] = $timer.Elapsed.TotalMilliseconds
    }

    $sorted = $times | Sort-Object
    [pscustomobject]@{
        url = $Url
        requests = $Requests
        mean_ms = [Math]::Round(($times | Measure-Object -Average).Average, 2)
        p50_ms = [Math]::Round($sorted[[int][Math]::Ceiling($Requests * 0.50) - 1], 2)
        p95_ms = [Math]::Round($sorted[[int][Math]::Ceiling($Requests * 0.95) - 1], 2)
        p99_ms = [Math]::Round($sorted[[int][Math]::Ceiling($Requests * 0.99) - 1], 2)
        min_ms = [Math]::Round($sorted[0], 2)
        max_ms = [Math]::Round($sorted[-1], 2)
    }
}

[pscustomobject]@{
    rust = Measure-Endpoint -Url $RustUrl
    python = Measure-Endpoint -Url $PythonUrl
} | ConvertTo-Json -Depth 5
