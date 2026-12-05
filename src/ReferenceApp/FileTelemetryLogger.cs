using System.Text.Json;

public sealed class FileTelemetryLogger
{
    private readonly Lock sync = new();
    private readonly string path;

    public FileTelemetryLogger(IWebHostEnvironment environment)
    {
        path = Path.Combine(environment.ContentRootPath, "logs", "telemetry.jsonl");
    }

    public void Write(string requestId, string route, int statusCode, long latencyMs, string? model, int? promptTokens, int? completionTokens, string? subject, string? errorType = null)
    {
        var record = JsonSerializer.Serialize(new
        {
            timestamp_utc = DateTimeOffset.UtcNow,
            level = statusCode >= 500 ? "ERROR" : statusCode >= 400 || latencyMs > 5000 ? "WARN" : "INFO",
            request_id = requestId,
            route,
            status_code = statusCode,
            latency_ms = latencyMs,
            model,
            prompt_tokens = promptTokens,
            completion_tokens = completionTokens,
            auth_subject = subject is null ? null : "authenticated",
            error_type = errorType,
            message = errorType is null ? null : "Request failed"
        });
        lock (sync)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.AppendAllText(path, record + Environment.NewLine);
            Console.WriteLine(record);
        }
    }
}
