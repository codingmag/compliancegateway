using System.Diagnostics;
using System.Globalization;
using ComplianceGate.Checks;
using ComplianceGate.Models;
using ComplianceGate.Reporting;

if (args.Length < 2 || args[0] != "check" || args[1].StartsWith('-'))
    return Usage();
var strict = false;
var format = "text";
var judge = false;
for (var index = 2; index < args.Length; index++)
{
    if (args[index] == "--strict" && !strict) strict = true;
    else if (args[index] == "--llm-judge" && !judge) judge = true;
    else if (args[index] == "--format" && index + 1 < args.Length && args[index + 1] is "text" or "json")
        format = args[++index];
    else return Usage();
}
try
{
    var files = TargetFiles.Read(args[1]);
    IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck(), new LlmSafetyCheck(), new ObservabilityCheck(), new ManifestCheck()];
    var findings = checks.SelectMany(check => check.Check(files)).ToList();
    if (judge)
    {
        try
        {
            var baseDirectory = AppContext.BaseDirectory;
            var projectDirectory = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", ".."));
            var configDirectory = System.IO.File.Exists(Path.Combine(projectDirectory, "ComplianceGate.csproj")) ? projectDirectory : baseDirectory;
            using var defaults = ReadSettings(Path.Combine(configDirectory, "appsettings.json"));
            using var local = ReadSettings(Path.Combine(configDirectory, "appsettings.Local.json"));
            string? Get(string name) => GetSetting(local, name) ?? GetSetting(defaults, name);
            var key = Environment.GetEnvironmentVariable("COMPLIANCE_LLM_API_KEY") ?? GetSetting(local, "ApiKey");
            if (string.IsNullOrWhiteSpace(key))
                Console.Error.WriteLine("LLM judge skipped: configure ComplianceLlm:ApiKey in appsettings.Local.json or COMPLIANCE_LLM_API_KEY to enable semantic review.");
            else
            {
                var modelOverride = Environment.GetEnvironmentVariable("COMPLIANCE_LLM_MODEL");
                var model = string.IsNullOrWhiteSpace(modelOverride) ? Get("Model") ?? "gpt-4.1-mini" : modelOverride;
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(model.StartsWith("gpt-6", StringComparison.OrdinalIgnoreCase) ? 60 : 15) };
                var stopwatch = Stopwatch.StartNew();
                var result = await LlmJudgeCheck.CheckAsync(files, new JudgeSettings(key, Get("BaseUrl") ?? "https://api.openai.com/v1", model), http);
                findings.AddRange(result.Findings);
                Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture,
                    $"LLM judge completed (elapsed_ms={stopwatch.ElapsedMilliseconds}, input_tokens={result.InputTokens?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}, completion_tokens={result.CompletionTokens?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})."));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or HttpRequestException or System.Text.Json.JsonException or TaskCanceledException or InvalidOperationException or ArgumentException or KeyNotFoundException or IndexOutOfRangeException or TimeoutException)
        {
            var reason = exception is System.Text.Json.JsonException json && json.Message is "Invalid judge response JSON or schema." or "Invalid judge response." or "Invalid judge finding." or "Judge response exceeds size limit." or "Judge response truncated." ? json.Message : exception.GetType().Name;
            if (exception is HttpRequestException { StatusCode: not null } httpError)
                reason = "HTTP " + (int)httpError.StatusCode.Value;
            Console.Error.WriteLine("LLM judge unavailable: " + reason + "; deterministic findings follow.");
        }
    }
    var report = new ScanReport(findings, strict);
    ConsoleReporter.Write(report, format, Console.Out);
    return report.ExitCode;
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or HttpRequestException or System.Text.Json.JsonException or TaskCanceledException)
{
    Console.Error.WriteLine("Scan failed: " + (exception is HttpRequestException or System.Text.Json.JsonException or TaskCanceledException ? "Judge or configuration error." : exception.Message));
    return 1;
}

static int Usage()
{
    Console.Error.WriteLine("Usage: ComplianceGate check <target-dir> [--strict] [--llm-judge] [--format text|json]");
    return 1;
}

static System.Text.Json.JsonDocument? ReadSettings(string path) => System.IO.File.Exists(path) ? System.Text.Json.JsonDocument.Parse(System.IO.File.ReadAllText(path)) : null;

static string? GetSetting(System.Text.Json.JsonDocument? document, string name)
{
    if (document is not null && document.RootElement.TryGetProperty("ComplianceLlm", out var section) && section.ValueKind == System.Text.Json.JsonValueKind.Object &&
        section.TryGetProperty(name, out var value) && value.ValueKind == System.Text.Json.JsonValueKind.String)
        return value.GetString();
    return null;
}
