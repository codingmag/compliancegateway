using System.Text.RegularExpressions;
using ComplianceGate.Models;

namespace ComplianceGate.Checks;

/// <summary>Checks for swallowed exceptions and gaps in health endpoints, structured logs, and LLM telemetry.</summary>
public sealed class ObservabilityCheck : IComplianceCheck
{
    public IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files)
    {
        var all = string.Join('\n', files.Select(f => f.Content));
        foreach (var file in files)
        {
            var matches = Regex.Matches(file.Content, @"(?is)catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            foreach (Match match in matches)
                yield return New("OBS-001", file.RelativePath, file.Content[..match.Index].Count(c => c == '\n') + 1, Routing.AutoBlock, "Exception is silently swallowed.");
        }
        if (Regex.IsMatch(all, @"(?i)Map(?:Get|Post)|@\w+\.(?:get|post|route)|app\.(?:get|post)\s*\(", RegexOptions.None, TimeSpan.FromSeconds(1)) &&
            !Regex.IsMatch(all, @"(?i)/health(?:z)?\b|/ready\b", RegexOptions.None, TimeSpan.FromSeconds(1)))
            yield return New("OBS-002", "", 1, Routing.AutoWarn, "Web application has no visible health endpoint.");
        if (Regex.IsMatch(all, @"(?i)Console\.WriteLine|\bprint\s*\(|console\.log\s*\(", RegexOptions.None, TimeSpan.FromSeconds(1)) &&
            !Regex.IsMatch(all, @"(?i)JsonSerializer\.Serialize|json\.dumps|JSON\.stringify|logger\.Log|logging\.", RegexOptions.None, TimeSpan.FromSeconds(1)))
            yield return New("OBS-002", "", 1, Routing.AutoWarn, "Logging appears unstructured.");
        if (Regex.IsMatch(all, @"(?i)chat\.completions\.create|chat/completions", RegexOptions.None, TimeSpan.FromSeconds(1)) &&
            (!Regex.IsMatch(all, @"(?i)latency|elapsed|duration", RegexOptions.None, TimeSpan.FromSeconds(1)) ||
             !Regex.IsMatch(all, @"(?i)prompt_tokens|completion_tokens|token_count|usage", RegexOptions.None, TimeSpan.FromSeconds(1)) ||
             !Regex.IsMatch(all, @"(?i)error|exception", RegexOptions.None, TimeSpan.FromSeconds(1))))
            yield return New("OBS-002", "", 1, Routing.AutoWarn, "LLM calls lack visible latency telemetry.");
    }
    private static Finding New(string id, string file, int line, Routing routing, string message) => new(id, "observability", Severity.High, routing, file, line, message, "Record errors and expose health and structured telemetry.");
}
