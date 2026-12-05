using System.Text.Json;
using System.Text.Json.Serialization;
using ComplianceGate.Models;

namespace ComplianceGate.Reporting;

public static class ConsoleReporter
{
    public static void Write(ScanReport report, string format, TextWriter output)
    {
        if (format == "json")
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            options.Converters.Add(new JsonStringEnumConverter());
            output.WriteLine(JsonSerializer.Serialize(new { report.Strict, report.ExitCode, report.Findings, Notice = "Secrets and authentication checks only; additional checks are planned." }, options));
            return;
        }
        output.WriteLine("Secrets and authentication checks only; additional checks are planned.");
        foreach (var group in report.Findings.GroupBy(f => f.Routing).OrderBy(g => g.Key))
        {
            output.WriteLine(group.Key + ":");
            foreach (var f in group)
                output.WriteLine($"  {f.RuleId} [{f.Category}/{f.Severity}] {f.File}:{f.Line} {f.Message} Remediation: {f.Remediation}");
        }
        output.WriteLine($"Exit code: {report.ExitCode}");
    }
}
