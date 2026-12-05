namespace ComplianceGate.Models;

public enum Severity { Critical, High, Medium, Low }
public enum Routing { AutoBlock, AutoWarn, HumanReview }

public sealed record Finding(string RuleId, string Category, Severity Severity, Routing Routing,
    string File, int Line, string Message, string Remediation);

public sealed class ScanReport
{
    public IReadOnlyList<Finding> Findings { get; }
    public bool Strict { get; }

    public ScanReport(IEnumerable<Finding> findings, bool strict)
    {
        Findings = findings.OrderBy(f => f.File, StringComparer.Ordinal)
            .ThenBy(f => f.Line).ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .ThenBy(f => f.Category, StringComparer.Ordinal).ThenBy(f => f.Severity)
            .ThenBy(f => f.Routing).ThenBy(f => f.Message, StringComparer.Ordinal)
            .ThenBy(f => f.Remediation, StringComparer.Ordinal).ToArray();
        Strict = strict;
    }

    public int ExitCode => Findings.Any(f => f.Routing == Routing.AutoBlock || (Strict && f.Routing == Routing.AutoWarn)) ? 1
        : Findings.Any(f => f.Routing == Routing.HumanReview) ? 2 : 0;
}
