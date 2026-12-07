using ComplianceGate.Models;

namespace ComplianceGate.Checks;

/// <summary>Checks the compliance manifest for required information and risk indicators needing review.</summary>
public sealed class ManifestCheck : IComplianceCheck
{
    public IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files)
    {
        var manifest = files.FirstOrDefault(f => f.RelativePath == "compliance-manifest.yaml");
        if (manifest is null)
        {
            yield return New(Routing.AutoWarn, "Missing compliance manifest.");
            yield break;
        }
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in manifest.Content.Split('\n'))
        {
            var parts = line.Split(':', 2);
            if (parts.Length != 2) continue;
            var key = parts[0].Trim();
            var raw = parts[1].Trim();
            var value = (raw.StartsWith('\"') || raw.StartsWith('\'') ? raw.Trim('\"', '\'') : raw.Split('#')[0].Trim()).ToLowerInvariant();
            values[key] = value;
            if ((key == "ownership_track" && value == "centrally-owned") || (key == "data_classification" && value is "confidential" or "restricted") ||
                (key == "llm_actions" && value == "state-mutating") || (key == "external_data_ingestion" && value == "true"))
                yield return New(Routing.HumanReview, "Manifest declares an elevated-risk setting.");
        }
        string[] required = ["app_name", "ownership_track", "owner_team", "alert_channel", "feedback_channel", "data_classification", "llm_actions", "external_data_ingestion"];
        if (required.Any(key => !values.TryGetValue(key, out var value) || string.IsNullOrWhiteSpace(value)) ||
            !values.TryGetValue("ownership_track", out var track) || track is not ("team-owned" or "centrally-owned") ||
            !values.TryGetValue("data_classification", out var classification) || classification is not ("public" or "internal" or "confidential" or "restricted") ||
            !values.TryGetValue("llm_actions", out var actions) || actions is not ("read-only" or "state-mutating") ||
            !values.TryGetValue("external_data_ingestion", out var ingestion) || ingestion is not ("true" or "false"))
            yield return New(Routing.AutoWarn, "Compliance manifest is incomplete or invalid.");
    }
    private static Finding New(Routing routing, string message) => new("GOV-001", "governance", Severity.Medium, routing, "compliance-manifest.yaml", 1, message, "Document ownership and obtain appropriate review.");
}
