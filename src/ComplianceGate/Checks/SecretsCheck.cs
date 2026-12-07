using System.Text.RegularExpressions;
using System.Text.Json;
using ComplianceGate.Models;

namespace ComplianceGate.Checks;

/// <summary>Checks for exposed credentials, unsafe local secret files, and secret logging.</summary>
public sealed class SecretsCheck : IComplianceCheck
{
    private static readonly Regex Assignment = new(@"(?i)(?:api[_-]?key|secret|password|connectionstring|access[_-]?token)[\w-]*[""']?\s*[:=]\s*[""'](?<value>[^""']+)[""']", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex ProviderKey = new(@"(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex Logging = new(@"(?i)(?:Console\.Write(?:Line)?|_logger\.|logger\.|print\s*\(|console\.log\s*\().*(?:api[_-]?key|password|authorization|os\.environ|process\.env|\btoken\b)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files)
    {
        var ignore = files.FirstOrDefault(f => f.RelativePath == ".gitignore")?.Content ?? "";
        if (!IsIgnored(ignore, ".env") || !IsIgnored(ignore, "appsettings.Local.json"))
            yield return New("SEC-002", ".gitignore", 1, "Local secret files are not excluded by the target's .gitignore.");
        foreach (var file in files)
        {
            var name = Path.GetFileName(file.RelativePath);
            if (name.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
                (name.Equals("appsettings.Local.json", StringComparison.OrdinalIgnoreCase) && ContainsLocalSecret(file.Content)))
                yield return New("SEC-002", file.RelativePath, 1, "Local secret configuration is present in the target.");
            var lines = file.Content.Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                if (ProviderKey.IsMatch(line) || Assignment.Matches(line).Any(match => !Placeholder(match.Groups["value"].Value)))
                    yield return New("SEC-001", file.RelativePath, i + 1, "A credential-like literal was found.");
                if (Logging.IsMatch(line)) yield return New("SEC-003", file.RelativePath, i + 1, "A log statement may expose credentials.");
            }
        }
    }

    private static bool ContainsLocalSecret(string content)
    {
        try
        {
            using var json = JsonDocument.Parse(content);
            return HasSecret(json.RootElement);
        }
        catch (JsonException) { return true; }
    }

    private static bool HasSecret(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Array) return element.EnumerateArray().Any(HasSecret);
        if (element.ValueKind != JsonValueKind.Object) return false;
        foreach (var property in element.EnumerateObject())
        {
            if (Regex.IsMatch(property.Name, @"(?i)api[_-]?key|secret|password|token|connectionstring", RegexOptions.None, TimeSpan.FromSeconds(1)) &&
                property.Value.ValueKind == JsonValueKind.String && !Placeholder(property.Value.GetString() ?? "")) return true;
            if (HasSecret(property.Value)) return true;
        }
        return false;
    }

    private static bool IsIgnored(string content, string filename)
    {
        var ignored = false;
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var negate = line.StartsWith('!');
            var pattern = (negate ? line[1..] : line).TrimStart('/');
            var expression = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            if (Regex.IsMatch(filename, expression, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1))) ignored = !negate;
        }
        return ignored;
    }

    private static bool Placeholder(string value) => string.IsNullOrWhiteSpace(value) || value.StartsWith('<') || value.StartsWith("${") || value.StartsWith("YOUR_", StringComparison.OrdinalIgnoreCase) || value.Contains("placeholder", StringComparison.OrdinalIgnoreCase);
    private static Finding New(string id, string file, int line, string message) => new(id, "secrets", Severity.High, Routing.AutoBlock, file, line, message, "Remove secrets from source and logs; use ignored local configuration.");
}
