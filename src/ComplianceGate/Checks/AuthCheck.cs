using System.Text.RegularExpressions;
using ComplianceGate.Models;

namespace ComplianceGate.Checks;

/// <summary>Checks routes and configuration for missing or weak authentication and unsafe CORS settings.</summary>
public sealed class AuthCheck : IComplianceCheck
{
    private static readonly Regex Route = new(@"(?i)(?:Map(?:Post|Put|Delete|Get)\s*\(\s*|@\w+\.(?:post|put|delete|get|route)\s*\(\s*|\bapp\.(?:post|put|delete|get)\s*\(\s*)[""'](?<path>[^""']+)[""']|\[Http(?:Post|Put|Delete|Get)(?:\(|\])", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex Guard = new(@"(?i)UseAuthentication|RequireAuthorization\s*\(|\[Authorize|BasicAuth|Depends\s*\(|@login_required|(?:auth|authenticate)\s*[,)]|UseMiddleware\s*<\s*BasicAuth", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex Weak = new(@"(?i)(?:password|passwd|pwd)\s*(?:==|=|:)\s*[""'](?:admin|admin123|password123)[""']|ValidateIssuerSigningKey\s*=\s*false|verify_signature\s*[=:]\s*False", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex PlainCompare = new(@"(?i)(?:\bpassword\b|\bpasswd\b|\bpwd\b)\s*==|==\s*(?:\bpassword\b|\bpasswd\b|\bpwd\b)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    public IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files)
    {
        var all = string.Join('\n', files.Select(f => f.Content));
        var cors = Regex.IsMatch(all, @"(?i)(AllowAnyOrigin|allow_origins\s*=\s*\[?\s*[""']\*[""']|origins\s*=\s*[""']\*[""'])", RegexOptions.None, TimeSpan.FromSeconds(1)) && Regex.IsMatch(all, @"(?i)AllowCredentials|allow_credentials\s*=\s*true|credentials\s*[:=]\s*true", RegexOptions.None, TimeSpan.FromSeconds(1));
        foreach (var file in files)
        {
            var lines = file.Content.Split('\n');
            var activeLines = lines.Where(line => !line.TrimStart().StartsWith("#") && !line.TrimStart().StartsWith("//"));
            var active = string.Join('\n', activeLines);
            var guardedFile = Regex.IsMatch(active, @"(?i)UseAuthentication\s*\(|UseMiddleware\s*<\s*BasicAuth|app\.add_middleware\s*\([^\n]*auth|app\.use\s*\(\s*(?:auth|authenticate)\b", RegexOptions.None, TimeSpan.FromSeconds(1));
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                var route = Route.Match(line);
                var nextRoute = i + 1;
                while (nextRoute < lines.Length && nextRoute <= i + 5 && !Route.IsMatch(lines[nextRoute])) nextRoute++;
                var start = i > 0 && (lines[i - 1].TrimStart().StartsWith("[Authorize", StringComparison.OrdinalIgnoreCase) || lines[i - 1].TrimStart().StartsWith("@login_required", StringComparison.OrdinalIgnoreCase)) ? i - 1 : i;
                var routeGuard = Guard.IsMatch(string.Join('\n', lines[start..nextRoute].Where(candidate => !candidate.TrimStart().StartsWith("#") && !candidate.TrimStart().StartsWith("//"))));
                if (route.Success && !guardedFile && !routeGuard && route.Groups["path"].Value is not ("/health" or "/healthz" or "/ready"))
                    yield return New("AUTH-001", file.RelativePath, i + 1, Routing.AutoBlock, "A route has no visible authentication guard.");
                if (Weak.IsMatch(line)) yield return New("AUTH-002", file.RelativePath, i + 1, Routing.AutoBlock, "Weak credentials or disabled signature validation detected.");
                if (PlainCompare.IsMatch(line) || (cors && Regex.IsMatch(line, @"(?i)AllowAnyOrigin|allow_origins|origins\s*=", RegexOptions.None, TimeSpan.FromSeconds(1))))
                    yield return New("AUTH-003", file.RelativePath, i + 1, Routing.AutoWarn, "Potentially unsafe credential comparison or credentialed wildcard CORS.");
            }
        }
    }
    private static Finding New(string id, string file, int line, Routing routing, string message) => new(id, "auth", Severity.High, routing, file, line, message, "Enforce authentication and use safe credential handling.");
}
