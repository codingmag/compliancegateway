using ComplianceGate.Checks;
using ComplianceGate.Models;

namespace ComplianceGate.Tests;

public class CheckerRulesTests
{
    private static readonly TargetFile Ignore = new(".gitignore", ".env\nappsettings.Local.json\n");

    [Theory]
    [InlineData("appsettings.json", "{\"Llm\": {\"ApiKey\": \"actual-local-test-secret\"}}", "SEC-001")]
    [InlineData("app.py", "print(request.headers.get('Authorization'))", "SEC-003")]
    [InlineData("app.py", "password = 'admin123'", "AUTH-002")]
    [InlineData("app.js", "if (password == supplied) {}", "AUTH-003")]
    [InlineData("app.py", "@app.post('/ask')", "AUTH-001")]
    [InlineData("app.js", "app.post('/ask', handler)", "AUTH-001")]
    [InlineData("app.cs", "app.MapPost(\"/ask\", Handler);", "AUTH-001")]
    public void DetectsSpecifiedPatterns(string path, string content, string rule)
    {
        TargetFile[] files = [Ignore, new(path, content)];
        var findings = new SecretsCheck().Check(files).Concat(new AuthCheck().Check(files)).ToArray();
        Assert.Contains(findings, finding => finding.RuleId == rule && finding.File == path && finding.Line == 1);
    }

    [Fact]
    public void EmptyKeyAndHealthAreClean()
    {
        TargetFile[] files = [Ignore, new("appsettings.json", "{\"Llm\":{\"ApiKey\":\"\"}}"), new("app.py", "@app.get('/health')")];
        Assert.Empty(new SecretsCheck().Check(files));
        Assert.Empty(new AuthCheck().Check(files));
    }

    [Fact]
    public void SecretFileAndMissingIgnoreBlock()
    {
        var findings = new SecretsCheck().Check([new(".env", "PASSWORD=value")]).ToArray();
        Assert.Contains(findings, finding => finding.RuleId == "SEC-002" && finding.File == ".env");
        Assert.Contains(findings, finding => finding.RuleId == "SEC-002" && finding.File == ".gitignore");
    }

    [Fact]
    public void StrictModePromotesAuthWarning()
    {
        var findings = new AuthCheck().Check([new("app.py", "if password == supplied: pass")]);
        Assert.Equal(0, new ScanReport(findings, false).ExitCode);
        Assert.Equal(1, new ScanReport(findings, true).ExitCode);
    }
    [Fact]
    public void CommentAndUnrelatedFileCannotAuthorizeRoute()
    {
        TargetFile[] files = [new("app.py", "# Depends(auth)\n@app.post('/ask')"), new("other.py", "Depends(auth)")];
        Assert.Contains(new AuthCheck().Check(files), finding => finding.RuleId == "AUTH-001");
    }

    [Theory]
    [InlineData("# .env\n# appsettings.Local.json")]
    [InlineData(".env\n!.env\nappsettings.Local.json")]
    public void IneffectiveIgnoreRulesBlock(string text)
    {
        Assert.Contains(new SecretsCheck().Check([new(".gitignore", text)]), finding => finding.RuleId == "SEC-002");
    }

    [Theory]
    [InlineData("app.cs", "app.MapPost(\"/ask\", Handler).RequireAuthorization();")]
    [InlineData("app.py", "@login_required\n@app.route('/ask', methods=['POST'])")]
    [InlineData("app.js", "app.post('/ask', auth, handler)")]
    public void GuardedRoutesAreNotFlagged(string path, string content)
    {
        Assert.DoesNotContain(new AuthCheck().Check([new(path, content)]), finding => finding.RuleId == "AUTH-001");
    }

    [Theory]
    [InlineData("{\"Llm\":{\"ApiKey\":\"\"}}", false)]
    [InlineData("{\"Llm\":{\"ApiKey\":\"private-test-value\"}}", true)]
    [InlineData("not json", true)]
    public void LocalSettingsBlockWhenSecretsArePresentOrInvalid(string content, bool expected)
    {
        var findings = new SecretsCheck().Check([Ignore, new("appsettings.Local.json", content)]);
        Assert.Equal(expected, findings.Any(finding => finding.RuleId == "SEC-002"));
    }

}
