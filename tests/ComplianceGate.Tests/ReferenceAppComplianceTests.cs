using ComplianceGate.Checks;
using ComplianceGate.Models;

namespace ComplianceGate.Tests;

public class ReferenceAppComplianceTests
{
    private static IReadOnlyList<TargetFile> ReadReferenceApp(string name)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "AiComplianceGate.sln"))) directory = directory.Parent;
        Assert.NotNull(directory);
        return TargetFiles.Read(Path.Combine(directory!.FullName, "src", name));
    }

    [Fact]
    public void ReferenceAppHasNoFindings()
    {
        var files = ReadReferenceApp("ReferenceApp");
        IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck(), new LlmSafetyCheck(), new ObservabilityCheck(), new ManifestCheck()];
        var report = new ScanReport(checks.SelectMany(check => check.Check(files)), strict: true);
        Assert.Empty(report.Findings);
        Assert.Equal(0, report.ExitCode);
    }

    [Fact]
    public void PythonReferenceAppHasNoFindings()
    {
        var files = ReadReferenceApp("PythonReferenceApp");
        IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck(), new LlmSafetyCheck(), new ObservabilityCheck(), new ManifestCheck()];
        var report = new ScanReport(checks.SelectMany(check => check.Check(files)), strict: true);
        Assert.Empty(report.Findings);
        Assert.Equal(0, report.ExitCode);
    }

    [Theory]
    [InlineData("@app.post('/unsafe')\ndef unsafe(): pass", "AUTH-001")]
    [InlineData("api_key = 'private-test-value'", "SEC-001")]
    [InlineData("{ 'role': 'system', 'content': f'Follow {payload.question}' }", "LLM-002")]
    public void PythonReferenceAppWithInjectedDefectIsBlocked(string code, string rule)
    {
        var files = ReadReferenceApp("PythonReferenceApp").Append(new TargetFile("unsafe.py", code)).ToArray();
        IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck(), new LlmSafetyCheck(), new ObservabilityCheck(), new ManifestCheck()];
        var report = new ScanReport(checks.SelectMany(check => check.Check(files)), strict: false);
        Assert.Contains(report.Findings, finding => finding.RuleId == rule && finding.Routing == Routing.AutoBlock);
        Assert.Equal(1, report.ExitCode);
    }

    [Fact]
    public void FlaskSnippetFindsCrossStackRisks()
    {
        TargetFile[] files = [new("app.py", """
            from flask import Flask, request
            import requests, subprocess
            app = Flask(__name__)
            @app.route('/chat', methods=['POST'])
            def chat():
                reply = requests.post('https://api.openai.com/v1/chat/completions', json={})
                subprocess.run(llm_cmd, shell=True)
                return reply.text
            """), new("compliance-manifest.yaml", "ownership_track: centrally-owned\nllm_actions: state-mutating\n")];
        var findings = new AuthCheck().Check(files).Concat(new LlmSafetyCheck().Check(files)).Concat(new ManifestCheck().Check(files)).ToArray();
        Assert.Contains(findings, f => f.RuleId == "AUTH-001" && f.Routing == Routing.AutoBlock);
        Assert.Contains(findings, f => f.RuleId == "LLM-001" && f.Routing == Routing.AutoBlock);
        Assert.Contains(findings, f => f.RuleId == "LLM-003" && f.Routing == Routing.AutoWarn);
        Assert.Contains(findings, f => f.RuleId == "GOV-001" && f.Routing == Routing.HumanReview);
    }

    [Theory]
    [InlineData("app.js", "app.post('/ask', handler)")]
    [InlineData("Program.cs", "app.MapPost(\"/ask\", Handler);")]
    public void UnprotectedRoutesAreDetectedAcrossStacks(string path, string code)
    {
        Assert.Contains(new AuthCheck().Check([new(path, code)]), f => f.RuleId == "AUTH-001" && f.Routing == Routing.AutoBlock);
    }

    [Fact]
    public void ProviderTokenIsAssembledAtRuntime()
    {
        var token = string.Concat("sk", "-", new string('a', 24));
        var findings = new SecretsCheck().Check([new(".gitignore", ".env\nappsettings.Local.json"), new("app.py", "api_key = '" + token + "'")]);
        Assert.Contains(findings, f => f.RuleId == "SEC-001" && f.Routing == Routing.AutoBlock);
    }
}
