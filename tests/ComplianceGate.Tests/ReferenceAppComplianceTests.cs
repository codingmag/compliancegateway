using ComplianceGate.Checks;
using ComplianceGate.Models;

namespace ComplianceGate.Tests;

public class ReferenceAppComplianceTests
{
    [Fact]
    public void ReferenceAppHasNoFindings()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "AiComplianceGate.sln"))) directory = directory.Parent;
        Assert.NotNull(directory);
        var files = TargetFiles.Read(Path.Combine(directory!.FullName, "src", "ReferenceApp"));
        IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck(), new LlmSafetyCheck(), new ObservabilityCheck(), new ManifestCheck()];
        var report = new ScanReport(checks.SelectMany(check => check.Check(files)), strict: true);
        Assert.Empty(report.Findings);
        Assert.Equal(0, report.ExitCode);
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
