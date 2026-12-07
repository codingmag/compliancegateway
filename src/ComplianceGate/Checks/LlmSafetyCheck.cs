using System.Text.RegularExpressions;
using ComplianceGate.Models;

namespace ComplianceGate.Checks;

/// <summary>Checks for unsafe execution, prompt construction, LLM configuration, and sensitive data or tool use.</summary>
public sealed class LlmSafetyCheck : IComplianceCheck
{
    public IEnumerable<Finding> Check(IReadOnlyList<TargetFile> files)
    {
        var all = string.Join('\n', files.Select(file => file.Content));
        foreach (var file in files)
        {
            var lines = file.Content.Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                if (Match(line, @"\b(eval|exec)\s*\(|subprocess\..*shell\s*=\s*True|Process\.Start\s*\(|dangerouslySetInnerHTML|(?:execute|Execute)\s*\(\s*\$?f?[\""'].*(?:\{|\$\{)"))
                    yield return New("LLM-001", file, i, Routing.AutoBlock, "Potentially dangerous execution sink.");
                if (Match(line, @"(?i)(system.{0,80}(?:\{(?:payload|request|user|input|query)|\+\s*(?:user|input|query))|(?:\$|f)[\""'].*system.*\{(?:payload|request|user|input|query))"))
                    yield return New("LLM-002", file, i, Routing.AutoBlock, "Untrusted input appears in a system prompt.");
                if (Match(line, @"(?i)\b\w*(ssn|bsn|iban|salary|credit_card|medical)\w*\b|\b(tools|functions)\s*[=:]\s*[\[\{]"))
                    yield return New("LLM-004", file, i, Routing.HumanReview, "Sensitive data or LLM tools require review.");
            }
            var content = file.Content;
            if (Match(content, @"(?i)chat\.completions\.create|chat/completions|ChatCompletion|(?:openai|llm)[^\n]{0,40}(?:invoke|generate)") &&
                (!Match(content, @"(?i)max_tokens|max_output_tokens") || !Match(all, @"(?i)timeout") || Match(content, @"(?i)[\""'][^\""']*-latest[\""']")))
                yield return New("LLM-003", file, 0, Routing.AutoWarn, "LLM request may lack bounds or use an unpinned model.");
        }
    }
    private static bool Match(string text, string pattern) => Regex.IsMatch(text, pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static Finding New(string id, TargetFile file, int line, Routing routing, string message) => new(id, "llm-safety", Severity.High, routing, file.RelativePath, line + 1, message, "Review the LLM data flow and enforce safe boundaries.");
}
