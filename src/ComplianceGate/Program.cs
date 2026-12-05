using ComplianceGate.Checks;
using ComplianceGate.Models;
using ComplianceGate.Reporting;

if (args.Length < 2 || args[0] != "check" || args[1].StartsWith('-'))
    return Usage();
var strict = false;
var format = "text";
for (var index = 2; index < args.Length; index++)
{
    if (args[index] == "--strict" && !strict) strict = true;
    else if (args[index] == "--format" && index + 1 < args.Length && args[index + 1] is "text" or "json")
        format = args[++index];
    else return Usage();
}
try
{
    var files = TargetFiles.Read(args[1]);
    IComplianceCheck[] checks = [new SecretsCheck(), new AuthCheck()];
    var report = new ScanReport(checks.SelectMany(check => check.Check(files)), strict);
    ConsoleReporter.Write(report, format, Console.Out);
    return report.ExitCode;
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
{
    Console.Error.WriteLine("Scan failed: " + exception.Message);
    return 1;
}

static int Usage()
{
    Console.Error.WriteLine("Usage: ComplianceGate check <target-dir> [--strict] [--format text|json]");
    return 1;
}
