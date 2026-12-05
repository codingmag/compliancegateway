using System.Text.Json;
using ComplianceGate.Checks;
using ComplianceGate.Models;
using ComplianceGate.Reporting;

namespace ComplianceGate.Tests;

public class CheckerCoreTests
{
    private static Finding Make(Routing routing, string file = "a", int line = 1) =>
        new("T-001", "test", Severity.High, routing, file, line, "message", "fix");

    [Theory]
    [InlineData(Routing.AutoBlock, false, 1)]
    [InlineData(Routing.AutoWarn, false, 0)]
    [InlineData(Routing.AutoWarn, true, 1)]
    [InlineData(Routing.HumanReview, false, 2)]
    public void RoutingDeterminesExitCode(Routing routing, bool strict, int expected)
    {
        Assert.Equal(expected, new ScanReport([Make(routing)], strict).ExitCode);
    }

    [Fact]
    public void BlocksTakePrecedenceAndFindingsAreSorted()
    {
        var report = new ScanReport([Make(Routing.HumanReview, "z"), Make(Routing.AutoBlock, "a", 2), Make(Routing.AutoWarn, "a", 1)], false);
        Assert.Equal(1, report.ExitCode);
        Assert.Equal(new[] { 1, 2, 1 }, report.Findings.Select(f => f.Line));
        using var output = new StringWriter();
        ConsoleReporter.Write(report, "json", output);
        using var json = JsonDocument.Parse(output.ToString());
        Assert.Equal("AutoWarn", json.RootElement.GetProperty("Findings")[0].GetProperty("Routing").GetString());
    }

    [Fact]
    public void ReadsFilesAndSkipsSymlinks()
    {
        var parent = Path.Combine(Environment.CurrentDirectory, "core-test-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(parent, "target");
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(parent, "outside.txt"), "outside-marker");
            File.WriteAllText(Path.Combine(root, "inside.txt"), "inside-marker");
            File.CreateSymbolicLink(Path.Combine(root, "link.txt"), Path.Combine(parent, "outside.txt"));
            var files = TargetFiles.Read(root);
            Assert.Single(files);
            Assert.Equal("inside-marker", files[0].Content);
            Assert.DoesNotContain(files, f => f.Content.Contains("outside-marker"));
        }
        finally { Directory.Delete(parent, true); }
    }

    [Fact]
    public void RejectsLinkedRootAndOversizedFile()
    {
        var parent = Path.Combine(Environment.CurrentDirectory, "core-test-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(parent, "target");
        Directory.CreateDirectory(root);
        try
        {
            var link = Path.Combine(parent, "link");
            Directory.CreateSymbolicLink(link, root);
            Assert.Throws<IOException>(() => TargetFiles.Read(link));
            using (var stream = File.Create(Path.Combine(root, "large"))) stream.SetLength(TargetFiles.MaxFileBytes + 1);
            Assert.Equal("Target exceeds scan size limits.", Assert.Throws<IOException>(() => TargetFiles.Read(root)).Message);
        }
        finally { Directory.Delete(parent, true); }
    }

    [Fact]
    public void RejectsAggregateSizeAboveLimit()
    {
        var root = Path.Combine(Environment.CurrentDirectory, "core-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            for (var index = 0; index < 21; index++)
                using (var stream = File.Create(Path.Combine(root, index.ToString("D2")))) stream.SetLength(TargetFiles.MaxFileBytes);
            Assert.Equal("Target exceeds scan size limits.", Assert.Throws<IOException>(() => TargetFiles.Read(root)).Message);
        }
        finally { Directory.Delete(root, true); }
    }
    [Fact]
    public async Task ConcurrentFileReplacementCannotReadOutsideTarget()
    {
        var parent = Path.Combine(Environment.CurrentDirectory, "core-race-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(parent, "target");
        Directory.CreateDirectory(root);
        var path = Path.Combine(root, "file");
        var outside = Path.Combine(parent, "outside");
        File.WriteAllText(outside, "outside-marker");
        File.WriteAllText(path, "inside");
        using var stop = new CancellationTokenSource();
        var swaps = 0;
        using var started = new ManualResetEventSlim();
        var writer = Task.Run(() =>
        {
            started.Set();
            while (!stop.IsCancellationRequested)
            {
                var link = Path.Combine(root, "link-" + Guid.NewGuid().ToString("N"));
                var regular = Path.Combine(root, "file-" + Guid.NewGuid().ToString("N"));
                try
                {
                    File.CreateSymbolicLink(link, outside);
                    File.Move(link, path, overwrite: true);
                    using (var stream = new FileStream(regular, FileMode.CreateNew, FileAccess.Write))
                    using (var text = new StreamWriter(stream)) text.Write("inside");
                    File.Move(regular, path, overwrite: true);
                    Interlocked.Increment(ref swaps);
                }
                catch (IOException) { }
                finally
                {
                    File.Delete(link);
                    File.Delete(regular);
                }
            }
        });
        try
        {
            started.Wait();
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref swaps) > 0, TimeSpan.FromSeconds(5)));
            for (var iteration = 0; iteration < 300; iteration++)
            {
                try
                {
                    Assert.DoesNotContain(TargetFiles.Read(root), file => file.Content.Contains("outside-marker"));
                }
                catch (IOException) { }
            }
        }
        finally
        {
            stop.Cancel();
            await writer;
            Directory.Delete(parent, true);
        }
    }

}
