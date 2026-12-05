using System.Diagnostics;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false).AddEnvironmentVariables();
builder.Logging.ClearProviders();
builder.Services.AddSingleton<FileTelemetryLogger>();
builder.Services.AddHttpClient<LlmClient>(client => client.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("per-user", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Items["AuthSubject"] as string ?? "anonymous",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});
var app = builder.Build();
app.Use(async (context, next) =>
{
    var stopwatch = Stopwatch.StartNew();
    string? error = null;
    try { await next(context); }
    catch (Exception exception)
    {
        error = exception.GetType().Name;
        if (context.Response.HasStarted) throw;
        context.Response.Clear();
        context.Response.StatusCode = 500;
        await context.Response.WriteAsJsonAsync(new { error = "Request failed", request_id = context.TraceIdentifier });
    }
    finally
    {
        var route = context.Request.Path == "/health" ? "/health" : context.Request.Path == "/summarize" ? "/summarize" : "other";
        context.RequestServices.GetRequiredService<FileTelemetryLogger>().Write(context.TraceIdentifier, route, context.Response.StatusCode,
            stopwatch.ElapsedMilliseconds, context.Items["Model"] as string, context.Items["PromptTokens"] as int?,
            context.Items["CompletionTokens"] as int?, context.Items["AuthSubject"] as string, error);
    }
});
app.UseMiddleware<BasicAuthMiddleware>();
app.UseRateLimiter();
app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
app.MapPost("/summarize", async (SummaryRequest? request, HttpContext context, LlmClient llm) =>
{
    if (string.IsNullOrWhiteSpace(request?.Text) || request.Text.Length > 2000)
        return Results.BadRequest(new { error = "Text must contain 1 to 2000 characters" });
    var result = await llm.SummarizeAsync(request.Text, context.RequestAborted);
    context.Items["Model"] = result.Model;
    context.Items["PromptTokens"] = result.PromptTokens;
    context.Items["CompletionTokens"] = result.CompletionTokens;
    return Results.Ok(new { summary = result.Summary, model = result.Model, request_id = context.TraceIdentifier });
}).RequireRateLimiting("per-user");
app.Run();

public sealed record SummaryRequest(string? Text);
public partial class Program;
