using System.Security.Cryptography;
using System.Text;

public sealed class BasicAuthMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, IConfiguration config)
    {
        if (context.Request.Path == "/health")
        {
            await next(context);
            return;
        }

        var user = config["APP_AUTH_USER"];
        var password = config["APP_AUTH_PASS"];
        var header = context.Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(password) || !header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = 401;
            return;
        }

        try
        {
            var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..]));
            var separator = decoded.IndexOf(':');
            if (separator < 0)
            {
                context.Response.StatusCode = 401;
                return;
            }
            if (!(Matches(decoded[..separator], user) & Matches(decoded[(separator + 1)..], password)))
            {
                context.Response.StatusCode = 401;
                return;
            }
        }
        catch (FormatException)
        {
            context.Response.StatusCode = 401;
            return;
        }

        context.Items["AuthSubject"] = user;
        await next(context);
    }

    private static bool Matches(string supplied, string expected)
    {
        var suppliedHash = SHA256.HashData(Encoding.UTF8.GetBytes(supplied));
        var expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(expected));
        return CryptographicOperations.FixedTimeEquals(suppliedHash, expectedHash);
    }
}
