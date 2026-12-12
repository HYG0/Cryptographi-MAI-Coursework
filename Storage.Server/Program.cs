using Storage.Contracts;
using Storage.Server;

var builder = WebApplication.CreateBuilder(args);
if (string.IsNullOrEmpty(builder.Configuration["urls"]))
    builder.WebHost.UseUrls("https://localhost:7443");
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = Limits.Container);
var app = builder.Build();
var root = Path.GetFullPath(builder.Configuration["Storage:Directory"] ?? "data");
Directory.CreateDirectory(root);
using var instance = new FileStream(
    Path.Combine(root, "server.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
var db = new Database(root);
var objects = Directory.CreateDirectory(Path.Combine(root, "objects"));
var files = new FileStore(db, objects.FullName);
files.Recover();
var accounts = new Accounts(db);

app.Use(async (context, next) =>
{
    if (!context.Request.IsHttps)
    {
        context.Response.StatusCode = 400;
        await context.Response.WriteAsync("Используйте HTTPS.");

        return;
    }
    if (context.Request.Path.StartsWithSegments("/api/files"))
    {
        long? owner = accounts.Owner(context.Request.Headers.Authorization.ToString());
        if (owner is null)
        {
            context.Response.StatusCode = 401;

            return;
        }
        context.Items["owner"] = owner.Value;
    }
    await next(context);
});

app.MapPost("/api/register", (Credentials credentials) => accounts.Authenticate(credentials, true));
app.MapPost("/api/login", (Credentials credentials) => accounts.Authenticate(credentials, false));
app.MapGet("/api/files", (HttpContext ctx) => files.List((long)ctx.Items["owner"]!));
app.MapPost("/api/files", (string? path, HttpContext ctx, CancellationToken ct) =>
    files.Upload((long)ctx.Items["owner"]!, path, ctx.Request, ct));
app.MapGet("/api/files/{id:long}", (long id, HttpContext ctx) => files.Download((long)ctx.Items["owner"]!, id));
app.MapDelete("/api/files/{id:long}", (long id, HttpContext ctx) => files.Delete((long)ctx.Items["owner"]!, id));
await app.RunAsync();
