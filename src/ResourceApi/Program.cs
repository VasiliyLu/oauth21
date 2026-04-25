using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using OpenIddict.Validation.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

// ── OpenIddict Validation ─────────────────────────────────────────────────────
// ResourceApi не выдаёт токены — только проверяет входящие.
// OpenIddict.Validation автоматически:
//   1. Скачивает публичные ключи с AuthServer (JWKS endpoint)
//   2. Проверяет подпись JWT
//   3. Проверяет audience ("resource-api" должен быть в токене)
//   4. Проверяет срок действия
builder.Services.AddOpenIddict()
    .AddValidation(options =>
    {
        // Откуда брать JWKS и discovery document
        options.SetIssuer("https://localhost:5001/");

        // Этот API принимает только токены, выданные для "resource-api" audience.
        // Аудитория добавляется в токен через scope "api" (см. SeedWorker в AuthServer).
        options.AddAudiences("resource-api");

        // Используем HttpClient для загрузки JWKS (автоматически, по discovery document)
        options.UseSystemNetHttp();
        options.UseAspNetCore();
    });

builder.Services.AddAuthentication(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
builder.Services.AddAuthorization();

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

// ── Endpoints ─────────────────────────────────────────────────────────────────

// Публичный: токен не нужен
app.MapGet("/api/public", () => new
{
    message = "Это публичный endpoint. Токен не требуется.",
    time = DateTime.UtcNow
});

// Защищённый: нужен любой валидный access_token
// Попробуй вызвать без токена — получишь 401 Unauthorized
app.MapGet("/api/me", (ClaimsPrincipal user) => new
{
    sub = user.FindFirstValue("sub"),           // уникальный ID пользователя
    name = user.FindFirstValue("name"),
    email = user.FindFirstValue("email"),
    scopes = user.FindFirstValue("scope"),       // что разрешено этому токену
    message = $"Привет, {user.FindFirstValue("name") ?? "незнакомец"}!"
}).RequireAuthorization();

// Защищённый + требует scope "api"
// sub-scope проверка: клиент должен был запросить scope "api" при авторизации
app.MapGet("/api/data", (ClaimsPrincipal user) =>
{
    var items = Enumerable.Range(1, 5).Select(i => new
    {
        id = i,
        value = $"Item {i}",
        owner = user.FindFirstValue("sub")
    });
    return Results.Ok(new { data = items, total = 5 });
}).RequireAuthorization(policy => policy.RequireClaim("scope", "api"));

// ── Демо: понять разницу между sub, name, scope ───────────────────────────────
// Расшифровка всех claims из токена — полезно при отладке
app.MapGet("/api/claims", (ClaimsPrincipal user) =>
{
    var claims = user.Claims.Select(c => new { c.Type, c.Value });
    return Results.Ok(new { claims });
}).RequireAuthorization();

await app.RunAsync();
