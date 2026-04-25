using AuthServer.Data;
using AuthServer.Workers;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// ── EF Core + SQLite ──────────────────────────────────────────────────────────
// OpenIddict использует EF Core для хранения Applications, Scopes, Tokens.
// SQLite удобен для учёбы — один файл, не нужен сервер.
builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseSqlite("Data Source=authserver.db");
    // Говорим EF Core, что OpenIddict будет использовать этот контекст
    options.UseOpenIddict();
});

// ── Cookie Authentication ─────────────────────────────────────────────────────
// AuthServer использует cookie для своей собственной сессии пользователя
// (логин на странице /Account/Login).
// Это НЕ токены OAuth — это просто сессия на сайте IdP.
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
    });

// ── OpenIddict ────────────────────────────────────────────────────────────────
builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        // Подключаем хранилище через EF Core
        options.UseEntityFrameworkCore().UseDbContext<ApplicationDbContext>();
    })
    .AddServer(options =>
    {
        // Endpoints, которые AuthServer публикует.
        // WebClient узнаёт о них из /.well-known/openid-configuration (discovery document).
        options
            .SetAuthorizationEndpointUris("/connect/authorize")
            .SetTokenEndpointUris("/connect/token")
            .SetUserInfoEndpointUris("/connect/userinfo")       // v7: UserInfo (capital I)
            .SetEndSessionEndpointUris("/connect/logout")       // v7: EndSession (было Logout)
            .SetIntrospectionEndpointUris("/connect/introspect");

        // ── Flows ─────────────────────────────────────────────────────────────
        // Authorization Code + PKCE: для WebClient (браузерный клиент)
        options.AllowAuthorizationCodeFlow()
               .RequireProofKeyForCodeExchange(); // PKCE обязателен в OAuth 2.1

        // Client Credentials: для M2M (без пользователя)
        options.AllowClientCredentialsFlow();

        // Refresh Token: WebClient может обновлять access_token без повторного логина
        options.AllowRefreshTokenFlow();

        // ── Сертификаты (только для dev!) ─────────────────────────────────────
        // В prod: options.AddSigningCertificate(x509cert)
        // Signing cert: подписывает JWT (проверка подписи в ResourceApi)
        // Encryption cert: шифрует токены (опционально, для confidential clients)
        options.AddDevelopmentEncryptionCertificate()
               .AddDevelopmentSigningCertificate();

        // ── ASP.NET Core интеграция ───────────────────────────────────────────
        // "Passthrough" = OpenIddict передаёт запрос нашему контроллеру,
        // а не обрабатывает полностью автоматически.
        options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableTokenEndpointPassthrough()
               .EnableUserInfoEndpointPassthrough()             // v7: UserInfo (capital I)
               .EnableEndSessionEndpointPassthrough();          // v7: EndSession (было Logout)
    });

builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages();

// SeedWorker — регистрирует клиентов и scopes при старте
builder.Services.AddHostedService<SeedWorker>();

var app = builder.Build();

// ── Миграция БД при старте ────────────────────────────────────────────────────
// В prod: отдельный шаг в CI/CD, не в runtime
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    await db.Database.EnsureCreatedAsync();
}

app.UseDeveloperExceptionPage();
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.MapRazorPages();

// Главная страница AuthServer
app.MapGet("/", (HttpContext ctx) =>
    ctx.User.Identity?.IsAuthenticated == true
        ? Results.Content($"<html><body><h2>AuthServer работает</h2><p>Залогинен: {ctx.User.Identity.Name}</p><a href='/connect/logout'>Выйти</a></body></html>", "text/html")
        : Results.Content("<html><body><h2>AuthServer работает</h2><p><a href='/Account/Login'>Войти</a></p><p><small>Discovery: <a href='/.well-known/openid-configuration'>openid-configuration</a></small></p></body></html>", "text/html"));

await app.RunAsync();
