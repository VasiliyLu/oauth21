using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();

// ── Authentication: Cookie + OpenID Connect ───────────────────────────────────
//
// Схема работы:
// 1. Пользователь заходит на защищённую страницу
// 2. Cookie middleware видит: нет cookie → challenge
// 3. OIDC middleware редиректит браузер на AuthServer /connect/authorize
// 4. AuthServer показывает логин → пользователь входит → выдаёт code
// 5. OIDC middleware меняет code на tokens (на бэкенде, не в браузере!)
// 6. Tokens сохраняются в зашифрованный cookie
// 7. Следующие запросы: cookie → ClaimsPrincipal
builder.Services.AddAuthentication(options =>
{
    // Cookie — основная схема (хранит сессию между запросами)
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    // OIDC — схема для challenge (редирект на IdP)
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(options =>
{
    options.Cookie.Name = "webclient.session";
    options.Cookie.HttpOnly = true;          // JS не может читать cookie
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.ExpireTimeSpan = TimeSpan.FromHours(1);
    options.SlidingExpiration = true;
})
.AddOpenIdConnect(options =>
{
    // AuthServer из Модуля 2
    options.Authority = "https://localhost:5001/";

    // Клиент, зарегистрированный в SeedWorker
    options.ClientId = "web-client";
    options.ClientSecret = "web-client-secret";

    // Authorization Code flow (не Implicit!)
    options.ResponseType = OpenIdConnectResponseType.Code;

    // PKCE — обязателен в OAuth 2.1. ASP.NET Core включает автоматически
    // при ResponseType = Code, но явно лучше.
    options.UsePkce = true;

    // Scopes — что запрашиваем у AuthServer
    // openid — обязателен для OIDC (получим id_token)
    // profile — имя пользователя
    // email — email
    // api — доступ к ResourceApi (получим в access_token audience "resource-api")
    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");
    options.Scope.Add("api");
    options.Scope.Add("offline_access"); // refresh token

    // Сохраняем access_token и refresh_token в cookie (нужны для вызова API)
    options.SaveTokens = true;

    // После получения id_token — дополнительно запросить UserInfo endpoint
    // (получим больше claims: name, email и т.д.)
    options.GetClaimsFromUserInfoEndpoint = true;

    // В dev: не проверяем метаданные через HTTPS (самоподписанный сертификат)
    options.RequireHttpsMetadata = false;

    // Маппинг claims: OpenIdConnect переименовывает "sub" → ClaimTypes.NameIdentifier,
    // отключаем это чтобы видеть оригинальные названия как в JWT
    options.MapInboundClaims = false;
});

// HttpClient для вызова ResourceApi с токеном
builder.Services.AddHttpClient("ResourceApi", client =>
{
    client.BaseAddress = new Uri("https://localhost:5002/");
});

var app = builder.Build();

app.UseDeveloperExceptionPage();
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();

// Порядок важен: Authentication перед Authorization
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

await app.RunAsync();
