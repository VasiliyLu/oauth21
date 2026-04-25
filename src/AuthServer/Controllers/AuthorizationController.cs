using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Controllers;

// Этот контроллер — сердце Authorization Server.
// OpenIddict берёт на себя всю крипто-работу (JWT, PKCE, tokens),
// а мы только решаем "кто этот пользователь" и "что ему разрешено".
public class AuthorizationController(IOpenIddictApplicationManager appManager) : Controller
{
    // ── GET /connect/authorize ────────────────────────────────────────────────
    // Точка входа для Authorization Code flow.
    // WebClient редиректит сюда браузер пользователя.
    [HttpGet("~/connect/authorize")]
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("OpenIddict request not found.");

        // Если пользователь не залогинен — отправляем на страницу входа.
        // После логина браузер вернётся сюда с тем же запросом.
        if (!User.Identity!.IsAuthenticated)
        {
            return Challenge(
                authenticationSchemes: CookieAuthenticationDefaults.AuthenticationScheme,
                properties: new AuthenticationProperties
                {
                    RedirectUri = Request.PathBase + Request.Path + QueryString.Create(
                        Request.HasFormContentType
                            ? Request.Form.ToList()
                            : Request.Query.ToList())
                });
        }

        // Пользователь залогинен — создаём ClaimsIdentity для токена.
        // Эти claims попадут в access_token и id_token.
        var identity = new ClaimsIdentity(
            authenticationType: "Bearer",
            nameType: Claims.Name,
            roleType: Claims.Role);

        // sub = subject = уникальный ID пользователя (обязателен в OIDC)
        identity.SetClaim(Claims.Subject, User.FindFirstValue(ClaimTypes.NameIdentifier));
        identity.SetClaim(Claims.Name, User.FindFirstValue(ClaimTypes.Name));
        identity.SetClaim(Claims.Email, User.FindFirstValue(ClaimTypes.Email));

        // Указываем, какие claims идут в какой токен:
        // access_token видит ResourceApi; id_token видит только Client
        identity.SetDestinations(claim => claim.Type switch
        {
            Claims.Name when identity.HasScope(Scopes.Profile) =>
                [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Email when identity.HasScope(Scopes.Email) =>
                [Destinations.AccessToken, Destinations.IdentityToken],
            _ => [Destinations.AccessToken]
        });

        var principal = new ClaimsPrincipal(identity);

        // Копируем запрошенные scopes из исходного запроса в principal.
        // OpenIddict использует их для формирования audience в токене.
        principal.SetScopes(request.GetScopes());
        principal.SetResources(await GetResourcesForScopes(request.GetScopes()));

        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // ── POST /connect/token ───────────────────────────────────────────────────
    // Обмен authorization code на access_token + id_token + refresh_token.
    // OpenIddict обрабатывает PKCE-проверку, время жизни токенов и т.д.
    // Нам достаточно вернуть SignIn с нужными claims.
    [HttpPost("~/connect/token")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("OpenIddict request not found.");

        ClaimsPrincipal principal;

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            // Достаём principal, который был сохранён при /authorize
            principal = (await HttpContext.AuthenticateAsync(
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal!;

            // Обновляем destinations (нужно при refresh)
            foreach (var claim in principal.Claims)
            {
                claim.SetDestinations(claim.Type switch
                {
                    Claims.Name => [Destinations.AccessToken, Destinations.IdentityToken],
                    Claims.Email => [Destinations.AccessToken, Destinations.IdentityToken],
                    _ => [Destinations.AccessToken]
                });
            }

            return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsClientCredentialsGrantType())
        {
            // M2M: нет пользователя — subject = client_id
            var application = await appManager.FindByClientIdAsync(request.ClientId!)
                ?? throw new InvalidOperationException("Client not found.");

            var identity = new ClaimsIdentity(
                authenticationType: "Bearer");

            identity.SetClaim(Claims.Subject, await appManager.GetClientIdAsync(application));
            identity.SetClaim(Claims.ClientId, request.ClientId);
            identity.SetScopes(request.GetScopes());
            identity.SetResources(await GetResourcesForScopes(request.GetScopes()));

            foreach (var claim in identity.Claims)
                claim.SetDestinations([Destinations.AccessToken]);

            principal = new ClaimsPrincipal(identity);
            return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        throw new NotSupportedException($"Grant type '{request.GrantType}' is not supported.");
    }

    // ── GET /connect/userinfo ─────────────────────────────────────────────────
    // OIDC endpoint: клиент вызывает его с access_token, чтобы получить профиль.
    // Используется когда id_token не содержит всех нужных claims (privacy).
    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("~/connect/userinfo")]
    public IActionResult Userinfo()
    {
        var claims = new Dictionary<string, object>
        {
            [Claims.Subject] = User.FindFirstValue(Claims.Subject)!,
            [Claims.Name] = User.FindFirstValue(Claims.Name) ?? "",
            [Claims.Email] = User.FindFirstValue(Claims.Email) ?? "",
        };

        return Ok(claims);
    }

    // ── GET /connect/logout (End Session endpoint) ────────────────────────────
    // OIDC spec называет logout endpoint "end_session".
    // OpenIddict 7.x использует EndSession вместо Logout в названиях методов.
    [HttpGet("~/connect/logout")]
    public IActionResult Logout() => View();

    [HttpPost("~/connect/logout")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> LogoutPost()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return SignOut(
            authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            properties: new AuthenticationProperties { RedirectUri = "/" });
    }

    private async Task<IEnumerable<string>> GetResourcesForScopes(IEnumerable<string> scopes)
    {
        // Возвращаем аудиторию (audience) для каждого scope.
        // OpenIddict.Validation.AspNetCore в ResourceApi проверит audience.
        var resources = new List<string>();
        if (scopes.Contains("api"))
            resources.Add("resource-api");
        return await Task.FromResult(resources);
    }
}
