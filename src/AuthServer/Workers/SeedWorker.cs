using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Workers;

// IHostedService — выполняется при старте, регистрирует клиентов и scopes в БД.
// В prod: делается один раз через migration или admin UI.
public class SeedWorker(IServiceProvider services) : IHostedService
{
    public async Task StartAsync(CancellationToken ct)
    {
        await using var scope = services.CreateAsyncScope();

        var appManager = scope.ServiceProvider
            .GetRequiredService<IOpenIddictApplicationManager>();
        var scopeManager = scope.ServiceProvider
            .GetRequiredService<IOpenIddictScopeManager>();

        // ── Scope: api ─────────────────────────────────────────────────────────
        // Custom scope, который будет запрашивать WebClient для доступа к ResourceApi
        if (await scopeManager.FindByNameAsync("api", ct) is null)
        {
            await scopeManager.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = "api",
                DisplayName = "Resource API access",
                Resources = { "resource-api" } // audience в access_token
            }, ct);
        }

        // ── Client: web-client ─────────────────────────────────────────────────
        // Публичный клиент (браузер) — Authorization Code + PKCE.
        // "Публичный" = не может безопасно хранить secret → PKCE обязателен.
        if (await appManager.FindByClientIdAsync("web-client", ct) is null)
        {
            await appManager.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "web-client",
                ClientSecret = "web-client-secret",
                DisplayName = "Web Client MVC",
                ClientType = ClientTypes.Confidential, // у нас серверный MVC, secret есть
                RedirectUris = { new Uri("https://localhost:5003/signin-oidc") },
                PostLogoutRedirectUris = { new Uri("https://localhost:5003/signout-callback-oidc") },
                Permissions =
                {
                    // flows
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.Endpoints.EndSession,           // v7: было Logout
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    // scopes
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + "api",
                }
            }, ct);
        }

        // ── Client: machine-to-machine ─────────────────────────────────────────
        // Confidential client (daemon/сервис) — Client Credentials flow.
        // Нет пользователя: сервис авторизуется своим собственным секретом.
        if (await appManager.FindByClientIdAsync("m2m-client", ct) is null)
        {
            await appManager.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "m2m-client",
                ClientSecret = "m2m-secret",
                DisplayName = "Machine-to-Machine Client",
                ClientType = ClientTypes.Confidential,
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.ClientCredentials,
                    Permissions.Prefixes.Scope + "api",
                }
            }, ct);
        }
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}
