using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.Pages.Account;

public class LoginModel : PageModel
{
    // Для учёбы: пользователи hardcoded в памяти.
    // В prod: ASP.NET Core Identity или внешний user store.
    private static readonly Dictionary<string, (string Password, string Email)> Users = new()
    {
        ["alice"] = ("alice", "alice@example.com"),
        ["bob"]   = ("bob",   "bob@example.com"),
    };

    [BindProperty] public string Username { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";
    [BindProperty] public string ReturnUrl { get; set; } = "/";

    public string Error { get; set; } = "";

    public void OnGet(string returnUrl = "/")
    {
        ReturnUrl = returnUrl;
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!Users.TryGetValue(Username, out var user) || user.Password != Password)
        {
            Error = "Неверный логин или пароль.";
            return Page();
        }

        // Создаём cookie-сессию на AuthServer.
        // Когда браузер вернётся на /connect/authorize — User.Identity.IsAuthenticated = true.
        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, Username),
            new Claim(ClaimTypes.Name, Username),
            new Claim(ClaimTypes.Email, user.Email),
        };

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            principal,
            new AuthenticationProperties { IsPersistent = false });

        return LocalRedirect(ReturnUrl);
    }
}
