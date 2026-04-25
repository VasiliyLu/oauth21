using System.Diagnostics;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using WebClient.Models;

namespace WebClient.Controllers;

public class HomeController(IHttpClientFactory httpClientFactory) : Controller
{
    // Публичная главная — не требует логина
    public IActionResult Index() => View();

    // [Authorize] → если нет cookie → challenge → редирект на AuthServer → логин → обратно
    [Authorize]
    public IActionResult Profile()
    {
        // После логина ClaimsPrincipal содержит все claims из id_token + UserInfo
        return View();
    }

    // Демонстрация: вызов защищённого ResourceApi с access_token
    [Authorize]
    public async Task<IActionResult> ApiDemo()
    {
        // Достаём access_token из cookie (он был сохранён благодаря SaveTokens = true)
        var accessToken = await HttpContext.GetTokenAsync("access_token");

        var client = httpClientFactory.CreateClient("ResourceApi");

        // Добавляем токен в заголовок: Authorization: Bearer <token>
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", accessToken);

        string meResult = "", dataResult = "", claimsResult = "";
        string? error = null;

        try
        {
            meResult = await client.GetStringAsync("/api/me");
            dataResult = await client.GetStringAsync("/api/data");
            claimsResult = await client.GetStringAsync("/api/claims");
        }
        catch (HttpRequestException ex)
        {
            error = ex.Message;
        }

        ViewBag.AccessToken = accessToken;
        ViewBag.MeResult = meResult;
        ViewBag.DataResult = dataResult;
        ViewBag.ClaimsResult = claimsResult;
        ViewBag.Error = error;

        return View();
    }

    // Выход: удаляем cookie на WebClient + сигнализируем AuthServer об окончании сессии
    [Authorize]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync("Cookies");
        await HttpContext.SignOutAsync("OpenIdConnect");
        return RedirectToAction("Index");
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error() =>
        View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
}
