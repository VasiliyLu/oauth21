using Microsoft.EntityFrameworkCore;

namespace AuthServer.Data;

// EF Core контекст — OpenIddict хранит здесь свои сущности:
// Applications (клиенты), Scopes, Authorizations, Tokens
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        // OpenIddict сам добавит свои таблицы через UseOpenIddict() в Program.cs
    }
}
