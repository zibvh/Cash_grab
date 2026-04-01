// ============================================================
//  LoanApp v2 — ASP.NET Core 8 Minimal API
//  Features: JWT Auth · Roles (Admin/User) · Loan CRUD · Admin Rate
//  Storage : IN-MEMORY
//
//  ─── TO SWITCH TO A REAL DATABASE (SQLite / SQL Server) ───
//  1. dotnet add package Microsoft.EntityFrameworkCore
//     dotnet add package Microsoft.EntityFrameworkCore.Sqlite
//     dotnet add package Microsoft.EntityFrameworkCore.Tools
//  2. Uncomment all [DB] blocks, delete/comment all [MEM] blocks
//  3. dotnet ef migrations add Init && dotnet ef database update
// ============================================================

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
using System.Text;

// [DB] using Microsoft.EntityFrameworkCore;

// ════════════════════════════════════════════════════════════
//  BOOTSTRAP
// ════════════════════════════════════════════════════════════

var builder = WebApplication.CreateBuilder(args);

const string JWT_SECRET = "LoanApp-Super-Secret-Key-2024-ChangeThis!";
const string JWT_ISSUER  = "LoanApp";
const string JWT_AUD     = "LoanAppUsers";

// ── Auth ─────────────────────────────────────────────────────
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(opts =>
    {
        opts.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateLifetime         = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer              = JWT_ISSUER,
            ValidAudience            = JWT_AUD,
            IssuerSigningKey         = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(JWT_SECRET))
        };
    });

builder.Services.AddAuthorization();

// ── Stores ────────────────────────────────────────────────────

// [MEM] In-memory singletons — swap for DB context when ready
builder.Services.AddSingleton<UserStore>();
builder.Services.AddSingleton<LoanStore>();
builder.Services.AddSingleton<RateStore>();

// [DB] Replace the three AddSingleton lines above with:
// builder.Services.AddDbContext<AppDbContext>(opt =>
//     opt.UseSqlite("Data Source=loanapp.db"));
// builder.Services.AddScoped<UserStore>();
// builder.Services.AddScoped<LoanStore>();
// builder.Services.AddScoped<RateStore>();

builder.Services.AddCors(o =>
    o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()));

var app = builder.Build();

// Seed admin account on startup
using (var scope = app.Services.CreateScope())
{
    var users = scope.ServiceProvider.GetRequiredService<UserStore>();
    users.SeedAdmin();
}

app.UseCors();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

// ════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ════════════════════════════════════════════════════════════

// POST /auth/register
app.MapPost("/auth/register", (RegisterRequest req, UserStore users) =>
{
    if (string.IsNullOrWhiteSpace(req.FullName) ||
        string.IsNullOrWhiteSpace(req.Email)    ||
        string.IsNullOrWhiteSpace(req.Password))
        return Results.BadRequest(new { message = "All fields are required." });

    if (req.Password.Length < 6)
        return Results.BadRequest(new { message = "Password must be at least 6 characters." });

    if (users.EmailExists(req.Email))
        return Results.BadRequest(new { message = "Email already registered." });

    var user = users.Create(req.FullName.Trim(), req.Email.Trim().ToLower(), req.Password);
    var token = GenerateToken(user);
    return Results.Ok(new AuthResponse(token, user.Id, user.FullName, user.Email, user.Role));
});

// POST /auth/login
app.MapPost("/auth/login", (LoginRequest req, UserStore users) =>
{
    if (string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
        return Results.BadRequest(new { message = "Email and password are required." });

    var user = users.GetByEmail(req.Email.Trim().ToLower());
    if (user is null || !BCrypt.Net.BCrypt.Verify(req.Password, user.PasswordHash))
        return Results.Unauthorized();

    var token = GenerateToken(user);
    return Results.Ok(new AuthResponse(token, user.Id, user.FullName, user.Email, user.Role));
});

// GET /auth/me  — returns current user info
app.MapGet("/auth/me", (ClaimsPrincipal claims, UserStore users) =>
{
    var id = GetUserId(claims);
    var user = users.GetById(id);
    if (user is null) return Results.Unauthorized();
    return Results.Ok(new { user.Id, user.FullName, user.Email, user.Role });
}).RequireAuthorization();

// ════════════════════════════════════════════════════════════
//  ADMIN — USER MANAGEMENT
// ════════════════════════════════════════════════════════════

// GET /admin/users — list all users
app.MapGet("/admin/users", (UserStore users) =>
{
    return Results.Ok(users.GetAll().Select(u => new
    {
        u.Id, u.FullName, u.Email, u.Role, u.CreatedAt
    }));
}).RequireAuthorization(p => p.RequireRole("Admin"));

// PUT /admin/users/{id}/role — promote/demote
app.MapPut("/admin/users/{id:int}/role", (int id, RoleUpdate req, UserStore users) =>
{
    if (req.Role != "Admin" && req.Role != "User")
        return Results.BadRequest(new { message = "Role must be Admin or User." });

    var user = users.UpdateRole(id, req.Role);
    if (user is null) return Results.NotFound(new { message = "User not found." });
    return Results.Ok(new { user.Id, user.FullName, user.Role });
}).RequireAuthorization(p => p.RequireRole("Admin"));

// ════════════════════════════════════════════════════════════
//  ADMIN — INTEREST RATE  (the fixed rate all loans use)
// ════════════════════════════════════════════════════════════

// GET /admin/rate
app.MapGet("/admin/rate", (RateStore rates) =>
    Results.Ok(new { rate = rates.CurrentRate }))
    .RequireAuthorization();

// PUT /admin/rate
app.MapPut("/admin/rate", (RateUpdate req, RateStore rates) =>
{
    if (req.Rate < 0 || req.Rate > 100)
        return Results.BadRequest(new { message = "Rate must be between 0 and 100." });

    rates.CurrentRate = req.Rate;
    return Results.Ok(new { message = "Rate updated.", rate = rates.CurrentRate });
}).RequireAuthorization(p => p.RequireRole("Admin"));

// ════════════════════════════════════════════════════════════
//  LOANS
// ════════════════════════════════════════════════════════════

// GET /loans  — Admin sees all, User sees own
app.MapGet("/loans", (ClaimsPrincipal claims, LoanStore loans) =>
{
    var role = claims.FindFirst(ClaimTypes.Role)?.Value;
    if (role == "Admin")
        return Results.Ok(loans.GetAll());

    var userId = GetUserId(claims);
    return Results.Ok(loans.GetByUser(userId));
}).RequireAuthorization();

// GET /loans/{id}
app.MapGet("/loans/{id:int}", (int id, ClaimsPrincipal claims, LoanStore loans) =>
{
    var loan = loans.GetById(id);
    if (loan is null) return Results.NotFound(new { message = "Loan not found." });

    var role   = claims.FindFirst(ClaimTypes.Role)?.Value;
    var userId = GetUserId(claims);

    if (role != "Admin" && loan.UserId != userId)
        return Results.Forbid();

    return Results.Ok(loan);
}).RequireAuthorization();

// POST /loans  — User applies; rate is pulled from admin setting
app.MapPost("/loans", (LoanApplicationRequest req, ClaimsPrincipal claims,
                       LoanStore loans, RateStore rates) =>
{
    var userId   = GetUserId(claims);
    var userName = claims.FindFirst(ClaimTypes.Name)?.Value ?? "";

    if (req.Amount <= 0)
        return Results.BadRequest(new { message = "Loan amount must be greater than zero." });
    if (req.TermMonths <= 0 || req.TermMonths > 360)
        return Results.BadRequest(new { message = "Term must be between 1 and 360 months." });
    if (string.IsNullOrWhiteSpace(req.Purpose))
        return Results.BadRequest(new { message = "Purpose is required." });

    var rate = rates.CurrentRate;
    var loan = loans.Add(userId, userName, req, rate);
    return Results.Created($"/loans/{loan.Id}", loan);
}).RequireAuthorization(p => p.RequireRole("User"));

// PUT /loans/{id}  — Admin edits loan details
app.MapPut("/loans/{id:int}", (int id, LoanEditRequest req, LoanStore loans, RateStore rates) =>
{
    if (req.Amount <= 0)
        return Results.BadRequest(new { message = "Amount must be greater than zero." });
    if (req.TermMonths <= 0 || req.TermMonths > 360)
        return Results.BadRequest(new { message = "Term must be between 1 and 360 months." });

    var loan = loans.Edit(id, req, rates.CurrentRate);
    if (loan is null) return Results.NotFound(new { message = "Loan not found." });
    return Results.Ok(loan);
}).RequireAuthorization(p => p.RequireRole("Admin"));

// PUT /loans/{id}/status  — Admin approves / rejects
app.MapPut("/loans/{id:int}/status", (int id, StatusUpdate req, LoanStore loans) =>
{
    var valid = new[] { "Pending", "Approved", "Rejected" };
    if (!valid.Contains(req.Status))
        return Results.BadRequest(new { message = "Status must be Pending, Approved, or Rejected." });

    var loan = loans.UpdateStatus(id, req.Status);
    if (loan is null) return Results.NotFound(new { message = "Loan not found." });
    return Results.Ok(loan);
}).RequireAuthorization(p => p.RequireRole("Admin"));

// DELETE /loans/{id}  — Admin only
app.MapDelete("/loans/{id:int}", (int id, LoanStore loans) =>
{
    var removed = loans.Delete(id);
    return removed
        ? Results.Ok(new { message = "Loan deleted." })
        : Results.NotFound(new { message = "Loan not found." });
}).RequireAuthorization(p => p.RequireRole("Admin"));

// GET /calculate  — open to any logged-in user
app.MapGet("/calculate", (decimal amount, int months, RateStore rates) =>
{
    if (amount <= 0 || months <= 0)
        return Results.BadRequest(new { message = "Invalid parameters." });

    var result = LoanCalculator.Calculate(amount, rates.CurrentRate, months);
    return Results.Ok(new { rate = rates.CurrentRate, result });
}).RequireAuthorization();

app.Run();

// ════════════════════════════════════════════════════════════
//  HELPERS
// ════════════════════════════════════════════════════════════

static int GetUserId(ClaimsPrincipal claims)
{
    var raw = claims.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "0";
    return int.TryParse(raw, out var id) ? id : 0;
}

string GenerateToken(AppUser user)
{
    var key   = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(JWT_SECRET));
    var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
    var claims = new[]
    {
        new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
        new Claim(ClaimTypes.Name,           user.FullName),
        new Claim(ClaimTypes.Email,          user.Email),
        new Claim(ClaimTypes.Role,           user.Role)
    };
    var token = new JwtSecurityToken(
        issuer:   JWT_ISSUER,
        audience: JWT_AUD,
        claims:   claims,
        expires:  DateTime.UtcNow.AddDays(7),
        signingCredentials: creds
    );
    return new JwtSecurityTokenHandler().WriteToken(token);
}

// ════════════════════════════════════════════════════════════
//  MODELS
// ════════════════════════════════════════════════════════════

// ── Requests / Responses ─────────────────────────────────────
record RegisterRequest(string FullName, string Email, string Password);
record LoginRequest(string Email, string Password);
record AuthResponse(string Token, int Id, string FullName, string Email, string Role);
record LoanApplicationRequest(decimal Amount, int TermMonths, string Purpose);
record LoanEditRequest(decimal Amount, int TermMonths, string Purpose);
record StatusUpdate(string Status);
record RoleUpdate(string Role);
record RateUpdate(decimal Rate);

// ── User ─────────────────────────────────────────────────────

// [MEM] Simple class — no DB annotations
class AppUser
{
    public int      Id           { get; set; }
    public string   FullName     { get; set; } = "";
    public string   Email        { get; set; } = "";
    public string   PasswordHash { get; set; } = "";
    public string   Role         { get; set; } = "User";   // "Admin" | "User"
    public DateTime CreatedAt    { get; set; }
}

// [DB] Same class but add EF annotations above each property:
// using System.ComponentModel.DataAnnotations;
// [Key] public int Id { get; set; }
// [Required][MaxLength(120)] public string FullName ...
// etc.

// ── Loan ─────────────────────────────────────────────────────

// [MEM] Simple class — no DB annotations
class Loan
{
    public int      Id                 { get; set; }
    public int      UserId             { get; set; }
    public string   UserName           { get; set; } = "";
    public decimal  Amount             { get; set; }
    public decimal  AnnualInterestRate { get; set; }
    public int      TermMonths         { get; set; }
    public string   Purpose            { get; set; } = "";
    public string   Status             { get; set; } = "Pending";
    public decimal  MonthlyPayment     { get; set; }
    public decimal  TotalPayment       { get; set; }
    public decimal  TotalInterest      { get; set; }
    public DateTime AppliedAt          { get; set; }
}

// [DB] Add [Key], [Required], [Column(TypeName="decimal(18,2)")] etc. as needed

// ════════════════════════════════════════════════════════════
//  CALCULATOR  (same for both in-memory and DB)
// ════════════════════════════════════════════════════════════

static class LoanCalculator
{
    public static (decimal monthly, decimal total, decimal interest)
        Calculate(decimal amount, decimal annualRate, int months)
    {
        if (annualRate == 0)
        {
            var flat = Math.Round(amount / months, 2);
            return (flat, flat * months, 0);
        }

        var r      = annualRate / 100m / 12m;
        var factor = (double)(r * (decimal)Math.Pow((double)(1 + r), months))
                   / (double)((decimal)Math.Pow((double)(1 + r), months) - 1);

        var monthly  = Math.Round((decimal)factor * amount, 2);
        var total    = Math.Round(monthly * months, 2);
        var interest = Math.Round(total - amount, 2);
        return (monthly, total, interest);
    }
}

// ════════════════════════════════════════════════════════════
//  STORES — IN-MEMORY
// ════════════════════════════════════════════════════════════

// ── [MEM] UserStore ───────────────────────────────────────────
//    Delete this class and replace with DB version below
class UserStore
{
    private readonly List<AppUser> _users = new();
    private int _nextId = 1;

    public void SeedAdmin()
    {
        if (_users.Any()) return;
        _users.Add(new AppUser
        {
            Id           = _nextId++,
            FullName     = "Admin",
            Email        = "admin@loanapp.com",
            PasswordHash = BCrypt.Net.BCrypt.HashPassword("admin123"),
            Role         = "Admin",
            CreatedAt    = DateTime.UtcNow
        });
    }

    public bool      EmailExists(string email)    => _users.Any(u => u.Email == email);
    public AppUser?  GetByEmail(string email)     => _users.FirstOrDefault(u => u.Email == email);
    public AppUser?  GetById(int id)              => _users.FirstOrDefault(u => u.Id == id);
    public List<AppUser> GetAll()                 => _users.ToList();

    public AppUser Create(string name, string email, string password)
    {
        var user = new AppUser
        {
            Id           = _nextId++,
            FullName     = name,
            Email        = email,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(password),
            Role         = "User",
            CreatedAt    = DateTime.UtcNow
        };
        _users.Add(user);
        return user;
    }

    public AppUser? UpdateRole(int id, string role)
    {
        var user = _users.FirstOrDefault(u => u.Id == id);
        if (user is null) return null;
        user.Role = role;
        return user;
    }
}

// [DB] Replace UserStore above with:
// class UserStore
// {
//     private readonly AppDbContext _db;
//     public UserStore(AppDbContext db) { _db = db; }
//
//     public void SeedAdmin()
//     {
//         if (_db.Users.Any()) return;
//         _db.Users.Add(new AppUser {
//             FullName = "Admin", Email = "admin@loanapp.com",
//             PasswordHash = BCrypt.Net.BCrypt.HashPassword("admin123"),
//             Role = "Admin", CreatedAt = DateTime.UtcNow });
//         _db.SaveChanges();
//     }
//
//     public bool     EmailExists(string email)  => _db.Users.Any(u => u.Email == email);
//     public AppUser? GetByEmail(string email)   => _db.Users.FirstOrDefault(u => u.Email == email);
//     public AppUser? GetById(int id)            => _db.Users.Find(id);
//     public List<AppUser> GetAll()              => _db.Users.ToList();
//
//     public AppUser Create(string name, string email, string password)
//     {
//         var user = new AppUser { FullName = name, Email = email,
//             PasswordHash = BCrypt.Net.BCrypt.HashPassword(password),
//             Role = "User", CreatedAt = DateTime.UtcNow };
//         _db.Users.Add(user); _db.SaveChanges(); return user;
//     }
//
//     public AppUser? UpdateRole(int id, string role)
//     {
//         var user = _db.Users.Find(id);
//         if (user is null) return null;
//         user.Role = role; _db.SaveChanges(); return user;
//     }
// }

// ── [MEM] LoanStore ───────────────────────────────────────────
//    Delete this class and replace with DB version below
class LoanStore
{
    private readonly List<Loan> _loans = new();
    private int _nextId = 1;

    public List<Loan> GetAll()           => _loans.OrderByDescending(l => l.AppliedAt).ToList();
    public List<Loan> GetByUser(int uid) => _loans.Where(l => l.UserId == uid)
                                                   .OrderByDescending(l => l.AppliedAt).ToList();
    public Loan? GetById(int id)         => _loans.FirstOrDefault(l => l.Id == id);

    public Loan Add(int userId, string userName, LoanApplicationRequest req, decimal rate)
    {
        var (monthly, total, interest) = LoanCalculator.Calculate(req.Amount, rate, req.TermMonths);
        var loan = new Loan
        {
            Id                 = _nextId++,
            UserId             = userId,
            UserName           = userName,
            Amount             = req.Amount,
            AnnualInterestRate = rate,
            TermMonths         = req.TermMonths,
            Purpose            = req.Purpose,
            Status             = "Pending",
            MonthlyPayment     = monthly,
            TotalPayment       = total,
            TotalInterest      = interest,
            AppliedAt          = DateTime.UtcNow
        };
        _loans.Add(loan);
        return loan;
    }

    public Loan? Edit(int id, LoanEditRequest req, decimal rate)
    {
        var loan = _loans.FirstOrDefault(l => l.Id == id);
        if (loan is null) return null;

        var (monthly, total, interest) = LoanCalculator.Calculate(req.Amount, rate, req.TermMonths);
        loan.Amount             = req.Amount;
        loan.TermMonths         = req.TermMonths;
        loan.Purpose            = req.Purpose;
        loan.AnnualInterestRate = rate;
        loan.MonthlyPayment     = monthly;
        loan.TotalPayment       = total;
        loan.TotalInterest      = interest;
        return loan;
    }

    public Loan? UpdateStatus(int id, string status)
    {
        var loan = _loans.FirstOrDefault(l => l.Id == id);
        if (loan is null) return null;
        loan.Status = status;
        return loan;
    }

    public bool Delete(int id)
    {
        var loan = _loans.FirstOrDefault(l => l.Id == id);
        if (loan is null) return false;
        _loans.Remove(loan);
        return true;
    }
}

// [DB] Replace LoanStore above with:
// class LoanStore
// {
//     private readonly AppDbContext _db;
//     public LoanStore(AppDbContext db) { _db = db; }
//
//     public List<Loan> GetAll()           => _db.Loans.OrderByDescending(l => l.AppliedAt).ToList();
//     public List<Loan> GetByUser(int uid) => _db.Loans.Where(l => l.UserId == uid)
//                                                       .OrderByDescending(l => l.AppliedAt).ToList();
//     public Loan? GetById(int id)         => _db.Loans.Find(id);
//
//     public Loan Add(int userId, string userName, LoanApplicationRequest req, decimal rate)
//     {
//         var (monthly, total, interest) = LoanCalculator.Calculate(req.Amount, rate, req.TermMonths);
//         var loan = new Loan { UserId = userId, UserName = userName,
//             Amount = req.Amount, AnnualInterestRate = rate, TermMonths = req.TermMonths,
//             Purpose = req.Purpose, Status = "Pending",
//             MonthlyPayment = monthly, TotalPayment = total, TotalInterest = interest,
//             AppliedAt = DateTime.UtcNow };
//         _db.Loans.Add(loan); _db.SaveChanges(); return loan;
//     }
//
//     public Loan? Edit(int id, LoanEditRequest req, decimal rate)
//     {
//         var loan = _db.Loans.Find(id);
//         if (loan is null) return null;
//         var (monthly, total, interest) = LoanCalculator.Calculate(req.Amount, rate, req.TermMonths);
//         loan.Amount = req.Amount; loan.TermMonths = req.TermMonths; loan.Purpose = req.Purpose;
//         loan.AnnualInterestRate = rate; loan.MonthlyPayment = monthly;
//         loan.TotalPayment = total; loan.TotalInterest = interest;
//         _db.SaveChanges(); return loan;
//     }
//
//     public Loan? UpdateStatus(int id, string status)
//     {
//         var loan = _db.Loans.Find(id);
//         if (loan is null) return null;
//         loan.Status = status; _db.SaveChanges(); return loan;
//     }
//
//     public bool Delete(int id)
//     {
//         var loan = _db.Loans.Find(id);
//         if (loan is null) return false;
//         _db.Loans.Remove(loan); _db.SaveChanges(); return true;
//     }
// }

// ── [MEM] RateStore ───────────────────────────────────────────
//    For DB: store this as a single-row Settings table
class RateStore
{
    public decimal CurrentRate { get; set; } = 15m;   // default 15% p.a.
}

// [DB] Replace RateStore with a Settings table:
// public class AppSetting { public int Id{get;set;} public string Key{get;set;}="" public string Value{get;set;}="" }
// Then read/write CurrentRate via _db.Settings.FirstOrDefault(s => s.Key == "InterestRate")

// ════════════════════════════════════════════════════════════
//  DB CONTEXT  (commented out — uncomment for EF Core)
// ════════════════════════════════════════════════════════════

// [DB] Uncomment when switching to EF Core:
// public class AppDbContext : DbContext
// {
//     public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
//     public DbSet<AppUser>    Users    => Set<AppUser>();
//     public DbSet<Loan>       Loans    => Set<Loan>();
//     public DbSet<AppSetting> Settings => Set<AppSetting>();
// }
