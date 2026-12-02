using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using pr8.Models;
using pr8.Services;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace pr8.Controllers
{
    [ApiController]
    [Route("api/v1/auth")]
    public class Auth : ControllerBase
    {
        private TaskManagerDbContext _db;
        private IPasswordHasher<User> _hasher;
        private IConfiguration _configuration;
        private RefreshTokenService _refreshTokenService;
        private RevokedTokenService _revokedTokenService;

        public Auth(
            TaskManagerDbContext db,
            IPasswordHasher<User> hasher,
            IConfiguration configuration,
            RefreshTokenService refreshTokenService,
            RevokedTokenService revokedTokenService)
        {
            _db = db;
            _hasher = hasher;
            _configuration = configuration;
            _refreshTokenService = refreshTokenService;
            _revokedTokenService = revokedTokenService;
        }

        public record AuthRequest(string Login, string Password);
        public record RefreshRequest(string refresh_token);

        [HttpPost("register")]
        public IActionResult Register(AuthRequest request)
        {
            if (_db.Users.Any(u => u.Login == request.Login))
                return Conflict("Логин уже существует");

            var user = new User { Login = request.Login, Role = "User" };
            user.PasswordHash = _hasher.HashPassword(user, request.Password);
            _db.Users.Add(user);
            _db.SaveChanges();

            return Ok("Пользователь зарегистрирован");
        }

        [HttpPost("login")]
        public IActionResult Login(AuthRequest request)
        {
            var user = _db.Users.FirstOrDefault(u => u.Login == request.Login);
            if (user == null) return Unauthorized("Неверная пара логин/пароль");

            var result = _hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
            if (result == PasswordVerificationResult.Failed) return Unauthorized("Неверная пара логин/пароль");

            var jwt = GenerateJwtToken(user);
            var refreshToken = _refreshTokenService.GenerateRefreshToken(user.Id);

            return Ok(new
            {
                access_token = jwt,
                refresh_token = refreshToken
            });
        }

        [HttpPost("refresh")]
        public IActionResult Refresh(RefreshRequest request)
        {
            if (string.IsNullOrEmpty(request.refresh_token))
                return Unauthorized("Токен не передан");

            var tokenHash = RefreshTokenService.ComputeSha256Hash(request.refresh_token);
            var storedToken = _db.RefreshTokens.Include(t => t.User)
                                .FirstOrDefault(t => t.TokenHash == tokenHash);

            if (storedToken == null || storedToken.ExpiresAt < DateTime.UtcNow)
                return Unauthorized("Недействительный Refresh Token");

            _db.RefreshTokens.Remove(storedToken);
            _db.SaveChanges();

            var newJwt = GenerateJwtToken(storedToken.User);
            var newRefreshToken = _refreshTokenService.GenerateRefreshToken(storedToken.UserId);

            return Ok(new
            {
                access_token = newJwt,
                refresh_token = newRefreshToken
            });
        }
        [HttpPost("logout")]
        [Authorize]
        public IActionResult Logout(RefreshRequest request)
        {
            var jti = User.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            var login = User.Identity?.Name;

            if (string.IsNullOrEmpty(jti) || string.IsNullOrEmpty(login))
                return Unauthorized();

            var user = _db.Users.FirstOrDefault(u => u.Login == login);
            if (user == null) return Unauthorized();

            if (string.IsNullOrEmpty(request.refresh_token))
                return Unauthorized("Токен не передан");

            var tokenHash = RefreshTokenService.ComputeSha256Hash(request.refresh_token);
            var storedToken = _db.RefreshTokens.FirstOrDefault(t => t.TokenHash == tokenHash);

            if (storedToken == null)
                return Unauthorized("Refresh Token не найден");

            if (storedToken.UserId != user.Id)
                return Forbid();

            using var transaction = _db.Database.BeginTransaction();
            try
            {
                _db.RefreshTokens.Remove(storedToken);

                var expClaim = User.FindFirst("exp")?.Value;
                var exp = DateTimeOffset.FromUnixTimeSeconds(long.Parse(expClaim!)).UtcDateTime;
                _revokedTokenService.RevokeToken(jti, exp);

                _db.SaveChanges();
                transaction.Commit();
            }
            catch
            {
                transaction.Rollback();
                return StatusCode(500, "Ошибка при выходе");
            }

            return NoContent();
        }
        private string GenerateJwtToken(User user)
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.Name, user.Login),
                new Claim(ClaimTypes.Role, user.Role),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]!));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: "ExampleApi",
                audience: "ExampleApiClient",
                claims: claims,
                expires: DateTime.UtcNow.AddSeconds(60),
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}