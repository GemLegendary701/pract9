using pr8.Models;
using System.Security.Cryptography;
using System.Text;

namespace pr8.Services
{
    public class RefreshTokenService
    {
        private readonly TaskManagerDbContext _db;

        public RefreshTokenService(TaskManagerDbContext db)
        {
            _db = db;
        }

        public string GenerateRefreshToken(int userId)
        {
            var randomNumber = new byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomNumber);

            var tokenString = Convert.ToBase64String(randomNumber);
            var tokenHash = ComputeSha256Hash(tokenString);

            var refreshToken = new RefreshToken
            {
                UserId = userId,
                TokenHash = tokenHash,
                ExpiresAt = DateTime.UtcNow.AddDays(7)
            };

            _db.RefreshTokens.Add(refreshToken);
            _db.SaveChanges();

            return tokenString;
        }

        public static string ComputeSha256Hash(string rawData)
        {
            using var sha256 = SHA256.Create();
            byte[] bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(rawData));
            return Convert.ToHexString(bytes).ToLower();
        }
    }
}