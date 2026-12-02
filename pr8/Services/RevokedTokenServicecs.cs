using pr8.Models;

namespace pr8.Services
{
    public class RevokedTokenService
    {
        private readonly TaskManagerDbContext _db;

        public RevokedTokenService(TaskManagerDbContext db)
        {
            _db = db;
        }

        public void RevokeToken(string jti, DateTime expiresAt)
        {
            if (!_db.RevokedTokens.Any(t => t.Jti == jti))
            {
                _db.RevokedTokens.Add(new RevokedToken
                {
                    Jti = jti,
                    ExpiresAt = expiresAt
                });
                _db.SaveChanges();
            }
        }

        public bool IsTokenRevoked(string jti)
        {
            var expiredTokens = _db.RevokedTokens.Where(t => t.ExpiresAt < DateTime.UtcNow).ToList();
            if (expiredTokens.Any())
            {
                _db.RevokedTokens.RemoveRange(expiredTokens);
                _db.SaveChanges();
            }

            return _db.RevokedTokens.Any(t => t.Jti == jti);
        }
    }
}