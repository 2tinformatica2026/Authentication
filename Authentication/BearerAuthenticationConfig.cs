using System.Text;

namespace PQPO.UserAuthentication
{
    public class BearerAuthenticationConfig
    {
        public string Key256 {  get; set; } = string.Empty;
        public int? ExpiresMinutes { get; set; }
        public string? Issuer {  get; set; }    
        public string? Audience { get; set; }
        public byte[] keyBytes() { return Encoding.UTF8.GetBytes(Key256 != null ? Key256 : ""); }
        public static BearerAuthenticationConfig fromJson(IConfiguration configuration)
        {
           var result = new BearerAuthenticationConfig();
           configuration.GetSection("JwtConfig").Bind(result);
           return result;
        }
    }
}
