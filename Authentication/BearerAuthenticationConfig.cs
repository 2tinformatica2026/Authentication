using System.Text;

namespace Authentication.UserAuthentication
{
    public class BearerAuthenticationConfig
    {
        private const string settings_section_name = "BearerAuthentication";
        public string Key256 {  get; set; } = string.Empty;
        public int ExpiresMinutes { get; set; }
        public string Issuer {  get; set; } = string.Empty;
        public string Audience { get; set; } = string.Empty;
        public bool ValidateIssuer { get; set; } 
        public bool ValidateAudience { get; set; }
        public byte[] keyBytes() { return Encoding.UTF8.GetBytes(Key256 != null ? Key256 : ""); }
        public static BearerAuthenticationConfig fromJson(IConfiguration configuration)
        {
           var result = new BearerAuthenticationConfig();
           configuration.GetSection(settings_section_name).Bind(result);
           return result;
        }
    }
}
