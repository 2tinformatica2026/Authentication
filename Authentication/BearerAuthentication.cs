using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace PQPO.UserAuthentication
{
    public class BearerAuthentication
    {
        /// <summary>
        /// add and configure the Jwt Bearer authentication service
        /// </summary>
        /// <param name="builder"></param>
        public static void AddAuthentication(WebApplicationBuilder builder)
        {
            BearerAuthenticationConfig config = BearerAuthenticationConfig.fromJson(builder.Configuration);
            AddAuthentication(builder, config.keyBytes(), config.Issuer, config.Audience);
        }
        public static void AddAuthentication(WebApplicationBuilder builder, byte[] keyBytes, string? Issuer, string? Audience)
        {
            builder.Services.AddAuthentication(options =>
            {
                options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
                options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
            }).AddJwtBearer(jwtOption =>
            {
                jwtOption.SaveToken = true;
                var securityKey = new SymmetricSecurityKey(keyBytes);
                var algorithm = SecurityAlgorithms.HmacSha256;
                var signingCredentials = new SigningCredentials(securityKey, algorithm);
                jwtOption.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKey = signingCredentials.Key,
                    ValidateLifetime = true,
                    ValidIssuer = Issuer,
                    ValidAudience = Audience,
                    ValidateIssuer = !string.IsNullOrEmpty(Issuer),
                    ValidateAudience = !string.IsNullOrEmpty(Audience),
                    ClockSkew = TimeSpan.Zero,
                };
            });
        }

        public static string ClaimValue(JwtSecurityToken token, string ClaimType)
        {
            if (token.Claims.Any(x => x.Type == ClaimType))
            {
               return token.Claims.First(x=>x.Type == ClaimType).Value;
            } else return string.Empty;
        }
        /// <summary>
        /// generates the token by retrieving its parameters from the appsettings.json configuration file
        /// List<Claim> Claims - claims attributed to the user
        /// int UserId - user identification id
        /// </summary>
        public static string Token(List<Claim> Claims, HttpContext context,string sub)
        {
            var builder = WebApplication.CreateBuilder();
            BearerAuthenticationConfig config = BearerAuthenticationConfig.fromJson(builder.Configuration);
            return Token(Claims, 
                         context, 
                         config.Issuer==null?"": config.Issuer,
                         config.Audience ==null?"":config.Audience,
                         config.ExpiresMinutes ==null?null:config.ExpiresMinutes,
                         config.Key256== null?"": config.Key256, 
                         sub);
        }
        /// <summary>
        /// generates a token using the following parameters
        /// List<Claim> Claims - claims attributed to the user
        /// string Issuer, string Audience to validate the token across multiple service platforms
        /// int? ExpiresMinutes - validity in minutes of the token starting from the miment of its generation
        /// string Key256 - 32-character sequence for generating the symmetric security key
        /// int UserId - user identification id
        /// </summary>
        public static string Token(List<Claim> Claims,
                                   HttpContext context,
                                   string Issuer, 
                                   string Audience, 
                                   int? ExpiresMinutes,
                                   string Key256,
                                   string sub)
        {
            var keyBytes = Encoding.UTF8.GetBytes(Key256);
            var tokenHandler = new JwtSecurityTokenHandler();
            ClaimsIdentity claims = new ClaimsIdentity();
            claims.AddClaims(Claims);
            claims.AddClaim(new Claim("sub", sub));
            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer == "" ? null: Issuer,
                Audience = Audience == "" ? null: Audience,
                Subject = claims,
                Expires = ExpiresMinutes == null? null: DateTime.UtcNow.AddMinutes((int)ExpiresMinutes),
                SigningCredentials = new SigningCredentials(
                                     new SymmetricSecurityKey(keyBytes),
                                     SecurityAlgorithms.HmacSha256Signature)
            };
            var token = tokenHandler.CreateToken(tokenDescriptor);
            return JwtBearerDefaults.AuthenticationScheme + " " + tokenHandler.WriteToken(token);
        }
        public static JwtSecurityToken Token(string StringToken)
        {
            StringToken = StringToken.ToString().Split(JwtBearerDefaults.AuthenticationScheme)[1].Trim();
            var handler = new JwtSecurityTokenHandler();
            return (JwtSecurityToken)handler.ReadToken(StringToken);
        }
        public static JwtSecurityToken Token(HttpRequest Request)
        {
            var token = Request.Headers["Authorization"];
            return Token(token.ToString());
        }
        public static bool Expired(string token)
        {
           return Expired(Token(token));
        }
        public static bool Expired(JwtSecurityToken token)
        {
            return (token.ValidTo <= DateTime.UtcNow);
        }
    }
}
