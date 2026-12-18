using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Authentication.UserAuthentication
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
            AddAuthentication(builder, config.keyBytes(), config.Issuer, config.Audience, config.ValidateIssuer, config.ValidateAudience);
        }
        public static void AddAuthentication(WebApplicationBuilder builder, 
                                             byte[] keyBytes, 
                                             string Issuer, 
                                             string Audience,
                                             bool ValidateIssuer,
                                             bool ValidateAudience)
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
                    ValidateIssuer = ValidateIssuer,
                    ValidateAudience = ValidateAudience,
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
        /// </summary>
        /// <param name="Claims">user authorization claims</param>
        /// <param name="context">current HttpContext</param>
        /// <param name="sub">user identification</param>
        /// <returns>the bearer token</returns>
        public static string Token(List<Claim> Claims, HttpContext context,string sub)
        {
            var builder = WebApplication.CreateBuilder();
            BearerAuthenticationConfig config = BearerAuthenticationConfig.fromJson(builder.Configuration);
            return Token(Claims, 
                         context, 
                         config.Issuer,
                         config.Audience,
                         config.ExpiresMinutes,
                         config.Key256, 
                         sub);
        }
        /// <summary>
        /// generates a token using the following parameters
        /// </summary>
        /// <param name="Claims">user authorization claims</param>
        /// <param name="context">current HttpContext</param>
        /// <param name="Issuer">then token Issuer</param>
        /// <param name="Audience">then token Audience</param>
        /// <param name="ExpiresMinutes">token expiration in minutes</param>
        /// <param name="Key256">private key</param>
        /// <param name="sub">user identification</param>
        /// <returns>the bearer token</returns>
        public static string Token(List<Claim> Claims,
                                   HttpContext context,
                                   string Issuer, 
                                   string Audience, 
                                   int ExpiresMinutes,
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
                Issuer = Issuer,
                Audience = Audience,
                Subject = claims,
                Expires = DateTime.UtcNow.AddMinutes(ExpiresMinutes),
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
