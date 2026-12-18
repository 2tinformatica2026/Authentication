using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace Authentication.UserAuthentication
{
    public class LocalAuthentication
    {
        private const string CookieTypeName = "user_session";
        private const string access_Bearer_token = "access_token";
        public static void AddAuthentication(WebApplicationBuilder builder)
        {
            var config = LocalAuthenticationConfig.fromJson(builder);
            AddAuthentication(builder,
                              config.ExpireMinutesUserSessionTimeSpan,
                              config.SlidingExpiration,
                              config.LoginPath,
                              config.LogoutPath,
                              config.AccessDeniedPath);
        }
        /// <summary>
        /// Configure and register the authentication service
        /// </summary>
        /// <param name="builder">WebApplicationBuilder from Program.cs</param>
        /// <param name="ExpireMinutesUserSessionTimeSpan">Represents cookie lifetime expressed in minutes</param>
        /// <param name="SlidingExpiration">if true the expiration date of the cookie is updated automatically</param>
        /// <param name="LoginPath">redirect if action is colored with [Authorize] and user not authenticated</param>
        /// <param name="LogoutPath">redirect url on SignOutAsync invocation</param>
        /// <param name="AccessDeniedPath">redirect if action is colored with [AuthorizePolicy] and user does not have the necessary policy</param>
        /// <returns>void</returns>
        public static void AddAuthentication(WebApplicationBuilder builder,
                                             int ExpireMinutesUserSessionTimeSpan,
                                             bool SlidingExpiration,
                                             string? LoginPath = null,
                                             string? LogoutPath = null,
                                             string? AccessDeniedPath = null)
        {
            builder.Services.AddAuthentication(CookieTypeName).AddCookie(CookieTypeName, options =>
            {
                options.Cookie.Name = CookieTypeName;
                // the cookie is inaccessible by client-side script
                options.Cookie.HttpOnly = true;
                // When creating the ticket and also later if SlidingExpiration is set to true ExpireMinutesUserSessionTimeSpan 
                // will be added to the current date time defining the value of the ExpiresUtc attribute of the cookie
                options.ExpireTimeSpan = TimeSpan.FromMinutes(ExpireMinutesUserSessionTimeSpan);
                // Makes the cookie's lifetime coincide with ExpireMinutesUserSessionTimeSpan
                options.Cookie.MaxAge = options.ExpireTimeSpan;
                // if true the expiration date of the cookie is updated automatically
                options.SlidingExpiration = SlidingExpiration;
                // accept https only 
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                // The cookie only serves to keep the user authenticated and therefore does not require explicit authorization 
                // from the user as, instead, in the case of cookies for advertising profiling
                options.Cookie.IsEssential = true;
                // the cookie must not be inserted by the client in case of requests to websites of other domains
                options.Cookie.SameSite = SameSiteMode.Strict;
                // redirect if action is colored with [Authorize] and user not authenticated
                if (!String.IsNullOrEmpty(LoginPath)) options.LoginPath = new PathString(LoginPath);
                // redirect url on SignOutAsync invocation
                if (!String.IsNullOrEmpty(LogoutPath)) options.LogoutPath = new PathString(LogoutPath);
                // redirect if action is colored with [AuthorizePolicy] and user does not have the necessary policy
                if (!String.IsNullOrEmpty(AccessDeniedPath)) options.AccessDeniedPath = new PathString(AccessDeniedPath);
                var originalValidatePrincipal = options.Events.OnValidatePrincipal;
                options.Events.OnValidatePrincipal = async context =>
                {
                    if (originalValidatePrincipal != null) await originalValidatePrincipal(context);
                    if (context.Principal?.Identity?.IsAuthenticated != true) return;
                    // check for the existence of the token inside the ticket
                    // if present, compare the expiration date of the token with that of the session cookie, forcing logout
                    // if the second one exceeds the first one
                    string? token = context.Properties.GetTokenValue(access_Bearer_token);
                    if (!string.IsNullOrWhiteSpace(token) &&
                        (!context.Properties.ExpiresUtc.HasValue ||
                         context.Properties.ExpiresUtc.Value <= DateTimeOffset.UtcNow))
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(CookieTypeName);
                    }
                };
            });
        }
        public async static Task<string?> GetToken(HttpContext context)
        {
            return await context.GetTokenAsync(CookieTypeName, access_Bearer_token);
        }

        /// <summary>
        /// Login via a centralized identity server and Bearer Token
        /// </summary>
        /// <param name="Bearer">valid Bearer Token</param>
        /// <param name="context">current HttpContext</param>
        /// <param name="rememberme">if true, the user remains authenticated even after closing the browser</param>
        /// <returns>void</returns>
        public static async Task SignIn(string Bearer, HttpContext context, bool rememberme)
        {
            // Bearer Token deserialization.
            JwtSecurityToken jwt = BearerAuthentication.Token(Bearer);
            // Retrieving the claims list except "exp" Type.
            List<Claim> claims = jwt.Claims.Where(x => x.Type != "exp").ToList();
            // ClaimsPrincipal creation.
            // Populates the ClaimsIdentity with the list of claims retrieved within the Bearer Token.
            var identity = new ClaimsIdentity( claims, CookieTypeName);
            ClaimsPrincipal claimsPrincipal = new ClaimsPrincipal(identity);
            AuthenticationProperties aut = new AuthenticationProperties
            {
                // The actual persistence will still depend on both the Browser configuration
                // and the actual expiration of the session cookie.
                IsPersistent = rememberme,
            };
            // I only set a specific expiration if the JWT expires before the cookie's standard expiration.
            var cookieOptions = context.RequestServices
                .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
                .Get(CookieTypeName);

            // jwt.ValidTo from DateTime to DateTimeOffset conversion.
            DateTimeOffset bearerExpiration = new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero);
            // cookieExpiration calculation. 
            DateTimeOffset cookieExpiration = DateTimeOffset.UtcNow.Add(cookieOptions.ExpireTimeSpan);
            // comparison between bearerExpiration and cookieExpiration. 
            if (bearerExpiration < cookieExpiration)
            {
                aut.ExpiresUtc = bearerExpiration;
                aut.AllowRefresh = false;
            }
            // Creating the ticket and saving the original serialized Bearer Token.
            aut.StoreTokens(new[]
            {
                new AuthenticationToken
                {
                    Name = access_Bearer_token,
                    Value = Bearer
                }
            });
            // Login.
            await context.SignInAsync(CookieTypeName, claimsPrincipal, aut);
        }
        /// <summary>
        /// Login via local identity 
        /// </summary>
        /// <param name="claims">Claim List from local identity service</param>
        /// <param name="context">current HttpContext</param>
        /// <param name="rememberme">if true, the user remains authenticated even after closing the browser</param>
        /// <returns>void</returns>
        public static async Task SignIn(List<Claim> claims, HttpContext context, bool rememberme)
        {
            var identity = new ClaimsIdentity(claims, CookieTypeName);
            ClaimsPrincipal claimsPrincipal = new ClaimsPrincipal(identity);
            AuthenticationProperties aut = new AuthenticationProperties
            {
                IsPersistent = rememberme,
            };
            await context.SignInAsync(CookieTypeName, claimsPrincipal, aut);
        }
        public static async Task SignOut(HttpContext context, CookieValidatePrincipalContext? validationContext = null)
        {
            validationContext?.RejectPrincipal();
            await context.SignOutAsync(CookieTypeName);
        }
        public static bool IsAuthenticated(ClaimsPrincipal User)
        {
            return (User?.Identity?.IsAuthenticated == true);
        }
        /// <summary>
        /// searches for the user identifier inside the retrieved "sub" claim in one of two implemented login modes
        /// </summary>
        public static string? subscription(ClaimsPrincipal User)
        {
            if (User.Identity != null)
            {
                var result = User.Claims.FirstOrDefault(C => (C.Type == "sub" && C.Value.Trim() != ""));
                if (result != null) { return result.Value; } else { return null; }
            }
            else return null;
        }

    }
}
