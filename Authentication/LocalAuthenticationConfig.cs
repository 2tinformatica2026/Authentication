namespace Authentication.UserAuthentication
{
    public class LocalAuthenticationConfig
    {
        private const string appsettings_section_name = "LocalAuthentication";
        public int ExpireMinutesUserSessionTimeSpan { get; set; }
        public bool SlidingExpiration { get; set; }
        private string? mvarLoginPath;
        private string? mvarLogoutPath;
        private string? mvarAccessDeniedPath;
        public string? LoginPath { get { return mvarLoginPath; } set { mvarLoginPath = value; if (!String.IsNullOrEmpty(mvarLoginPath) && mvarLoginPath.EndsWith("/")) mvarLoginPath = mvarLoginPath.Substring(0, mvarLoginPath.Length - 1); } } 
        public string? LogoutPath { get { return mvarLogoutPath; } set { mvarLogoutPath = value; if (!String.IsNullOrEmpty(mvarLogoutPath) && mvarLogoutPath.EndsWith("/")) mvarLogoutPath = mvarLogoutPath.Substring(0, mvarLogoutPath.Length - 1); } }
        public string? AccessDeniedPath { get { return mvarAccessDeniedPath; } set { mvarAccessDeniedPath = value; if (!String.IsNullOrEmpty(mvarAccessDeniedPath) && mvarAccessDeniedPath.EndsWith("/")) mvarAccessDeniedPath = mvarAccessDeniedPath.Substring(0, mvarAccessDeniedPath.Length - 1); } }
        public static LocalAuthenticationConfig fromJson(WebApplicationBuilder builder)
        {
            LocalAuthenticationConfig result = new LocalAuthenticationConfig();
            builder.Configuration.GetSection(appsettings_section_name).Bind(result);
            return result;
        }
    }
}
