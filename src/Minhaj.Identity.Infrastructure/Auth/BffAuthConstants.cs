namespace Minhaj.Identity.Infrastructure.Auth
{
    /// <summary>
    /// Shared names and paths for the server-side token-handler (BFF) flow. Referenced by
    /// the Infrastructure DI wiring (backchannel HttpClient + confidential client seeding)
    /// and the API <c>BffAuthController</c> so the cookie names, client id and callback
    /// path never drift between them.
    ///
    /// Minhaj.Identity is a central auth server for several SPAs, so unlike a single-app
    /// BFF the login/callback handler is parameterised by an <c>app</c> key resolved through
    /// <see cref="ResolveApp"/>: that selects the scopes to request and the SPA origins the
    /// post-login redirect is allowed to land on.
    /// </summary>
    public static class BffAuthConstants
    {
        /// <summary>Named HttpClient that calls this service's own OpenIddict endpoints.</summary>
        public const string BackchannelHttpClient = "openiddict-backchannel";

        /// <summary>Confidential client the backend uses for the code/refresh grants.</summary>
        public const string ClientId = "minhaj-bff";

        /// <summary>HttpOnly cookie holding the rotating reference refresh token.</summary>
        public const string RefreshCookieName = "minhaj.rt";

        /// <summary>Encrypted, short-lived cookie carrying PKCE/state/nonce across the redirect.</summary>
        public const string TransactionCookieName = "minhaj.auth.tx";

        /// <summary>Both BFF cookies are scoped to the auth endpoints only.</summary>
        public const string CookiePath = "/api/auth";

        /// <summary>Custom header required on cookie-bearing POSTs as a CSRF guard.</summary>
        public const string CsrfHeaderName = "X-Minhaj-Bff";

        /// <summary>Backend callback path registered as the minhaj-bff redirect URI.</summary>
        public const string CallbackPath = "/api/auth/callback";

        /// <summary>Configuration key holding the confidential client secret.</summary>
        public const string ClientSecretConfigKey = "OpenIddict:BffClientSecret";

        /// <summary>Development-only fallback secret so local setup needs no extra config.</summary>
        public const string DevelopmentClientSecret = "minhaj-bff-dev-secret";

        /// <summary>
        /// SPA applications this central BFF can broker logins for. The <c>app</c> query
        /// parameter on <c>/api/auth/login</c> selects one of these; the chosen entry
        /// decides the requested scopes and constrains the post-login redirect target.
        /// </summary>
        public static readonly IReadOnlyList<BffSpaApp> Apps =
        [
            new BffSpaApp(
                Key: "ragam",
                Scopes: "openid profile email offline_access ragam_api",
                AllowedOrigins:
                [
                    "https://ragam-music.netlify.app",
                    "https://localhost:4200",
                    "http://localhost:4200",
                ]
            ),
            new BffSpaApp(
                Key: "origin",
                Scopes: "openid profile email offline_access origin_api",
                AllowedOrigins:
                [
                    "https://origin-client-sample.netlify.app",
                    "https://localhost:4200",
                    "http://localhost:4200",
                ]
            ),
        ];

        /// <summary>The app brokered when the caller omits (or sends an unknown) app key.</summary>
        public const string DefaultAppKey = "ragam";

        /// <summary>
        /// Resolves the requested SPA app by key, falling back to <see cref="DefaultAppKey"/>
        /// so the login endpoint always has a known scope set and origin allow-list to work
        /// against.
        /// </summary>
        public static BffSpaApp ResolveApp(string? appKey)
        {
            var key = string.IsNullOrWhiteSpace(appKey) ? DefaultAppKey : appKey.Trim();

            return Apps.FirstOrDefault(a =>
                    string.Equals(a.Key, key, StringComparison.OrdinalIgnoreCase)
                ) ?? Apps.First(a => a.Key == DefaultAppKey);
        }

        /// <summary>
        /// Resolves the client secret, allowing a dev fallback but refusing to start
        /// outside Development without an explicitly configured secret.
        /// </summary>
        public static string ResolveClientSecret(string? configuredSecret, bool isDevelopment)
        {
            if (!string.IsNullOrEmpty(configuredSecret))
            {
                return configuredSecret;
            }

            if (isDevelopment)
            {
                return DevelopmentClientSecret;
            }

            throw new InvalidOperationException(
                $"{ClientSecretConfigKey} is not configured. Set it via configuration or "
                    + "user-secrets before running outside Development."
            );
        }

        /// <summary>
        /// Canonical external base URL of the Identity/auth host. Mirrors the convention
        /// already used elsewhere (e.g. password-reset links) so the registered redirect
        /// URI and the value sent to /connect/authorize match exactly.
        /// </summary>
        public static string AuthBaseUrl(bool isDevelopment) =>
            isDevelopment ? "https://localhost:7181" : "https://minhaj-identity.onrender.com";
    }

    /// <summary>
    /// One SPA the central BFF can broker logins for: the scopes requested on its behalf and
    /// the origins its post-login redirect is allowed to return to.
    /// </summary>
    public sealed record BffSpaApp(string Key, string Scopes, IReadOnlyList<string> AllowedOrigins)
    {
        /// <summary>Fallback redirect target (the app's primary origin) for this app.</summary>
        public string DefaultReturnUrl => AllowedOrigins[0];
    }
}
