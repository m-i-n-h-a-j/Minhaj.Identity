using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Minhaj.Identity.Infrastructure.Auth;

namespace Minhaj.Identity.API.Controllers
{
    /// <summary>
    /// Server-side token handler (BFF). Runs the Authorization Code + PKCE exchange and the
    /// refresh-token grant on the backend so the refresh token is kept in an HttpOnly cookie
    /// and never reaches JavaScript. The SPA holds only an in-memory access token, which it
    /// (re)fetches from <c>POST /api/auth/refresh</c>.
    ///
    /// As the central auth server brokers several SPAs, the login flow is parameterised by an
    /// <c>app</c> query parameter (see <see cref="BffAuthConstants.Apps"/>): it selects the
    /// scopes requested and the origins the post-login redirect may return to.
    /// </summary>
    [ApiController]
    [Route("api/auth")]
    public sealed class BffAuthController(
        IHttpClientFactory httpClientFactory,
        IDataProtectionProvider dataProtectionProvider,
        IConfiguration configuration,
        IWebHostEnvironment environment
    ) : ControllerBase
    {
        private static readonly TimeSpan TransactionLifetime = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan RefreshCookieLifetime = TimeSpan.FromDays(30);

        private IDataProtector Protector =>
            dataProtectionProvider.CreateProtector("Minhaj.Bff.AuthTransaction");

        /// <summary>
        /// Starts the login flow: mints PKCE/state/nonce, stashes them in an encrypted
        /// short-lived cookie, and redirects the browser to /connect/authorize. An
        /// unauthenticated browser is bounced to the hosted login UI and back.
        /// </summary>
        [HttpGet("login")]
        [AllowAnonymous]
        public IActionResult Login([FromQuery] string? app, [FromQuery] string? returnUrl)
        {
            var spa = BffAuthConstants.ResolveApp(app);

            var codeVerifier = GenerateUrlToken(32);
            var codeChallenge = CreateCodeChallenge(codeVerifier);
            var state = GenerateUrlToken(32);
            var nonce = GenerateUrlToken(32);

            var transaction = new AuthTransaction(
                spa.Key,
                codeVerifier,
                state,
                nonce,
                SanitizeReturnUrl(spa, returnUrl),
                DateTimeOffset.UtcNow
            );

            var protectedTransaction = Protector.Protect(JsonSerializer.Serialize(transaction));
            Response.Cookies.Append(
                BffAuthConstants.TransactionCookieName,
                protectedTransaction,
                BuildTransactionCookieOptions()
            );

            return Redirect(BuildAuthorizeUrl(spa, codeChallenge, state, nonce));
        }

        /// <summary>
        /// OAuth redirect target. Validates state/nonce, exchanges the code for tokens on the
        /// backchannel, stores the refresh token in an HttpOnly cookie (discarding the access
        /// token — the SPA fetches it via /refresh), then redirects back to the app.
        /// </summary>
        [HttpGet("callback")]
        [AllowAnonymous]
        public async Task<IActionResult> Callback(
            [FromQuery] string? code,
            [FromQuery] string? state,
            [FromQuery] string? error
        )
        {
            var transactionCookie = Request.Cookies[BffAuthConstants.TransactionCookieName];
            Response.Cookies.Delete(
                BffAuthConstants.TransactionCookieName,
                BuildTransactionCookieOptions()
            );

            if (
                !string.IsNullOrEmpty(error)
                || string.IsNullOrEmpty(code)
                || string.IsNullOrEmpty(transactionCookie)
            )
            {
                return Redirect(BuildErrorUrl(BffAuthConstants.ResolveApp(null)));
            }

            AuthTransaction? transaction;
            try
            {
                transaction = JsonSerializer.Deserialize<AuthTransaction>(
                    Protector.Unprotect(transactionCookie)
                );
            }
            catch (CryptographicException)
            {
                return Redirect(BuildErrorUrl(BffAuthConstants.ResolveApp(null)));
            }

            if (transaction is null)
            {
                return Redirect(BuildErrorUrl(BffAuthConstants.ResolveApp(null)));
            }

            var spa = BffAuthConstants.ResolveApp(transaction.App);

            if (
                transaction.State != state
                || DateTimeOffset.UtcNow - transaction.CreatedUtc > TransactionLifetime
            )
            {
                return Redirect(BuildErrorUrl(spa));
            }

            var tokens = await ExchangeAuthorizationCodeAsync(code, transaction.CodeVerifier);
            if (
                tokens is null
                || string.IsNullOrEmpty(tokens.RefreshToken)
                || !NonceMatches(tokens.IdToken, transaction.Nonce)
            )
            {
                return Redirect(BuildErrorUrl(spa));
            }

            Response.Cookies.Append(
                BffAuthConstants.RefreshCookieName,
                tokens.RefreshToken,
                BuildRefreshCookieOptions()
            );

            return Redirect(transaction.ReturnUrl);
        }

        /// <summary>
        /// Exchanges the HttpOnly refresh-token cookie for a fresh access token. Rolling
        /// rotation: the new refresh token is written back into the cookie. Returns only the
        /// access token to the SPA. Serves both startup rehydrate and silent renewal.
        /// </summary>
        [HttpPost("refresh")]
        [AllowAnonymous]
        public async Task<IActionResult> Refresh()
        {
            if (!Request.Headers.ContainsKey(BffAuthConstants.CsrfHeaderName))
            {
                return BadRequest(new { error = "Missing required header." });
            }

            var refreshToken = Request.Cookies[BffAuthConstants.RefreshCookieName];
            if (string.IsNullOrEmpty(refreshToken))
            {
                return Unauthorized();
            }

            var tokens = await RefreshTokenGrantAsync(refreshToken);
            if (tokens is null || string.IsNullOrEmpty(tokens.AccessToken))
            {
                Response.Cookies.Delete(
                    BffAuthConstants.RefreshCookieName,
                    BuildRefreshCookieOptions()
                );
                return Unauthorized();
            }

            if (!string.IsNullOrEmpty(tokens.RefreshToken))
            {
                Response.Cookies.Append(
                    BffAuthConstants.RefreshCookieName,
                    tokens.RefreshToken,
                    BuildRefreshCookieOptions()
                );
            }

            return Ok(new { access_token = tokens.AccessToken, expires_in = tokens.ExpiresIn });
        }

        /// <summary>
        /// Full sign-out: revokes the refresh token, clears the interactive Identity SSO
        /// cookie (so the next login requires the password), and deletes the refresh cookie.
        /// </summary>
        [HttpPost("logout")]
        [AllowAnonymous]
        public async Task<IActionResult> Logout()
        {
            if (!Request.Headers.ContainsKey(BffAuthConstants.CsrfHeaderName))
            {
                return BadRequest(new { error = "Missing required header." });
            }

            var refreshToken = Request.Cookies[BffAuthConstants.RefreshCookieName];
            if (!string.IsNullOrEmpty(refreshToken))
            {
                await RevokeRefreshTokenAsync(refreshToken);
            }

            await HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);

            Response.Cookies.Delete(
                BffAuthConstants.RefreshCookieName,
                BuildRefreshCookieOptions()
            );
            return NoContent();
        }

        // ---- Backchannel grants -------------------------------------------------------

        private Task<TokenResponse?> ExchangeAuthorizationCodeAsync(
            string code,
            string codeVerifier
        ) =>
            PostTokenRequestAsync(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "authorization_code",
                    ["code"] = code,
                    ["redirect_uri"] = AuthBaseUrl + BffAuthConstants.CallbackPath,
                    ["client_id"] = BffAuthConstants.ClientId,
                    ["client_secret"] = ClientSecret,
                    ["code_verifier"] = codeVerifier,
                }
            );

        private Task<TokenResponse?> RefreshTokenGrantAsync(string refreshToken) =>
            PostTokenRequestAsync(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token",
                    ["refresh_token"] = refreshToken,
                    ["client_id"] = BffAuthConstants.ClientId,
                    ["client_secret"] = ClientSecret,
                }
            );

        private async Task<TokenResponse?> PostTokenRequestAsync(IDictionary<string, string> form)
        {
            try
            {
                var client = httpClientFactory.CreateClient(BffAuthConstants.BackchannelHttpClient);
                using var content = new FormUrlEncodedContent(form);
                using var response = await client.PostAsync("connect/token", content);

                if (!response.IsSuccessStatusCode)
                {
                    return null;
                }

                var json = await response.Content.ReadAsStringAsync();
                return JsonSerializer.Deserialize<TokenResponse>(json);
            }
            catch (HttpRequestException)
            {
                return null;
            }
        }

        private async Task RevokeRefreshTokenAsync(string refreshToken)
        {
            try
            {
                var client = httpClientFactory.CreateClient(BffAuthConstants.BackchannelHttpClient);
                using var content = new FormUrlEncodedContent(
                    new Dictionary<string, string>
                    {
                        ["token"] = refreshToken,
                        ["token_type_hint"] = "refresh_token",
                        ["client_id"] = BffAuthConstants.ClientId,
                        ["client_secret"] = ClientSecret,
                    }
                );
                // Best-effort: the cookie is cleared regardless of the revocation outcome.
                await client.PostAsync("connect/revocation", content);
            }
            catch (HttpRequestException)
            {
                // Swallowed intentionally — logout must always clear local state.
            }
        }

        // ---- Helpers ------------------------------------------------------------------

        private string AuthBaseUrl => BffAuthConstants.AuthBaseUrl(environment.IsDevelopment());

        private string ClientSecret =>
            BffAuthConstants.ResolveClientSecret(
                configuration[BffAuthConstants.ClientSecretConfigKey],
                environment.IsDevelopment()
            );

        private string BuildAuthorizeUrl(
            BffSpaApp spa,
            string codeChallenge,
            string state,
            string nonce
        )
        {
            var query = new Dictionary<string, string?>
            {
                ["client_id"] = BffAuthConstants.ClientId,
                ["response_type"] = "code",
                ["redirect_uri"] = AuthBaseUrl + BffAuthConstants.CallbackPath,
                ["scope"] = spa.Scopes,
                ["code_challenge"] = codeChallenge,
                ["code_challenge_method"] = "S256",
                ["state"] = state,
                ["nonce"] = nonce,
            };

            return QueryHelpers.AddQueryString(AuthBaseUrl + "/connect/authorize", query);
        }

        private static string BuildErrorUrl(BffSpaApp spa) =>
            spa.DefaultReturnUrl + "/?authError=1";

        /// <summary>
        /// Validates the post-login return target against the app's known origins so an
        /// attacker cannot turn /api/auth/login into an open redirect. Falls back to the
        /// app's primary origin.
        /// </summary>
        private static string SanitizeReturnUrl(BffSpaApp spa, string? returnUrl)
        {
            if (
                !string.IsNullOrEmpty(returnUrl)
                && Uri.TryCreate(returnUrl, UriKind.Absolute, out var uri)
                && IsAllowedReturnUrl(spa, uri)
            )
            {
                return uri.ToString();
            }

            return spa.DefaultReturnUrl;
        }

        private static bool IsAllowedReturnUrl(BffSpaApp spa, Uri uri)
        {
            var origin = $"{uri.Scheme}://{uri.Authority}";

            return spa.AllowedOrigins.Any(allowed =>
                string.Equals(allowed, origin, StringComparison.OrdinalIgnoreCase)
            );
        }

        private static bool NonceMatches(string? idToken, string expectedNonce)
        {
            if (string.IsNullOrEmpty(idToken))
            {
                return false;
            }

            var parts = idToken.Split('.');
            if (parts.Length < 2)
            {
                return false;
            }

            try
            {
                var payload = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(parts[1]));
                using var document = JsonDocument.Parse(payload);
                return document.RootElement.TryGetProperty("nonce", out var value)
                    && value.GetString() == expectedNonce;
            }
            catch (Exception ex) when (ex is FormatException or JsonException)
            {
                return false;
            }
        }

        private static string GenerateUrlToken(int byteLength) =>
            WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(byteLength));

        private static string CreateCodeChallenge(string codeVerifier)
        {
            var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
            return WebEncoders.Base64UrlEncode(hash);
        }

        // Cross-site XHR from the SPA origin to this auth host must carry the cookie, so the
        // refresh cookie is SameSite=None; the required custom header on /refresh and /logout
        // is what guards against CSRF (it cannot be set on a cross-origin forged request).
        private CookieOptions BuildRefreshCookieOptions() =>
            new()
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.None,
                Path = BffAuthConstants.CookiePath,
                IsEssential = true,
                MaxAge = RefreshCookieLifetime,
            };

        private CookieOptions BuildTransactionCookieOptions() =>
            new()
            {
                HttpOnly = true,
                Secure = true,
                // Lax so the cookie survives the top-level redirect back to /api/auth/callback
                // (which is same-site to this auth host).
                SameSite = SameSiteMode.Lax,
                Path = BffAuthConstants.CookiePath,
                IsEssential = true,
                MaxAge = TransactionLifetime,
            };

        private sealed record AuthTransaction(
            string App,
            string CodeVerifier,
            string State,
            string Nonce,
            string ReturnUrl,
            DateTimeOffset CreatedUtc
        );

        private sealed class TokenResponse
        {
            [JsonPropertyName("access_token")]
            public string? AccessToken { get; set; }

            [JsonPropertyName("refresh_token")]
            public string? RefreshToken { get; set; }

            [JsonPropertyName("id_token")]
            public string? IdToken { get; set; }

            [JsonPropertyName("expires_in")]
            public int ExpiresIn { get; set; }
        }
    }
}
